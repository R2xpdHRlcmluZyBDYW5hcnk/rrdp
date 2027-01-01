//! libbpf owns object/map pointers. OwnedFd links auto-detach on process
//! exit. No pinning, replacement, TC/TCX operations or global XDP detach.
use crate::policy::{Flow, Key, Mode, Set};
use anyhow::{ensure, Context, Result};
use libbpf_sys as b;
use std::{
    collections::BTreeMap,
    ffi::CStr,
    mem::size_of,
    os::fd::{FromRawFd, OwnedFd},
    ptr,
};

const NETDEV_XDP_ACT_REDIRECT: u64 = 2; // Linux UAPI linux/netdev.h
const OBJ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/router.bpf.o"));
pub(crate) struct Object(pub(crate) *mut b::bpf_object);
impl Drop for Object {
    fn drop(&mut self) {
        unsafe { b::bpf_object__close(self.0) }
    }
}
pub(crate) fn rc(n: i32) -> Result<i32> {
    if n < 0 {
        Err(std::io::Error::from_raw_os_error(-n).into())
    } else {
        Ok(n)
    }
}
impl Object {
    pub(crate) fn from_bytes(image: &[u8]) -> Result<Self> {
        let obj = unsafe {
            b::bpf_object__open_mem(image.as_ptr().cast(), image.len() as _, ptr::null())
        };
        let err = unsafe { b::libbpf_get_error(obj.cast()) };
        rc(err as i32)?;
        ensure!(!obj.is_null(), "open XDP object");
        Ok(Self(obj))
    }
    pub(crate) fn map(&self, name: &CStr) -> Result<*mut b::bpf_map> {
        let map = unsafe { b::bpf_object__find_map_by_name(self.0, name.as_ptr()) };
        ensure!(!map.is_null(), "no map {name:?}");
        Ok(map)
    }
    pub(crate) fn resize(&self, name: &CStr, n: u32) -> Result<()> {
        rc(unsafe { b::bpf_map__set_max_entries(self.map(name)?, n) })?;
        Ok(())
    }
    pub(crate) fn fd(&self, name: &CStr, bytes: usize) -> Result<i32> {
        let m = self.map(name)?;
        ensure!(
            unsafe { b::bpf_map__value_size(m) } as usize == bytes
                && unsafe { b::bpf_map__key_size(m) } == 4,
            "map ABI mismatch"
        );
        rc(unsafe { b::bpf_map__fd(m) })
    }
}
#[repr(C)]
#[derive(Default)]
struct Settings {
    idle_ns: u64,
    slots: u32,
    choices: u32,
    endpoints: u32,
    active: u32,
}
#[repr(C)]
#[derive(Copy, Clone, Default, Debug)]
pub struct Counts {
    pub fresh: u64,
    pub kept: u64,
    pub passed: u64,
    pub redirect_failed: u64,
}

pub fn vacant(index: u32, mode: &Mode) -> Result<()> {
    // Query every mode. An exclusive kernel link also closes the check/attach race.
    let mut info: b::bpf_xdp_query_opts = unsafe { std::mem::zeroed() };
    info.sz = size_of::<b::bpf_xdp_query_opts>() as _;
    rc(unsafe { b::bpf_xdp_query(index as i32, 0, &mut info) })?;
    ensure!(
        info.attach_mode == 0
            && (info.prog_id | info.drv_prog_id | info.hw_prog_id | info.skb_prog_id) == 0,
        "ifindex {index}: XDP occupied, leaving existing program intact"
    );
    if *mode == Mode::Native {
        ensure!(
            info.feature_flags & NETDEV_XDP_ACT_REDIRECT != 0,
            "ifindex {index} does not report native redirect"
        );
    }
    Ok(())
}

pub struct Xdp {
    links: BTreeMap<u32, OwnedFd>,
    obj: Object,
    cfg: Settings,
    prev: Vec<u32>,
}
impl Xdp {
    pub fn prepare(cpus: &Set, flow: &Flow, picks: &[u32]) -> Result<Self> {
        let obj = Object::from_bytes(OBJ)?;
        obj.resize(c"rf_slots", flow.slots)?;
        obj.resize(c"rf_cpus", *cpus.last().context("empty cpus")? + 1)?;
        obj.resize(c"rf_choices", flow.choices)?;
        rc(unsafe { b::bpf_object__load(obj.0) }).context("load XDP eBPF")?;
        let fd = obj.fd(c"rf_cpus", size_of::<u32>())?;
        for c in cpus {
            rc(unsafe {
                b::bpf_map_update_elem(
                    fd,
                    ptr::from_ref(c).cast(),
                    ptr::from_ref(&flow.queue_size).cast(),
                    0,
                )
            })?;
        }
        let mut x = Self {
            links: BTreeMap::new(),
            obj,
            cfg: Settings {
                idle_ns: flow.idle_ms * 1_000_000,
                slots: flow.slots,
                choices: flow.choices,
                endpoints: u32::from(flow.key == Key::Endpoints),
                active: 0,
            },
            prev: Vec::new(),
        };
        x.update(picks)?;
        Ok(x)
    }
    pub fn reconcile(
        &mut self,
        dev: &crate::device::Devices,
        mode: &Mode,
        journal: &mut crate::device::Journal,
    ) -> Result<()> {
        self.links
            .retain(|id, _| dev.queues.keys().any(|name| dev.ports[name] == *id));
        for name in dev.queues.keys() {
            let id = dev.ports[name];
            if self.links.contains_key(&id) {
                continue;
            }
            if let Err(e) = self.link(id, mode) {
                eprintln!("XDP waiting for {name}: {e:#}");
                continue;
            }
            if let Err(e) = journal.suspend_rps(dev, name) {
                self.links.remove(&id);
                return Err(e);
            }
            info!("XDP attached {name} ifindex={id}");
        }
        Ok(())
    }
    fn link(&mut self, index: u32, mode: &Mode) -> Result<()> {
        vacant(index, mode)?;
        let prog =
            unsafe { b::bpf_object__find_program_by_name(self.obj.0, c"router_route".as_ptr()) };
        ensure!(!prog.is_null(), "no program");
        let mut opt: b::bpf_link_create_opts = unsafe { std::mem::zeroed() };
        opt.sz = size_of::<b::bpf_link_create_opts>() as _;
        opt.flags = match mode {
            Mode::Generic => b::XDP_FLAGS_SKB_MODE,
            Mode::Native => b::XDP_FLAGS_DRV_MODE,
            Mode::Rps => anyhow::bail!("RPS does not attach XDP"),
        };
        let fd = rc(unsafe {
            b::bpf_link_create(b::bpf_program__fd(prog), index as i32, b::BPF_XDP, &opt)
        })?;
        self.links
            .insert(index, unsafe { OwnedFd::from_raw_fd(fd) });
        Ok(())
    }
    pub fn activate(&mut self) -> Result<()> {
        let fd = self.obj.fd(c"rf_settings", size_of::<Settings>())?;
        self.cfg.active = 1;
        rc(unsafe {
            b::bpf_map_update_elem(
                fd,
                ptr::from_ref(&0u32).cast(),
                ptr::from_ref(&self.cfg).cast(),
                0,
            )
        })?;
        Ok(())
    }
    pub fn update(&mut self, picks: &[u32]) -> Result<()> {
        ensure!(picks.len() == self.cfg.choices as usize, "choice length");
        let fd = self.obj.fd(c"rf_choices", size_of::<u32>())?;
        for (j, c) in picks.iter().enumerate() {
            if self.prev.get(j) != Some(c) {
                rc(unsafe {
                    b::bpf_map_update_elem(
                        fd,
                        ptr::from_ref(&(j as u32)).cast(),
                        ptr::from_ref(c).cast(),
                        0,
                    )
                })?;
            }
        }
        self.prev = picks.to_vec();
        Ok(())
    }
    pub fn stats(&self) -> Result<Counts> {
        let fd = self.obj.fd(c"rf_counts", size_of::<Counts>())?;
        let count = rc(unsafe { b::libbpf_num_possible_cpus() })?;
        ensure!(count > 0, "possible CPUs unavailable");
        let mut values = vec![Counts::default(); count as usize];
        rc(unsafe {
            b::bpf_map_lookup_elem(fd, ptr::from_ref(&0u32).cast(), values.as_mut_ptr().cast())
        })?;
        let mut total = Counts::default();
        for v in values {
            total.fresh += v.fresh;
            total.kept += v.kept;
            total.passed += v.passed;
            total.redirect_failed += v.redirect_failed;
        }
        Ok(total)
    }
}

//! TCX and socket hooks are owned by the daemon through link fds.
use crate::{
    route::Routing,
    xdp::{rc, Object},
};
use anyhow::{ensure, Context, Result};
use libbpf_sys as b;
use std::{
    ffi::CStr,
    fs,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr,
};
const ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fast.bpf.o"));
pub struct Fast {
    _links: Vec<OwnedFd>,
    obj: Object,
}
fn put(fd: i32, k: u32, v: [u32; 4]) -> Result<()> {
    rc(unsafe { b::bpf_map_update_elem(fd, (&k as *const u32).cast(), v.as_ptr().cast(), 0) })?;
    Ok(())
}
fn timeout(name: &str) -> Result<u32> {
    let value = fs::read_to_string(format!("/proc/sys/net/netfilter/nf_conntrack_{name}"))?;
    value
        .trim()
        .parse::<u32>()?
        .checked_mul(1000)
        .context("conntrack timeout out of range")
}
impl Fast {
    pub fn open(r: &Routing) -> Result<Option<Self>> {
        let comm = r.local_output && !r.exclude_processes.is_empty();
        if !r.fast_path && !comm {
            return Ok(None);
        }
        let raw =
            unsafe { b::bpf_object__open_mem(ELF.as_ptr().cast(), ELF.len() as _, ptr::null()) };
        rc(unsafe { b::libbpf_get_error(raw.cast()) } as i32)?;
        ensure!(!raw.is_null(), "open forwarding object");
        let obj = Object(raw);
        let prog = |name: &CStr, on: bool| -> Result<_> {
            let p = unsafe { b::bpf_object__find_program_by_name(raw, name.as_ptr()) };
            ensure!(!p.is_null(), "missing {name:?}");
            rc(unsafe { b::bpf_program__set_autoload(p, on) })?;
            Ok(p)
        };
        let tc = prog(c"rr_forward", r.fast_path)?;
        let socket = prog(c"exclude_comm", comm)?;
        obj.resize(c"rr_comm", u32::try_from(r.exclude_processes.len())?.max(1))?;
        rc(unsafe { b::bpf_object__load(raw) }).context("load routing BPF")?;
        let (tcp, udp) = if r.fast_path {
            (
                timeout("tcp_timeout_established")?,
                timeout("udp_timeout_stream")?,
            )
        } else {
            (0, 0)
        };
        put(
            obj.fd(c"rr_cfg", 16)?,
            0,
            [r.index(&r.lan)?, r.mark_shift, tcp, udp],
        )?;
        let mut links = Vec::new();
        let mut link = |p, dev, kind| -> Result<()> {
            let fd =
                rc(unsafe { b::bpf_link_create(b::bpf_program__fd(p), dev, kind, ptr::null()) })?;
            links.push(unsafe { OwnedFd::from_raw_fd(fd) });
            Ok(())
        };
        if comm {
            let map = obj.map(c"rr_comm")?;
            ensure!(
                unsafe { b::bpf_map__key_size(map) == 16 && b::bpf_map__value_size(map) == 4 },
                "comm ABI"
            );
            let fd = rc(unsafe { b::bpf_map__fd(map) })?;
            for name in &r.exclude_processes {
                let mut key = [0u8; 16];
                key[..name.len()].copy_from_slice(name.as_bytes());
                rc(unsafe {
                    b::bpf_map_update_elem(fd, key.as_ptr().cast(), (&1u32 as *const u32).cast(), 0)
                })?;
            }
            let root = fs::File::open("/sys/fs/cgroup")?;
            link(socket, root.as_raw_fd(), b::BPF_CGROUP_INET_SOCK_CREATE)
                .context("attach socket hook")?;
        }
        if r.fast_path {
            for (name, table, id) in std::iter::once((&r.lan, 0, 0))
                .chain(r.outputs.values().map(|o| (&o.interface, o.table, o.id)))
            {
                let read = |field: &str| -> Result<u32> {
                    Ok(
                        fs::read_to_string(format!("/sys/class/net/{name}/{field}"))?
                            .trim()
                            .parse()?,
                    )
                };
                let ty = read("type")?;
                if !matches!(ty, 1 | 65534) {
                    eprintln!("normal stack only for {name}");
                    continue;
                }
                let i = r.index(name)?;
                let data = [i, u32::from(ty == 65534), read("mtu")?, table];
                if id != 0 {
                    put(obj.fd(c"rr_out", 16)?, id, data)?;
                }
                put(obj.fd(c"rr_in", 16)?, i, data)?;
                link(tc, i as i32, b::BPF_TCX_INGRESS)
                    .with_context(|| format!("TCX ingress {name}"))?;
            }
        }
        Ok(Some(Self { obj, _links: links }))
    }
    pub fn stats(&self) -> Result<()> {
        let mut values = vec![[0u64; 4]; rc(unsafe { b::libbpf_num_possible_cpus() })? as usize];
        rc(unsafe {
            b::bpf_map_lookup_elem(
                self.obj.fd(c"rr_stats", 32)?,
                (&0u32 as *const u32).cast(),
                values.as_mut_ptr().cast(),
            )
        })?;
        let mut sums = [0u64; 4];
        for row in values {
            for (i, n) in row.into_iter().enumerate() {
                sums[i] = sums[i].wrapping_add(n);
            }
        }
        let [hits, nat, slow, errors] = sums;
        eprintln!("TCX hits={hits} nat={nat} slow={slow} errors={errors}");
        ensure!(errors == 0, "TCX packet modification failed");
        Ok(())
    }
}

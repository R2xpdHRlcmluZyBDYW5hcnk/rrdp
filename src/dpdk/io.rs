//! Each (port, direction) has exactly one owner. A burst exclusively
//! owns every mbuf until the PMD accepts its prefix or Drop frees the rest.
use super::{
    forward::{Action, Engine},
    Neighbors, Ports,
};
use anyhow::{bail, ensure, Context, Result};
use std::{
    ffi::{c_char, c_int, c_void, CString},
    ptr,
    sync::{mpsc::Receiver, Arc, RwLock},
    time::{Duration, Instant},
};

type Mbuf = *mut c_void;
const N: usize = 32;
unsafe extern "C" {
    fn rte_thread_register() -> c_int;
    fn rte_thread_unregister();
    fn rte_eal_init(n: c_int, argv: *mut *mut c_char) -> c_int;
    fn rte_eal_cleanup() -> c_int;
    fn rte_pktmbuf_pool_create(
        name: *const c_char,
        n: u32,
        cache: u32,
        priv_size: u16,
        room: u16,
        socket: c_int,
    ) -> Mbuf;
    fn rte_eth_dev_get_port_by_name(name: *const c_char, id: *mut u16) -> c_int;
    fn rte_eth_dev_close(id: u16) -> c_int;
    fn rte_eth_dev_stop(id: u16) -> c_int;
    fn rte_eth_promiscuous_enable(id: u16) -> c_int;
    fn rte_eth_allmulticast_enable(id: u16) -> c_int;
    fn rr_port(id: u16, pool: Mbuf, driver: *const c_char, mac: *const u8) -> c_int;
    fn rr_rx(id: u16, p: *mut Mbuf, n: u16) -> u16;
    fn rr_tx(id: u16, p: *mut Mbuf, n: u16) -> u16;
    fn rr_data(p: Mbuf, len: *mut u16) -> *mut u8;
    fn rr_free(p: Mbuf);
}

pub(super) struct Device {
    ids: Vec<u16>,
    wake: [super::idle::Sources; 2],
}
impl Drop for Device {
    fn drop(&mut self) {
        self.wake = Default::default();
        unsafe {
            for &id in self.ids.iter().rev() {
                rte_eth_dev_stop(id);
                rte_eth_dev_close(id);
            }
            rte_eal_cleanup();
        }
    }
}
struct Burst {
    buf: [Mbuf; N],
    count: usize,
}
impl Burst {
    fn empty() -> Self {
        Self {
            buf: [ptr::null_mut(); N],
            count: 0,
        }
    }
    fn rx(id: u16) -> Self {
        let mut b = Self::empty();
        b.count = unsafe { rr_rx(id, b.buf.as_mut_ptr(), N as u16) } as usize;
        b
    }
    fn push(&mut self, p: Mbuf) {
        self.buf[self.count] = p;
        self.count += 1;
    }
    fn flush(&mut self, id: u16) -> usize {
        let mut sent = 0;
        for _ in 0..4 {
            if sent == self.count {
                break;
            }
            let n = unsafe {
                rr_tx(
                    id,
                    self.buf[sent..].as_mut_ptr(),
                    (self.count - sent) as u16,
                )
            } as usize;
            self.buf[sent..sent + n].fill(ptr::null_mut());
            sent += n;
            if n == 0 {
                std::hint::spin_loop();
            }
        }
        self.count - sent
    }
}
impl Drop for Burst {
    fn drop(&mut self) {
        for &p in &self.buf[..self.count] {
            if !p.is_null() {
                unsafe { rr_free(p) }
            }
        }
    }
}

use std::sync::atomic::{AtomicBool, Ordering};
pub(super) struct Job {
    pub engine: Engine,
    pub revision: Arc<RwLock<u64>>,
    pub updates: Receiver<Neighbors>,
    pub sides: std::ops::Range<usize>,
    pub stop: Arc<AtomicBool>,
}
struct End(Arc<AtomicBool>);
impl Drop for End {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}
struct Registered;
impl Drop for Registered {
    fn drop(&mut self) {
        unsafe { rte_thread_unregister() }
    }
}

impl Device {
    pub(super) fn open(
        ports: &Ports,
        names: &[String; 2],
        cpus: &crate::policy::Set,
    ) -> Result<Self> {
        let packet = ports.backend == super::Backend::AfPacket;
        let list = cpus
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let mut args = vec![
            "rrdp".into(),
            // A logical DPDK ID owns caches, never a physical CPU. Both
            // pollers stay schedulable across the entire effective mask.
            format!("--lcores=0@({list})"),
            "--no-telemetry".into(),
            "--no-shconf".into(),
            "--file-prefix=rr_dpdk".into(),
        ];
        if packet {
            args.extend([
                "--no-pci".into(),
                "--no-huge".into(),
                "-m".into(),
                "128".into(),
            ]);
        } else {
            args.extend([
                "--iova-mode=pa".into(),
                "--huge-dir=/dev/hugepages".into(),
                "-m".into(),
                "128".into(),
            ]);
        }
        let mut devs = Vec::new();
        for (i, addr) in ports.wire.iter().enumerate() {
            if packet {
                let k = format!("net_af_packet{i}");
                args.push(format!(
                    "--vdev={k},iface={addr},ignore_outgoing=1,framecnt=2048"
                ));
                devs.push((k, c"net_af_packet"));
            } else {
                args.push(format!("--allow={addr}"));
                devs.push((addr.clone(), c"net_r8169"));
            }
        }
        for (i, name) in names.iter().enumerate() {
            let k = format!("net_tap{i}");
            args.push(format!("--vdev={k},iface={name},mac={}", ports.mac[i]));
            devs.push((k, c"net_tap"));
        }
        let mut storage = args
            .into_iter()
            .map(|mut arg| {
                arg.push('\0');
                arg.into_bytes()
            })
            .collect::<Vec<_>>();
        let mut argv = storage
            .iter_mut()
            .map(|s| s.as_mut_ptr().cast::<c_char>())
            .collect::<Vec<_>>();
        argv.push(ptr::null_mut());
        ensure!(
            unsafe { rte_eal_init(storage.len() as c_int, argv.as_mut_ptr()) } >= 0,
            "DPDK EAL initialization failed"
        );
        let mut result = Self {
            ids: vec![],
            wake: Default::default(),
        };
        let pool = unsafe { rte_pktmbuf_pool_create(c"rr_pool".as_ptr(), 16383, 128, 0, 2304, -1) };
        ensure!(!pool.is_null(), "DPDK mbuf pool");
        for (index, (name, driver)) in devs.iter().enumerate() {
            let mut id = 0;
            let mac = super::mac(&ports.mac[index % 2]).context("invalid MAC")?;
            let n = CString::new(name.as_str())?;
            let rc = unsafe { rte_eth_dev_get_port_by_name(n.as_ptr(), &mut id) };
            ensure!(
                rc == 0 && !result.ids.contains(&id),
                "missing or duplicate DPDK port {name} ({rc})"
            );
            let rc = unsafe { rr_port(id, pool, driver.as_ptr(), mac.as_ptr()) };
            ensure!(
                rc == 0 || (rc == 1 && index < 2),
                "cannot start {name}: {rc}"
            );
            result.ids.push(id);
            // A TAP RX packet is a Linux *outbound* frame, addressed to a peer.
            // R8169 cannot program a cloned address. Restrict ingress to
            // the configured unicast MAC in software before parsing any frame.
            if index >= 2 || rc == 1 {
                ensure!(
                    unsafe { rte_eth_promiscuous_enable(id) } == 0,
                    "promiscuous mode unavailable"
                );
            } else if !packet {
                ensure!(unsafe { rte_eth_allmulticast_enable(id) } == 0, "multicast");
            }
        }
        if packet {
            for (side, source) in result.wake.iter_mut().enumerate() {
                *source =
                    super::idle::Sources::open(&ports.wire[side], &names[crate::rules::peer(side)])
                        .unwrap_or_default();
            }
        }
        Ok(result)
    }

    pub(super) fn secondary(&self, job: Job) -> Result<()> {
        let _signal = End(job.stop.clone());
        // Inherit the EAL thread's full allowed mask, allocate a distinct
        // logical ID for the per-thread mbuf cache.
        unsafe {
            ensure!(rte_thread_register() == 0, "DPDK WAN thread registration");
        }
        let _registered = Registered;
        self.poll(job)
    }
    pub(super) fn poll(&self, job: Job) -> Result<()> {
        let Job {
            mut engine,
            revision,
            updates,
            sides,
            stop,
        } = job;
        let _signal = End(stop.clone());
        let owner = sides.start;
        let mut idle = super::idle::Wait::new(&self.wake[sides.clone()]);
        let mut counts = [0u64; 6];
        let mut neighbors = Neighbors::default();
        let mut last = Instant::now();
        let mut fresh = last;
        let mut ticks = 0u32;
        loop {
            if ticks & 255 == 0 {
                if stop.load(Ordering::Acquire) {
                    return Ok(());
                }
                loop {
                    match updates.try_recv() {
                        Ok(n) => {
                            neighbors = n;
                            fresh = Instant::now();
                        }
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                            if stop.load(Ordering::Acquire) {
                                return Ok(());
                            }
                            bail!("control plane stopped")
                        }
                        Err(_) => break,
                    }
                }
                if fresh.elapsed() > Duration::from_secs(2) {
                    neighbors.clear()
                }
                if last.elapsed() >= Duration::from_secs(1) {
                    let [rx, direct, host, deny, local, unsent] = counts;
                    let cpu = unsafe { libc::sched_getcpu() };
                    info!("DPDK rx={rx} direct={direct} host={host} deny={deny} local={local} unsent={unsent} owner={owner} cpu={cpu}");
                    last = Instant::now();
                }
            }
            ticks = ticks.wrapping_add(1);
            let mut work = false;
            for side in sides.clone() {
                // Owner of RX(i) also owns TX(i^1), TAP TX(i) and TAP RX(i^1).
                // Both sources of physical egress therefore use the same thread.
                let other = crate::rules::peer(side);
                let mut from_host = Burst::rx(self.ids[other + 2]);
                work |= from_host.count != 0;
                counts[4] += from_host.count as u64;
                counts[5] += from_host.flush(self.ids[other]) as u64;
                let mut input = Burst::rx(self.ids[side]);
                if input.count == 0 {
                    continue;
                }
                work = true;
                counts[0] += input.count as u64;
                let mut direct = Burst::empty();
                let mut host = Burst::empty();
                let rev = revision.read().expect("policy publication lock");
                engine.sync(*rev)?;
                for p in &mut input.buf[..input.count] {
                    let mut len = 0;
                    let data = unsafe { rr_data(*p, &mut len) };
                    if data.is_null() {
                        counts[3] += 1;
                        continue;
                    }
                    let frame = unsafe { std::slice::from_raw_parts_mut(data, len.into()) };
                    match engine.process(side, frame, &neighbors)? {
                        Action::Wire(out) => {
                            ensure!(out == other);
                            direct.push(*p);
                            counts[1] += 1;
                        }
                        Action::Host => {
                            host.push(*p);
                            counts[2] += 1;
                        }
                        Action::Drop => {
                            counts[3] += 1;
                            continue;
                        }
                    }
                    *p = ptr::null_mut();
                }
                drop(rev);
                counts[5] += direct.flush(self.ids[other]) as u64;
                counts[5] += host.flush(self.ids[side + 2]) as u64;
            }
            if idle.after_round(work) {
                ticks = 0;
            }
        }
    }
}

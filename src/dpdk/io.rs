//! Each (port, queue, direction) has exactly one owner. A burst exclusively
//! owns every mbuf until the PMD accepts its prefix or Drop frees the rest.
use super::{
    forward::{Action, Engine},
    Budget, Layout, Neighbors, Ports,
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
    fn rte_vdev_init(name: *const c_char, args: *const c_char) -> c_int;
    fn rte_vdev_uninit(name: *const c_char) -> c_int;
    fn rr_capacity(id: u16, driver: *const c_char) -> c_int;
    fn rr_port(id: u16, pool: Mbuf, mac: *const u8, queues: u16, rx: u16) -> c_int;
    fn rr_rx(id: u16, q: u16, p: *mut Mbuf, n: u16) -> u16;
    fn rr_tx(id: u16, q: u16, p: *mut Mbuf, n: u16) -> u16;
    fn rr_data(p: Mbuf, len: *mut u16) -> *mut u8;
    fn rr_free(p: Mbuf);
}

pub(super) struct Device {
    ids: Vec<u16>,
    started: usize,
    pci: Vec<u16>,
    virtuals: Vec<CString>,
    wake: [super::idle::Sources; 2],
}
impl Device {
    // Workers are not published until the entire layout has succeeded.
    // The vdev remove callback closes and releases its own ethdev. PCI
    // ports stay attached to EAL and can be reconfigured after stop.
    fn reset(&mut self) -> Result<()> {
        self.wake = Default::default();
        while self.started != 0 {
            let id = self.ids[self.started - 1];
            ensure!(unsafe { rte_eth_dev_stop(id) } == 0, "stop DPDK port {id}");
            self.started -= 1;
        }
        while let Some(name) = self.virtuals.last() {
            ensure!(
                unsafe { rte_vdev_uninit(name.as_ptr()) } == 0,
                "remove {name:?}"
            );
            self.virtuals.pop();
        }
        self.ids.clear();
        Ok(())
    }
    fn attach(&mut self, name: &std::ffi::CStr, args: String) -> Result<bool> {
        let args = CString::new(args)?;
        if unsafe { rte_vdev_init(name.as_ptr(), args.as_ptr()) } != 0 {
            return Ok(false);
        }
        self.virtuals.push(name.to_owned());
        Ok(true)
    }
    fn packet(
        &mut self,
        name: &std::ffi::CStr,
        wire: &str,
        queues: u16,
        mut frames: u16,
    ) -> Result<bool> {
        let mut options = format!("iface={wire},ignore_outgoing=1");
        if queues > 1 {
            options.push_str(&format!(",qpairs={queues},fanout_mode=flow"));
        }
        while frames >= 256 {
            for bypass in [1, 0] {
                if self.attach(
                    name,
                    format!("{options},framecnt={frames},qdisc_bypass={bypass}"),
                )? {
                    eprintln!(
                        "DPDK {name:?} queues={queues} frames={frames} qdisc_bypass={bypass}"
                    );
                    return Ok(true);
                }
            }
            frames /= 2;
        }
        Ok(false)
    }
}
impl Drop for Device {
    fn drop(&mut self) {
        if let Err(e) = self.reset() {
            eprintln!("DPDK cleanup: {e:#}");
        }
        unsafe {
            for &id in &self.pci {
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
    fn rx(id: u16, q: u16) -> Self {
        let mut b = Self::empty();
        b.count = unsafe { rr_rx(id, q, b.buf.as_mut_ptr(), N as u16) } as usize;
        b
    }
    fn push(&mut self, p: Mbuf) {
        self.buf[self.count] = p;
        self.count += 1;
    }
    fn flush(&mut self, id: u16, q: u16) -> usize {
        let mut sent = 0;
        for _ in 0..4 {
            if sent == self.count {
                break;
            }
            let n = unsafe {
                rr_tx(
                    id,
                    q,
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
    pub started: std::sync::mpsc::Sender<()>,
    pub owner: usize,
    pub queue: u16,
    pub cpu: Option<u32>,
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
        mut layout: Layout,
        budget: Budget,
    ) -> Result<(Self, Layout)> {
        let packet = ports.backend == super::Backend::AfPacket;
        let list = cpus
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let mut args = vec![
            "rrdp".into(),
            // A logical DPDK ID owns caches, never a physical CPU. The main
            // worker spawns all peers before pinning its own thread.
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
                budget.eal.to_string(),
            ]);
        } else {
            args.extend([
                "--iova-mode=pa".into(),
                "--legacy-mem".into(),
                "--huge-dir=/dev/hugepages".into(),
                "-m".into(),
                budget.eal.to_string(),
            ]);
            args.extend(ports.wire.iter().map(|addr| format!("--allow={addr}")));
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
            started: 0,
            virtuals: vec![],
            pci: vec![],
            wake: Default::default(),
        };
        // Leave space for descriptors and the TAP PMD in a smaller heap.
        let mut buffers = if budget.eal >= 128 { 16383 } else { 8191 };
        let pool = loop {
            let ptr =
                unsafe { rte_pktmbuf_pool_create(c"rr_pool".as_ptr(), buffers, 128, 0, 2304, -1) };
            if !ptr.is_null() {
                break ptr;
            }
            ensure!(buffers > 4095, "DPDK mbuf pool");
            buffers /= 2;
        };
        // Budget a cache and burst headroom for each queue. PCI is already
        // limited to two queues and needs room for pending descriptors.
        let max_queues = ((buffers + 1) / 256) as u16;
        if layout.queues > max_queues {
            layout = layout.reduce(max_queues);
        }
        eprintln!(
            "DPDK EAL={} MiB mbufs={buffers} queues={}",
            budget.eal, layout.queues
        );
        loop {
            let frames = budget
                .frames(layout, packet)
                .context("queue memory budget")?;
            let Some(limit) = result.configure(ports, names, pool, layout.queues, frames)? else {
                break;
            };
            ensure!(layout.queues > 1, "cannot start base DPDK ports");
            result.reset()?;
            let next = layout.reduce(limit);
            eprintln!("DPDK queue fallback {} -> {}", layout.queues, next.queues);
            layout = next;
        }
        if packet {
            for (side, source) in result.wake.iter_mut().enumerate() {
                *source = super::idle::Sources::open(
                    &ports.wire[side],
                    &names[crate::rules::peer(side)],
                    layout.queues,
                )
                .unwrap_or_default();
            }
        }
        Ok((result, layout))
    }

    // None means ready. A smaller advertised limit or zero (probe failed)
    // requests a clean retry. Identity and isolation errors are always fatal.
    fn configure(
        &mut self,
        ports: &Ports,
        names: &[String; 2],
        pool: Mbuf,
        queues: u16,
        frames: u16,
    ) -> Result<Option<u16>> {
        let packet = ports.backend == super::Backend::AfPacket;
        let mut limit = queues;
        for (index, iface) in ports.wire.iter().chain(names).enumerate() {
            let (name, driver) = if index >= 2 {
                let tap = CString::new(format!("net_tap{}", index - 2))?;
                if !self.attach(&tap, format!("iface={iface},mac={}", ports.mac[index - 2]))? {
                    bail!("cannot create TAP {iface}")
                }
                (tap, c"net_tap")
            } else if packet {
                let dev = CString::new(format!("net_af_packet{index}"))?;
                if !self.packet(&dev, iface, queues, frames)? {
                    ensure!(queues > 1, "cannot create AF_PACKET on {iface}");
                    return Ok(Some(0));
                }
                (dev, c"net_af_packet")
            } else {
                (CString::new(iface.as_str())?, c"net_r8169")
            };
            let mut id = 0;
            let rc = unsafe { rte_eth_dev_get_port_by_name(name.as_ptr(), &mut id) };
            ensure!(
                rc == 0 && !self.ids.contains(&id),
                "missing or duplicate port {name:?} ({rc})"
            );
            let cap = unsafe { rr_capacity(id, driver.as_ptr()) };
            ensure!(
                cap > 0,
                "unusable or unexpected driver for {name:?} ({cap})"
            );
            if index < 2 && !packet && !self.pci.contains(&id) {
                self.pci.push(id);
            }
            self.ids.push(id);
            limit = limit.min(cap as u16);
        }
        if limit < queues {
            return Ok(Some(limit));
        }
        for (index, &id) in self.ids.iter().enumerate() {
            let mac = super::mac(&ports.mac[index % 2]).context("invalid MAC")?;
            let start = |rx| unsafe { rr_port(id, pool, mac.as_ptr(), queues, rx) };
            let rc = if !packet && index < 2 {
                let rc = start(1024);
                if rc < 0 {
                    eprintln!("DPDK port {id} RX depth fallback ({rc})");
                    start(512)
                } else {
                    rc
                }
            } else {
                start(512)
            };
            if rc >= 0 {
                self.started += 1;
            }
            if rc < 0 || rc == 2 {
                ensure!(queues > 1, "cannot start port {id} ({rc})");
                eprintln!("DPDK port {id} rejected {queues} queue pairs ({rc})");
                return Ok(Some(0));
            }
            ensure!(
                rc == 0 || (rc == 1 && index < 2 && !packet),
                "unexpected port MAC"
            );
            // TAP RX carries outbound host frames addressed to a peer. A
            // cloned R8169 MAC still needs the software destination check.
            if index >= 2 || rc == 1 {
                ensure!(
                    unsafe { rte_eth_promiscuous_enable(id) } == 0,
                    "promiscuous mode unavailable"
                );
            } else if !packet {
                ensure!(unsafe { rte_eth_allmulticast_enable(id) } == 0, "multicast");
            }
        }
        Ok(None)
    }

    pub(super) fn secondary(&self, job: Job) -> Result<()> {
        let _signal = End(job.stop.clone());
        // Inherit the EAL thread's full allowed mask, allocate a distinct
        // logical ID for the per-thread mbuf cache.
        unsafe {
            ensure!(rte_thread_register() == 0, "DPDK worker registration");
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
            started,
            owner,
            queue,
            cpu,
            stop,
        } = job;
        let _signal = End(stop.clone());
        if let Some(cpu) = cpu {
            ensure!(
                (cpu as usize) < libc::CPU_SETSIZE as usize,
                "CPU index out of range"
            );
            // Target the calling thread only. Other services and the control loop
            // keep their original masks and normal scheduling policy.
            unsafe {
                let mut set: libc::cpu_set_t = std::mem::zeroed();
                libc::CPU_SET(cpu as usize, &mut set);
                if libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set) != 0 {
                    return Err(std::io::Error::last_os_error()).context("bind queue worker");
                }
            }
        }
        info!("DPDK worker owner={owner} queue={queue} cpu={cpu:?} sides={sides:?}");
        let mut idle = super::idle::Wait::new(&self.wake[sides.clone()], cpu.is_some());
        started
            .send(())
            .context("control stopped during queue setup")?;
        drop(started);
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
                    info!("DPDK rx={rx} direct={direct} host={host} deny={deny} local={local} unsent={unsent} owner={owner} cpu={cpu} queue={queue}");
                    last = Instant::now();
                }
            }
            ticks = ticks.wrapping_add(1);
            let mut work = false;
            for side in sides.clone() {
                // On this queue, RX(i) also owns TX(i^1), TAP TX(i) and TAP RX(i^1).
                // This keeps the physical TX queue single-writer.
                let other = crate::rules::peer(side);
                let mut from_host = Burst::rx(self.ids[other + 2], queue);
                if from_host.count != 0 {
                    work = true;
                    counts[4] += from_host.count as u64;
                    counts[5] += from_host.flush(self.ids[other], queue) as u64;
                }
                let mut input = Burst::rx(self.ids[side], queue);
                if input.count == 0 {
                    continue;
                }
                work = true;
                counts[0] += input.count as u64;
                let mut host = Burst::empty();
                let mut direct = 0;
                let rev = revision.read().expect("policy publication lock");
                engine.sync(*rev)?;
                // Compact direct packets into their original burst. Any
                // displaced drops stay owned by its tail, including on error.
                for i in 0..input.count {
                    let p = input.buf[i];
                    let mut len = 0;
                    let data = unsafe { rr_data(p, &mut len) };
                    if data.is_null() {
                        counts[3] += 1;
                        continue;
                    }
                    let frame = unsafe { std::slice::from_raw_parts_mut(data, len.into()) };
                    match engine.process(side, frame, &neighbors)? {
                        Action::Wire(out) => {
                            ensure!(out == other);
                            input.buf.swap(direct, i);
                            direct += 1;
                            counts[1] += 1;
                        }
                        Action::Host => {
                            host.push(p);
                            input.buf[i] = ptr::null_mut();
                            counts[2] += 1;
                        }
                        Action::Drop => {
                            counts[3] += 1;
                        }
                    }
                }
                drop(rev);
                let total = input.count;
                input.count = direct;
                counts[5] += input.flush(self.ids[other], queue) as u64;
                input.count = total;
                if host.count != 0 {
                    counts[5] += host.flush(self.ids[side + 2], queue) as u64;
                }
            }
            // Give a sibling hardware thread execution slots between empty
            // polls. Do not delay a productive round or yield the timeslice.
            if !work && cpu.is_some() {
                std::hint::spin_loop();
            }
            if idle.after_round(work) {
                ticks = 0;
            }
        }
    }
}

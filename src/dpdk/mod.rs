//! Two physical PMDs and same-name Linux TAPs. The latter retain host
//! socket identity, neighbor discovery, relays and virtual/tunnel egress.
mod forward;
mod idle;
mod io;
mod irq;
mod maps;
mod prepare;
use crate::{
    endpoint::words,
    policy::Config,
    route::{iface, Runtime},
};
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use std::{
    collections::HashMap, net::IpAddr, path::Path, process::Command, sync::mpsc, thread,
    time::Duration,
};

// A single-queue pair has one owner per direction, or one for both.
// With multiple queue pairs, each worker owns a queue on all four ports.
#[derive(Clone, Copy, Debug)]
struct Layout {
    workers: usize,
    queues: u16,
}
impl Layout {
    fn new(count: usize) -> Result<Self> {
        ensure!(count > 0, "empty CPU pool");
        // Both backends share the TAP limit. Each PMD can lower it.
        let workers = count.min(64);
        Ok(Self {
            workers,
            queues: workers as u16,
        })
    }

    fn reduce(self, supported: u16) -> Self {
        assert!(self.queues > 1);
        let queues = if (1..self.queues).contains(&supported) {
            supported
        } else {
            self.queues.div_ceil(2)
        };
        Self {
            queues,
            workers: usize::from(queues.max(2)),
        }
    }

    fn assignment(self, owner: usize) -> (u16, std::ops::Range<usize>) {
        assert!(owner < self.workers);
        if self.queues == 1 && self.workers == 2 {
            (0, owner..owner + 1)
        } else {
            (owner as u16, 0..2)
        }
    }
}

// Ring pages live outside the EAL heap. Reserve room for the control plane,
// maps and worker stacks before sizing the four 2048-byte RX/TX rings per
// queue. Actual allocations are also constrained by RLIMIT_AS and systemd.
#[derive(Clone, Copy)]
struct Budget {
    mib: u64,
    eal: u64,
    reserve: u64,
}
impl Budget {
    fn new(bytes: u64, sessions: u32) -> Result<Self> {
        let mib = bytes >> 20;
        let reserve = 64 + u64::from(sessions).div_ceil(1024);
        let eal = if mib >= reserve + 224 { 128 } else { 64 };
        ensure!(
            mib >= reserve + eal + 8,
            "insufficient memory for base DPDK configuration ({mib} MiB budget)"
        );
        Ok(Self { mib, eal, reserve })
    }
    fn frames(self, layout: Layout, packet: bool) -> Option<u16> {
        let spare = self
            .mib
            .checked_sub(self.eal + self.reserve + 4 * layout.workers as u64)?;
        if !packet {
            return Some(0);
        }
        let q = u64::from(layout.queues);
        [4096u16, 2048, 1024, 512, 256].into_iter().find(|&n| {
            let total = q * u64::from(n);
            total <= 16384 && total <= spare * 128
        })
    }
}

type Neighbors = HashMap<(usize, u8, [u32; 4]), [u8; 6]>;
#[derive(Deserialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ports {
    tap: [String; 2],
    wire: [String; 2],
    mac: [String; 2],
    backend: Backend,
    prepare_pci: Option<[String; 2]>,
}
#[derive(Deserialize, Copy, Clone, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Backend {
    Pci,
    AfPacket,
}
fn check_capture(w: &str, address: &str) -> Result<()> {
    ensure!(iface(w), "invalid capture interface");
    let ip = Command::new("ip")
        .args(["-j", "-d", "address", "show", "dev", w])
        .output()?;
    ensure!(ip.status.success(), "missing capture interface");
    let link: serde_json::Value = serde_json::from_slice(&ip.stdout)?;
    let device = &link[0];
    ensure!(
        device["addr_info"].as_array().is_some_and(Vec::is_empty)
            && device["address"].as_str().and_then(mac) == mac(address)
            && device["master"].is_null()
            && device["mtu"] == 1500,
        "expected addressless unenslaved Ethernet with matching MAC, MTU 1500"
    );
    if device["linkinfo"]["info_kind"] == "veth" {
        ensure!(
            std::fs::read_link("/proc/self/ns/net")? != std::fs::read_link("/proc/1/ns/net")?,
            "veth test requires a private network"
        );
    } else {
        let dev = Path::new("/sys/class/net").join(w).join("device");
        ensure!(
            std::fs::read_link(dev.join("driver"))?.ends_with("r8169"),
            "expected r8169"
        );
    }
    // Packet sockets receive before clsact. No second copy may reach IP.
    let tc = Command::new("tc")
        .args(["-j", "filter", "show", "dev", w, "ingress"])
        .output()?;
    let filters: Vec<serde_json::Value> = serde_json::from_slice(&tc.stdout)?;
    let mut rules = filters.iter().filter(|r| !r["options"].is_null());
    let f = rules.next().context("missing ingress isolation")?;
    let action = &f["options"]["actions"][0];
    ensure!(
        tc.status.success()
            && rules.next().is_none()
            && f["protocol"] == "all"
            && f["kind"] == "matchall"
            && f["chain"] == 0
            && f["options"]["in_hw"] != true
            && action["kind"] == "gact"
            && action["control_action"]["type"] == "drop",
        "capture requires a single software matchall drop"
    );
    Ok(())
}
fn mac(a: &str) -> Option<[u8; 6]> {
    let m = crate::endpoint::mac_bytes(a)?;
    (m != [0; 6] && m[0] & 1 == 0).then_some(m)
}
fn pci(s: &str) -> bool {
    s.len() == 12
        && s.bytes().enumerate().all(|(i, c)| match i {
            4 | 7 => c == b':',
            10 => c == b'.',
            11 => (b'0'..=b'7').contains(&c),
            _ => c.is_ascii_hexdigit(),
        })
}
fn neighbors(names: &[String; 2]) -> Result<Neighbors> {
    let out = Command::new("ip").args(["-j", "neigh", "show"]).output()?;
    ensure!(out.status.success(), "neighbor dump");
    let mut result = HashMap::new();
    for row in serde_json::from_slice::<Vec<serde_json::Value>>(&out.stdout)? {
        let Some(i) = names.iter().position(|n| row["dev"] == *n) else {
            continue;
        };
        if !row["state"].as_array().is_some_and(|s| {
            s.iter()
                .any(|s| s == "PERMANENT" || s == "REACHABLE" || s == "DELAY" || s == "PROBE")
        }) {
            continue;
        }
        if let (Some(a), Some(m)) = (
            row["dst"].as_str().and_then(|a| a.parse::<IpAddr>().ok()),
            row["lladdr"].as_str().and_then(mac),
        ) {
            result.insert((i, if a.is_ipv4() { 4 } else { 6 }, words(a)), m);
        }
    }
    Ok(result)
}
use std::sync::atomic::{AtomicBool, Ordering};
static SHUTDOWN: AtomicBool = AtomicBool::new(false);
extern "C" fn shutdown(_: libc::c_int) {
    SHUTDOWN.store(true, Ordering::Relaxed);
}
pub(crate) fn ports(cfg: &Config, path: &Path) -> Result<Ports> {
    let ports: Ports =
        toml::from_str(&std::fs::read_to_string(path).context("DPDK requires ports.toml")?)?;
    let r = &cfg.routing;
    ensure!(r.enabled, "DPDK requires routing");
    ensure!(
        ports.tap[0] != ports.tap[1]
            && ports.tap.iter().all(|name| iface(name))
            && ports.wire[0] != ports.wire[1]
            && ports.mac.iter().all(|m| mac(m).is_some())
            && mac(&ports.mac[0]) != mac(&ports.mac[1]),
        "invalid or duplicate DPDK ports"
    );
    let ids = r.port_ids()?;
    ensure!(
        ports.tap.iter().all(|n| ids.contains_key(n)),
        "each TAP must be a managed interface or named output"
    );
    match ports.backend {
        Backend::AfPacket => {
            ensure!(
                ports.wire.iter().all(|w| iface(w)
                    && !ids.contains_key(w)
                    && !r
                        .acl()
                        .iter()
                        .any(|rule| rule.early && rule.interface.as_ref() == Some(w))),
                "invalid capture names"
            );
            if let Some(slots) = &ports.prepare_pci {
                ensure!(
                    (slots[0] != slots[1] && slots.iter().all(|v| pci(v)))
                        || (slots.iter().all(|v| v == "veth")
                            && std::fs::read_link("/proc/self/ns/net")?
                                != std::fs::read_link("/proc/1/ns/net")?),
                    "invalid prepare_pci"
                );
            }
        }
        Backend::Pci => ensure!(
            ports.prepare_pci.is_none() && ports.wire.iter().all(|v| pci(v)),
            "PCI requires distinct PCI addresses without prepare_pci"
        ),
    }
    Ok(ports)
}

impl Ports {
    pub(crate) fn map_capture(&self, cfg: &mut Config) {
        let ports = self;
        if ports.backend == Backend::AfPacket {
            cfg.routing.capture = ports.wire.to_vec();
            for name in &mut cfg.irq.interfaces {
                if let Some(i) = ports.tap.iter().position(|tap| tap == name) {
                    name.clone_from(&ports.wire[i]);
                }
            }
        }
    }
}
pub(crate) fn run(
    cfg: &mut Config,
    ports: Ports,
    reload: Option<&crate::reload::Server>,
) -> Result<()> {
    let service = reload.is_some();
    ports.map_capture(cfg);
    let r = &cfg.routing;
    let names = ports.tap.clone();
    let ids = r.port_ids()?;
    let pair = [ids[&names[0]], ids[&names[1]]];
    ensure!(r.enabled, "routing required");
    let pool = cfg.cpus()?;
    let mut layout = Layout::new(pool.len())?;
    let budget = Budget::new(crate::memory::address_limit()?, r.conntrack.sessions)?;
    while budget
        .frames(layout, ports.backend == Backend::AfPacket)
        .is_none()
    {
        ensure!(
            layout.queues > 1,
            "insufficient memory for base DPDK queues"
        );
        layout = layout.reduce(layout.queues - 1);
    }
    let cpus: Vec<_> = pool.iter().copied().collect();
    if layout.queues > 1 {
        ensure!(
            cpus.iter()
                .all(|&cpu| (cpu as usize) < libc::CPU_SETSIZE as usize),
            "CPU index exceeds affinity mask size"
        );
    }
    eprintln!(
        "DPDK requested queues={} budget={} MiB",
        pool.len(),
        budget.mib
    );
    info!("DPDK effective CPU pool {pool:?} scheduler=Linux");
    ensure!(
        ports.wire[0] != ports.wire[1] && mac(&ports.mac[0]) != mac(&ports.mac[1]),
        "duplicate ports"
    );
    if let Some(slots) = &ports.prepare_pci {
        ensure!(
            service && ports.backend == Backend::AfPacket,
            "prepare_pci requires AF_PACKET service mode"
        );
        prepare::boot(&names, &ports, slots)?;
    }
    prepare::wait(|i| {
        let w = &ports.wire[i];
        ensure!(mac(&ports.mac[i]).is_some(), "invalid MAC");
        ensure!(
            !Path::new("/sys/class/net").join(&names[i]).try_exists()?,
            "logical port {} already exists",
            names[i]
        );
        if ports.backend == Backend::AfPacket {
            if !Path::new("/sys/class/net").join(w).try_exists()? {
                return Ok(false);
            }
            check_capture(w, &ports.mac[i])?;
        } else {
            ensure!(pci(w), "invalid PCI address");
            let d = Path::new("/sys/bus/pci/devices").join(w);
            if !d.try_exists()? {
                return Ok(false);
            }
            let driver = std::fs::read_link(d.join("driver"))?;
            ensure!(
                driver.ends_with("uio_pci_generic")
                    && std::fs::read_to_string(d.join("vendor"))?.trim() == "0x10ec"
                    && std::fs::read_to_string(d.join("device"))?.trim() == "0x8125",
                "require pre-bound RTL8125"
            );
        }
        Ok(true)
    })?;
    for sig in [libc::SIGTERM, libc::SIGINT] {
        ensure!(
            unsafe { libc::signal(sig, shutdown as *const () as libc::sighandler_t) }
                != libc::SIG_ERR
        );
    }
    let backend = ports.backend;
    let (tx, rx) = mpsc::sync_channel(1);
    let (start, ready) = mpsc::sync_channel::<Vec<io::Job>>(0);
    let taps = names.clone();
    let handle = thread::Builder::new()
        .name("rr-dpdk".into())
        .spawn(move || -> Result<()> {
            let (dev, layout) = io::Device::open(&ports, &taps, &pool, layout, budget)?;
            tx.send(layout)
                .map_err(|_| anyhow::anyhow!("control startup cancelled"))?;
            let mut jobs = ready.recv()?.into_iter();
            let first = jobs.next().context("missing first worker")?;
            thread::scope(|scope| -> Result<()> {
                let mut peers = Vec::new();
                for job in jobs {
                    let name = if layout.queues == 1 {
                        "rr-dpdk-peer".into()
                    } else {
                        format!("rr-dpdk-{}", job.owner)
                    };
                    let device = &dev;
                    match thread::Builder::new()
                        .name(name)
                        .spawn_scoped(scope, move || device.secondary(job))
                    {
                        Ok(peer) => peers.push(peer),
                        Err(error) => {
                            first.stop.store(true, Ordering::Release);
                            return Err(error).context("start queue worker");
                        }
                    }
                }
                let mut result = dev.poll(first);
                for peer in peers {
                    result = result.and(peer.join().expect("DPDK worker panic"));
                }
                result
            })
        })?;
    let Ok(layout) = rx.recv() else {
        return handle.join().expect("DPDK initialization panic");
    };
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let control = (|| -> Result<()> {
        let r = &cfg.routing;
        let guards = if service {
            let guards = crate::fast::kernel_guard(r)?;
            crate::notify_guard()?;
            guards
        } else {
            crate::fast::Guards::new()
        };
        eprintln!("DPDK ports ready backend={backend:?}");
        let mut rt = Runtime::start(r, cfg.delay(), guards)?;
        let indices = [r.index(&names[0])?, r.index(&names[1])?];
        ensure!(!rt.fast.retry_links, "host links not ready");
        let mut senders = Vec::new();
        let (started, workers_ready) = mpsc::channel();
        let mut jobs = Vec::new();
        let locks = (layout.workers > 1).then(|| {
            std::sync::Arc::new(
                (0..4096)
                    .map(|_| std::sync::Mutex::new(()))
                    .collect::<Vec<_>>(),
            )
        });
        for (owner, &cpu) in cpus.iter().take(layout.workers).enumerate() {
            let (send, updates) = mpsc::sync_channel(4);
            senders.push(send);
            let engine = forward::Engine::open(&rt.fast, pair, indices, locks.clone())?;
            let (queue, sides) = layout.assignment(owner);
            jobs.push(io::Job {
                started: started.clone(),
                engine,
                revision: rt.fast.revision.clone(),
                owner,
                queue,
                cpu: (layout.queues > 1).then_some(cpu),
                sides,
                updates,
                stop: stop.clone(),
            });
        }
        drop(started);
        start
            .send(jobs)
            .map_err(|_| anyhow::anyhow!("DPDK setup"))?;
        for _ in 0..layout.workers {
            workers_ready
                .recv_timeout(Duration::from_secs(5))
                .context("queue worker startup failed")?;
        }
        ensure!(
            !stop.load(Ordering::Acquire),
            "worker stopped during startup"
        );
        eprintln!(
            "READY DPDK backend={backend:?} workers={} queues={}",
            senders.len(),
            layout.queues
        );
        let mut count = 0u64;
        let mut balancer = irq::Balancer::new();
        while !handle.is_finished() && !SHUTDOWN.load(Ordering::Relaxed) {
            if let Some(server) = reload {
                server.poll(cfg, Some(&mut rt));
            }
            let r = &cfg.routing;
            balancer.tick(cfg);
            rt.poll(r, count % cfg.monitor.report_samples == 0)?;
            count = count.wrapping_add(1);
            let snapshot = neighbors(&names).context("neighbors")?;
            for send in &senders {
                if let Err(mpsc::TrySendError::Disconnected(_)) = send.try_send(snapshot.clone()) {
                    anyhow::bail!("DPDK worker unavailable");
                }
            }
            rt.wait(r, cfg.delay().min(Duration::from_millis(350)), reload)?;
        }
        stop.store(true, Ordering::Release);
        Ok(())
    })();
    stop.store(true, Ordering::Release);
    drop(start);
    let worker = handle.join().expect("DPDK worker panic");
    control.and(worker)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_queue_has_one_owner_in_each_direction() {
        assert!(Layout::new(0).is_err());
        for n in 1..=128 {
            let mut plan = Layout::new(n).unwrap();
            assert_eq!(plan.workers, n.min(64));
            assert_eq!(usize::from(plan.queues), n.min(64));
            loop {
                let mut seen = vec![[0usize; 2]; usize::from(plan.queues)];
                for owner in 0..plan.workers {
                    let (queue, sides) = plan.assignment(owner);
                    for i in sides {
                        seen[usize::from(queue)][i] += 1;
                    }
                }
                assert!(seen.iter().all(|v| v == &[1, 1]));
                if plan.queues == 1 {
                    break;
                }
                plan = plan.reduce(plan.queues - 1);
            }
        }
    }
    #[test]
    fn ring_budget() {
        let plan = Layout::new(4).unwrap();
        let budget = |mib: u64| Budget::new(mib << 20, 65536).unwrap();
        assert_eq!(budget(4096).frames(plan, true), Some(4096));
        assert_eq!(budget(256).frames(plan, true), Some(1024));
        assert_eq!(budget(202).frames(plan, true), None);
        assert_eq!(budget(202).frames(plan.reduce(1), true), Some(256));
        assert!(Budget::new(180 << 20, 65536).is_err());
    }
    #[test]
    fn port_syntax() {
        assert!(pci("0000:01:00.0"));
        assert!(!pci("0000:01:00.8"));
        assert!(!pci("0000:01:00.0,foo"));
        assert!(mac("02:00:00:00:00:22").is_some());
        assert!(mac("01:00:00:00:00:22").is_none());
        assert!(mac("02:00:00:00:00:22,foo").is_none());
    }
}

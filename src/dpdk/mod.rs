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

type Neighbors = HashMap<(usize, u8, [u32; 4]), [u8; 6]>;
#[derive(Deserialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ports {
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
    let mut m = [0; 6];
    let mut split = a.split(':');
    for byte in &mut m {
        let s = split.next()?;
        if s.len() != 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *byte = u8::from_str_radix(s, 16).ok()?;
    }
    (split.next().is_none() && m != [0; 6] && m[0] & 1 == 0).then_some(m)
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
        ports.wire[0] != ports.wire[1]
            && ports.mac.iter().all(|m| mac(m).is_some())
            && mac(&ports.mac[0]) != mac(&ports.mac[1]),
        "invalid or duplicate DPDK ports"
    );
    match ports.backend {
        Backend::AfPacket => {
            ensure!(
                ports
                    .wire
                    .iter()
                    .all(|w| iface(w) && w != &r.lan && w != &r.wan),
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
                if *name == cfg.routing.lan {
                    name.clone_from(&ports.wire[0]);
                } else if *name == cfg.routing.wan {
                    name.clone_from(&ports.wire[1]);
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
    let names = [r.lan.clone(), r.wan.clone()];
    ensure!(r.enabled, "routing required");
    let pool = cfg.cpus()?;
    let dual = pool.len() >= 2;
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
            let dev = io::Device::open(&ports, &taps, &pool)?;
            tx.send(())
                .map_err(|_| anyhow::anyhow!("control startup cancelled"))?;
            let mut jobs = ready.recv()?.into_iter();
            let first = jobs.next().context("missing LAN job")?;
            if dual {
                let second = jobs.next().context("missing WAN job")?;
                thread::scope(|scope| -> Result<()> {
                    let peer = thread::Builder::new()
                        .name("rr-dpdk-wan".into())
                        .spawn_scoped(scope, || dev.secondary(second))?;
                    let primary = dev.poll(first);
                    let other = peer.join().expect("WAN panic");
                    primary.and(other)
                })
            } else {
                dev.poll(first)
            }
        })?;
    if rx.recv().is_err() {
        return handle.join().expect("DPDK initialization panic");
    }
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let control = (|| -> Result<()> {
        let r = &cfg.routing;
        if service {
            crate::fast::protect(r)?;
            crate::notify_guard()?;
        }
        eprintln!("DPDK ports ready backend={backend:?}");
        let mut rt = Runtime::start(r, cfg.delay())?;
        let indices = [r.index(&names[0])?, r.index(&names[1])?];
        ensure!(!rt.fast.retry_links, "host links not ready");
        let mut senders = Vec::new();
        let mut jobs = Vec::new();
        let locks = dual.then(|| {
            std::sync::Arc::new(
                (0..4096)
                    .map(|_| std::sync::Mutex::new(()))
                    .collect::<Vec<_>>(),
            )
        });
        for side in 0..=usize::from(dual) {
            let (send, updates) = mpsc::sync_channel(4);
            senders.push(send);
            let engine = forward::Engine::open(&rt.fast, r.wan_out().id, indices, locks.clone())?;
            let sides = if dual { side..side + 1 } else { 0..2 };
            jobs.push(io::Job {
                engine,
                revision: rt.fast.revision.clone(),
                sides,
                updates,
                stop: stop.clone(),
            });
        }
        start
            .send(jobs)
            .map_err(|_| anyhow::anyhow!("DPDK setup"))?;
        eprintln!("READY DPDK backend={backend:?} workers={}", senders.len());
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
    fn port_syntax() {
        assert!(pci("0000:01:00.0"));
        assert!(!pci("0000:01:00.8"));
        assert!(!pci("0000:01:00.0,foo"));
        assert!(mac("02:00:00:00:00:22").is_some());
        assert!(mac("01:00:00:00:00:22").is_none());
        assert!(mac("02:00:00:00:00:22,foo").is_none());
    }
}

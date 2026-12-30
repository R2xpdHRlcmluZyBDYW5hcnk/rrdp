use crate::policy::*;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, os::fd::AsRawFd, path::Path, thread::sleep, time::Duration};

const STATE: &str = "/run/router-route/state.json";
pub fn lock() -> Result<fs::File> {
    let f = fs::File::create("/run/router-route/lock")?;
    ensure!(
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "already running"
    );
    Ok(f)
}
fn read(path: &str) -> Result<String> {
    Ok(fs::read_to_string(path)
        .with_context(|| path.to_owned())?
        .trim()
        .to_owned())
}
pub fn index(name: &str) -> Result<u32> {
    Ok(read(&format!("/sys/class/net/{name}/ifindex"))?.parse()?)
}
fn action(n: u32) -> Result<String> {
    read(&format!("/sys/kernel/irq/{n}/actions"))
}
fn irq_file(n: u32) -> String {
    format!("/proc/irq/{n}/smp_affinity_list")
}
fn effective(n: u32) -> Result<u32> {
    Ok(read(&format!("/proc/irq/{n}/effective_affinity_list"))?.parse()?)
}
fn rps_file(dev: &str, q: &str) -> String {
    format!("/sys/class/net/{dev}/queues/{q}/rps_cpus")
}
fn zero(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b == b'0' || b == b',')
}
fn queues(dev: &str) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(format!("/sys/class/net/{dev}/queues"))? {
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("queue name"))?;
        if name.starts_with("rx-") {
            let flow = read(&format!("/sys/class/net/{dev}/queues/{name}/rps_flow_cnt"))?;
            ensure!(zero(&flow), "disable RFS first on {dev}/{name}");
            names.push(name);
        }
    }
    ensure!(!names.is_empty(), "no RX queue on {dev}");
    names.sort();
    Ok(names)
}
#[derive(Debug, Default, PartialEq)]
pub struct Devices {
    pub ports: BTreeMap<String, u32>,
    pub queues: BTreeMap<String, Vec<String>>,
    pub irqs: BTreeMap<u32, String>,
}
impl Devices {
    pub fn scan(cfg: &Config) -> Result<Self> {
        let mut ports = BTreeMap::new();
        let mut qs = BTreeMap::new();
        let mut irqs = BTreeMap::new();
        if cfg.flow.enabled {
            for d in &cfg.flow.interfaces {
                if !Path::new(&format!("/sys/class/net/{d}")).try_exists()? {
                    continue;
                }
                let id = index(d)?;
                let rx = queues(d)?;
                ports.insert(d.clone(), id);
                qs.insert(d.clone(), rx);
            }
        }
        if cfg.irq.enabled {
            for d in &cfg.irq.interfaces {
                if !Path::new(&format!("/sys/class/net/{d}/device")).try_exists()? {
                    continue;
                }
                ports.insert(d.clone(), index(d)?);
            }
            for entry in fs::read_dir("/sys/kernel/irq")? {
                let Ok(n) = entry?.file_name().to_string_lossy().parse::<u32>() else {
                    continue;
                };
                if let Ok(name) = action(n) {
                    // Accept only a single, exact interface action. Shared vectors, driver
                    // names, unrelated queue suffixes and manual IRQ numbers are excluded.
                    if cfg.irq.interfaces.contains(&name)
                        && ports.contains_key(&name)
                        && Path::new(&irq_file(n)).exists()
                        && Path::new(&format!("/sys/class/net/{name}/device")).exists()
                    {
                        let d = format!("/sys/class/net/{name}/device/msi_irqs");
                        if Path::new(&d).is_dir() && !Path::new(&format!("{d}/{n}")).exists() {
                            continue;
                        }
                        irqs.insert(n, name);
                    }
                }
            }
        }
        Ok(Self {
            ports,
            queues: qs,
            irqs,
        })
    }
    pub fn validate(&self, active: bool) -> Result<()> {
        for (d, &i) in &self.ports {
            ensure!(index(d)? == i, "{d} replaced");
        }
        for (&n, d) in &self.irqs {
            ensure!(action(n)? == *d, "IRQ {n} changed");
        }
        for (d, qs) in &self.queues {
            ensure!(queues(d)? == *qs, "RX queues changed");
            for q in qs {
                let mask = read(&rps_file(d, q))?;
                ensure!(!active || zero(&mask), "RPS changed externally on {d}");
            }
        }
        Ok(())
    }
    pub fn links(&self, pool: &Set) -> Result<Links> {
        let mut out = Links::new();
        for (&n, d) in &self.irqs {
            let up = read(&format!("/sys/class/net/{d}/operstate"))? == "up";
            if !up {
                continue;
            }
            let cpu = effective(n)?;
            let req = list(&read(&irq_file(n))?)?;
            ensure!(req.contains(&cpu), "IRQ {n} not settled");
            out.insert(
                n,
                Binding {
                    dev: d.clone(),
                    index: self.ports[d],
                    irq: n,
                    cpu,
                    pool: pool.clone(),
                    up,
                },
            );
        }
        Ok(out)
    }
}
#[derive(Serialize, Deserialize, Default)]
pub struct Journal {
    masks: Vec<(String, u32, String, String)>,
    // interface, ifindex, original requested CPU list, expected new CPU, previous CPU
    irqs: BTreeMap<u32, (String, u32, String, u32, u32)>,
}
fn write(path: &str, value: &str) -> Result<()> {
    fs::write(path, format!("{value}\n")).with_context(|| format!("write {path}"))?;
    Ok(())
}
impl Journal {
    fn save(&self) -> Result<()> {
        let tmp = format!("{STATE}.tmp");
        fs::write(&tmp, serde_json::to_vec(self)?)?;
        fs::rename(tmp, STATE)?;
        Ok(())
    }
    pub fn forget_removed(&mut self, dev: &Devices) {
        self.masks
            .retain(|(d, id, _, _)| dev.ports.get(d) == Some(id));
        self.irqs.retain(|n, (d, id, _, _, _)| {
            dev.ports.get(d) == Some(id) && dev.irqs.get(n) == Some(d)
        });
    }
    pub fn suspend_rps(&mut self, dev: &Devices, name: &str) -> Result<()> {
        let offset = self.masks.len();
        if let Some(qs) = dev.queues.get(name) {
            for q in qs {
                let old = read(&rps_file(name, q))?;
                if !zero(&old) {
                    self.masks
                        .push((name.to_owned(), dev.ports[name], q.clone(), old));
                }
            }
        }
        if self.masks.len() == offset {
            return Ok(());
        }
        self.save()?;
        for (d, i, q, old) in &self.masks[offset..] {
            let path = rps_file(d, q);
            ensure!(
                index(d)? == *i && read(&path)? == *old,
                "RPS changed during activation"
            );
            write(&path, "0")?;
            ensure!(zero(&read(&path)?), "RPS verification failed");
        }
        Ok(())
    }
    pub fn migrate(&mut self, b: &Binding, dst: u32, cfg: &Irq) -> Result<()> {
        ensure!(
            b.pool.contains(&dst)
                && b.up
                && index(&b.dev)? == b.index
                && action(b.irq)? == b.dev
                && effective(b.irq)? == b.cpu
                && read(&format!("/sys/class/net/{}/operstate", b.dev))? == "up",
            "IRQ identity or state changed"
        );
        let path = irq_file(b.irq);
        let prior = read(&path)?;
        ensure!(list(&prior)?.contains(&b.cpu), "IRQ inconsistent");
        let info =
            self.irqs
                .entry(b.irq)
                .or_insert((b.dev.clone(), b.index, prior.clone(), b.cpu, b.cpu));
        ensure!(
            info.0 == b.dev && info.1 == b.index && info.3 == b.cpu,
            "IRQ changed externally"
        );
        info.4 = b.cpu;
        info.3 = dst;
        self.save()?;
        write(&path, &dst.to_string())?;
        for _ in 0..cfg.verify_attempts {
            if index(&b.dev)? == b.index
                && action(b.irq)? == b.dev
                && read(&path)? == dst.to_string()
                && effective(b.irq)? == dst
            {
                // On a completed handoff only our current target is ours
                // to undo. Retain the previous value only while in flight.
                if let Some(entry) = self.irqs.get_mut(&b.irq) {
                    entry.4 = dst;
                }
                self.save()?;
                eprintln!("MOVE {} IRQ {} CPU{} -> CPU{}", b.dev, b.irq, b.cpu, dst);
                return Ok(());
            }
            sleep(Duration::from_millis(cfg.verify_interval_ms));
        }
        anyhow::bail!("IRQ {} readback mismatch", b.irq)
    }
}
pub fn restore() -> Result<()> {
    if !Path::new(STATE).try_exists()? {
        return Ok(());
    }
    let j: Journal = serde_json::from_slice(&fs::read(STATE)?)?;
    let mut failures = Vec::new();
    for (d, i, q, old) in j.masks {
        let attempt = || -> Result<()> {
            let p = rps_file(&d, &q);
            if index(&d).ok() != Some(i) || !zero(&read(&p)?) {
                eprintln!("SKIP changed RPS {d}/{q}");
                return Ok(());
            }
            write(&p, &old)?;
            ensure!(read(&p)? == old, "RPS readback {d}");
            Ok(())
        };
        if let Err(e) = attempt() {
            failures.push(e.to_string());
        }
    }
    for (n, (d, i, old, dst, prev)) in j.irqs {
        let attempt = || -> Result<()> {
            let p = irq_file(n);
            if index(&d).ok() != Some(i) || action(n).ok().as_ref() != Some(&d) {
                eprintln!("SKIP changed IRQ {n}");
                return Ok(());
            }
            let cur = read(&p)?;
            if cur == old {
                return Ok(());
            }
            if cur != dst.to_string() && cur != prev.to_string() {
                eprintln!("SKIP external IRQ {n}");
                return Ok(());
            }
            write(&p, &old)?;
            ensure!(list(&read(&p)?)? == list(&old)?, "IRQ restore {n}");
            Ok(())
        };
        if let Err(e) = attempt() {
            failures.push(e.to_string());
        }
    }
    ensure!(failures.is_empty(), "incomplete restore: {failures:?}");
    fs::remove_file(STATE)?;
    eprintln!("RESTORED managed settings");
    Ok(())
}

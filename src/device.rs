use crate::policy::*;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, os::fd::AsRawFd, path::Path, thread::sleep, time::Duration};

const STATE: &str = "/run/rrdp/state.json";
pub fn lock() -> Result<(fs::File, Option<fs::File>)> {
    // Retain both locks if the previous installation still has state.
    let old = match fs::File::open("/run/router-route/lock") {
        Ok(old) => {
            ensure!(
                unsafe { libc::flock(old.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
                "legacy routing service is running"
            );
            Some(old)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let f = fs::File::create("/run/rrdp/lock")?;
    ensure!(
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "already running"
    );
    Ok((f, old))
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
// Linux cpumasks are hexadecimal 32-bit words, most significant first.
// The kernel may pad the first group or add leading zero words on readback.
pub fn rps_mask(pool: &Set) -> String {
    let mut words = vec![0u32; 1 + pool.last().copied().unwrap_or(0) as usize / 32];
    for &cpu in pool {
        let word = &mut words[cpu as usize / 32];
        *word = crate::rules::rps_add(*word, cpu);
    }
    words
        .iter()
        .rev()
        .map(|w| format!("{w:08x}"))
        .collect::<Vec<_>>()
        .join(",")
}
fn same_mask(a: &str, b: &str) -> bool {
    a.trim_start_matches(['0', ','])
        .eq_ignore_ascii_case(b.trim_start_matches(['0', ',']))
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
        Self::discover(cfg, cfg.flow.enabled)
    }
    #[cfg(feature = "dpdk")]
    pub fn kernel_irqs(cfg: &Config) -> Result<Self> {
        Self::discover(cfg, false)
    }
    fn discover(cfg: &Config, steer_rx: bool) -> Result<Self> {
        let mut ports = BTreeMap::new();
        let mut qs = BTreeMap::new();
        let mut irqs = BTreeMap::new();
        if steer_rx {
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
    pub fn validate(&self, xdp_active: bool) -> Result<()> {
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
                ensure!(!xdp_active || zero(&mask), "RPS changed externally on {d}");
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
type SavedMask = (String, u32, String, String);
#[derive(Serialize, Deserialize, Default)]
pub struct Journal {
    // Until a remap commits, either the old mask or the new one may be live.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rps_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rps_next: Option<String>,
    masks: Vec<SavedMask>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub qdiscs: Vec<crate::egress::Saved>,
    // Persist the batch before its first write. Both lists are restored
    // on exit, including a crash between the writes and the next save.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending: Vec<SavedMask>,
    // interface, ifindex, original requested CPU list, expected new CPU, previous CPU
    irqs: BTreeMap<u32, (String, u32, String, u32, u32)>,
}
fn write(path: &str, value: &str) -> Result<()> {
    fs::write(path, format!("{value}\n")).with_context(|| format!("write {path}"))?;
    Ok(())
}
impl Journal {
    pub fn new(rps_target: Option<String>) -> Self {
        Self {
            rps_target,
            ..Self::default()
        }
    }
    pub fn save(&self) -> Result<()> {
        let tmp = format!("{STATE}.tmp");
        fs::write(&tmp, serde_json::to_vec(self)?)?;
        fs::rename(tmp, STATE)?;
        Ok(())
    }
    pub fn forget_removed(&mut self, dev: &Devices) {
        self.masks.retain(|(d, id, q, _)| {
            dev.ports.get(d) == Some(id) && dev.queues.get(d).is_some_and(|qs| qs.contains(q))
        });
        self.irqs.retain(|n, (d, id, _, _, _)| {
            dev.ports.get(d) == Some(id) && dev.irqs.get(n) == Some(d)
        });
    }
    fn rollback_rps(&mut self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let mut failures = Vec::new();
        for mask in self.pending.iter().rev() {
            if let Err(e) = restore_mask(mask, self.rps_target.as_deref().unwrap_or("0"), None) {
                failures.push(e.to_string());
            }
        }
        ensure!(failures.is_empty(), "incomplete RPS rollback: {failures:?}");
        self.pending.clear();
        self.save()
    }
    pub fn reconcile_rps(&mut self, dev: &Devices) -> Result<()> {
        self.abort_remap()?;
        self.rollback_rps()?;
        let Some(target) = &self.rps_target else {
            return Ok(());
        };
        let mut pending = Vec::new();
        for (d, qs) in &dev.queues {
            let id = dev.ports[d];
            for q in qs {
                if self
                    .masks
                    .iter()
                    .any(|(name, i, nr, _)| name == d && *i == id && nr == q)
                {
                    // A later administrator change takes precedence until restart.
                    continue;
                }
                pending.push((d.clone(), id, q.clone(), read(&rps_file(d, q))?));
            }
        }
        if pending.is_empty() {
            return Ok(());
        }
        self.pending = pending;
        if let Err(e) = self.save() {
            self.pending.clear();
            return Err(e);
        }
        let result = self
            .pending
            .iter()
            .try_for_each(|(d, id, q, old)| -> Result<()> {
                let path = rps_file(d, q);
                ensure!(
                    index(d)? == *id && read(&path)? == *old,
                    "RPS changed during activation on {d}/{q}"
                );
                if !same_mask(old, target) {
                    write(&path, target)?;
                    ensure!(same_mask(&read(&path)?, target), "RPS readback {d}/{q}");
                }
                info!("RPS {d}/{q} mask={target}");
                Ok(())
            });
        if let Err(e) = result {
            // Roll back the new queues only. Existing devices stay operational.
            self.rollback_rps()
                .with_context(|| format!("RPS activation failed: {e:#}"))?;
            return Err(e);
        }
        self.masks.append(&mut self.pending);
        Ok(())
    }
    fn abort_remap(&mut self) -> Result<()> {
        let Some(next) = self.rps_next.as_deref() else {
            return Ok(());
        };
        let prior = self.rps_target.as_ref().context("missing RPS target")?;
        let mut failures = Vec::new();
        for (d, id, q, _) in self.masks.iter().rev() {
            let mask = (d.clone(), *id, q.clone(), prior.clone());
            if let Err(e) = restore_mask(&mask, next, None) {
                failures.push(e.to_string());
            }
        }
        ensure!(
            failures.is_empty(),
            "incomplete RPS remap rollback: {failures:?}"
        );
        self.rps_next = None;
        self.save()
    }
    pub fn remap_rps(&mut self, selection: &Set) -> Result<()> {
        ensure!(
            !selection.is_empty()
                && !self.masks.is_empty()
                && self.pending.is_empty()
                && self.rps_next.is_none(),
            "RPS queues not ready"
        );
        let prior = self.rps_target.clone().context("RPS disabled")?;
        let next = rps_mask(selection);
        let check = |d: &str, id: u32, q: &str| -> Result<String> {
            let path = rps_file(d, q);
            ensure!(
                index(d)? == id && same_mask(&read(&path)?, &prior),
                "RPS ownership changed on {d}/{q}"
            );
            Ok(path)
        };
        // Preflight the entire batch before claiming the new mask.
        for (d, id, q, _) in &self.masks {
            check(d, *id, q)?;
        }
        self.rps_next = Some(next.clone());
        if let Err(e) = self.save() {
            self.rps_next = None;
            return Err(e);
        }
        let result = (|| -> Result<()> {
            for (d, id, q, _) in &self.masks {
                let path = check(d, *id, q)?;
                write(&path, &next)?;
                ensure!(
                    index(d)? == *id && same_mask(&read(&path)?, &next),
                    "RPS remap readback {d}/{q}"
                );
            }
            self.rps_target = self.rps_next.take();
            self.save()
        })();
        if let Err(e) = result {
            self.rps_target = Some(prior);
            self.rps_next = Some(next);
            self.abort_remap()
                .with_context(|| format!("RPS remap failed: {e:#}"))?;
            return Err(e);
        }
        info!("RPS remapped {prior} -> {next}");
        Ok(())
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
                info!("MOVE {} IRQ {} CPU{} -> CPU{}", b.dev, b.irq, b.cpu, dst);
                return Ok(());
            }
            sleep(Duration::from_millis(cfg.verify_interval_ms));
        }
        anyhow::bail!("IRQ {} readback mismatch", b.irq)
    }
}
fn restore_mask((d, i, q, old): &SavedMask, target: &str, next: Option<&str>) -> Result<()> {
    let p = rps_file(d, q);
    if !Path::new(&p).try_exists()? {
        return Ok(());
    }
    let live = read(&p)?;
    let owned = crate::rules::rps_owned(
        same_mask(&live, target),
        next.is_some(),
        next.is_some_and(|v| same_mask(&live, v)),
    );
    if !crate::rules::restore_rps(index(d)? == *i, owned, !same_mask(old, &live)) {
        info!("SKIP changed RPS {d}/{q}");
        return Ok(());
    }
    write(&p, old)?;
    ensure!(same_mask(&read(&p)?, old), "RPS readback {d}/{q}");
    Ok(())
}
pub fn restore() -> Result<()> {
    if !Path::new(STATE).try_exists()? {
        return Ok(());
    }
    let j: Journal = serde_json::from_slice(&fs::read(STATE)?)?;
    let mut failures = Vec::new();
    for q in j.qdiscs.iter().rev() {
        if let Err(e) = q.restore() {
            failures.push(format!("{e:#}"));
        }
    }
    for mask in j.pending.iter().rev().chain(&j.masks) {
        if let Err(e) = restore_mask(
            mask,
            j.rps_target.as_deref().unwrap_or("0"),
            j.rps_next.as_deref(),
        ) {
            failures.push(e.to_string());
        }
    }
    for (n, (d, i, old, dst, prev)) in j.irqs {
        let attempt = || -> Result<()> {
            let p = irq_file(n);
            if index(&d).ok() != Some(i) || action(n).ok().as_ref() != Some(&d) {
                info!("SKIP changed IRQ {n}");
                return Ok(());
            }
            let cur = read(&p)?;
            if cur == old {
                return Ok(());
            }
            if cur != dst.to_string() && cur != prev.to_string() {
                info!("SKIP external IRQ {n}");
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
    info!("RESTORED managed settings");
    Ok(())
}

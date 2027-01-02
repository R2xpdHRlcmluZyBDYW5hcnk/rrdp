use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    time::Duration,
};
pub type Set = BTreeSet<u32>;
pub type Busy = BTreeMap<u32, u32>; // basis points
pub const TEMPLATE: &str = include_str!("../rrdp.toml");

#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub forwarding: Forwarding,
    #[serde(default)]
    pub qdisc: Qdisc,
    #[serde(default)]
    pub tcp_congestion_control: Congestion,
    pub routing: crate::route::Routing,
    pub monitor: Monitor,
    pub irq: Irq,
    pub flow: Flow,
}
#[derive(Deserialize, Debug, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Forwarding {
    Dpdk,
    #[default]
    Kernel,
}
#[derive(Deserialize, Debug, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Qdisc {
    #[default]
    FqCodel,
    Fq,
    System,
}
#[derive(Deserialize, Debug, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Congestion {
    #[default]
    Bbr,
    System,
}
#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Monitor {
    #[serde(default = "default_log_level")]
    pub log_level: LogLevel,
    pub cpus: String,
    pub interval_ms: u64,
    pub report_samples: u64,
}
#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Irq {
    pub enabled: bool,
    pub interfaces: Vec<String>,
    pub busy_percent: u32,
    pub gap_points: u32,
    pub consecutive: u32,
    pub cooldown_ms: u64,
    pub verify_attempts: u32,
    pub verify_interval_ms: u64,
}
#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    pub enabled: bool,
    pub interfaces: Vec<String>,
    pub mode: Mode,
    #[serde(default)]
    pub rps_adaptive: bool,
    #[serde(default = "default_rps_cooldown")]
    pub rps_cooldown_ms: u64,
    pub slots: u32,
    pub choices: u32,
    pub queue_size: u32,
    pub idle_ms: u64,
    pub slack_points: u32,
    pub key: Key,
}
#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Generic,
    Native,
    Rps,
}
#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Key {
    FiveTuple,
    Endpoints,
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Info,
}

pub fn packaged<T: serde::de::DeserializeOwned>(keys: &[&str]) -> T {
    let defaults = toml::from_str::<toml::Value>(TEMPLATE).expect("packaged configuration");
    keys.iter()
        .fold(&defaults, |t, k| &t[*k])
        .clone()
        .try_into()
        .expect("packaged setting")
}

fn default_log_level() -> LogLevel {
    packaged(&["monitor", "log_level"])
}
fn default_rps_cooldown() -> u64 {
    packaged(&["flow", "rps_cooldown_ms"])
}

pub fn list(s: &str) -> Result<Set> {
    let mut out = Set::new();
    for item in s.trim().split(',') {
        let (lo, hi) = item.split_once('-').unwrap_or((item, item));
        let (a, b) = (lo.parse::<u32>()?, hi.parse::<u32>()?);
        ensure!(a <= b && b <= u16::MAX.into(), "invalid CPU list");
        out.extend(a..=b);
    }
    ensure!(!out.is_empty(), "empty CPU list");
    Ok(out)
}
pub fn select(online: &Set, allowed: &Set, requested: &str) -> Result<Set> {
    let auto = requested == "auto";
    let selected = if auto { Set::new() } else { list(requested)? };
    let effective: Set = online
        .union(allowed)
        .copied()
        .filter(|c| {
            crate::rules::allowed(
                online.contains(c),
                allowed.contains(c),
                auto,
                selected.contains(c),
            )
        })
        .collect();
    ensure!(!effective.is_empty(), "no effective CPU");
    ensure!(
        selected.is_subset(&effective),
        "cpus exceeds effective affinity {effective:?}"
    );
    Ok(effective)
}
impl Config {
    pub fn parse(s: &str) -> Result<Self> {
        let mut cfg: Self = toml::from_str(s)?;
        cfg.routing.managed_interfaces.sort_unstable();
        let (m, i, f) = (&cfg.monitor, &cfg.irq, &cfg.flow);
        cfg.routing.validate()?;
        ensure!(
            i.enabled || f.enabled || cfg.routing.enabled,
            "no feature enabled"
        );
        for (on, names) in [(i.enabled, &i.interfaces), (f.enabled, &f.interfaces)] {
            ensure!(!on || !names.is_empty(), "missing interface");
            let mut seen = BTreeSet::new();
            for n in names {
                ensure!(
                    !n.is_empty()
                        && n.len() < libc::IFNAMSIZ
                        && n != "."
                        && n != ".."
                        && n.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                        && seen.insert(n),
                    "bad/duplicate interface"
                );
            }
        }
        if m.cpus != "auto" {
            list(&m.cpus)?;
        }
        ensure!(
            m.interval_ms > 0 && m.report_samples > 0,
            "invalid interval/report"
        );
        ensure!(
            i.busy_percent <= 100
                && (1..=100).contains(&i.gap_points)
                && i.consecutive > 0
                && i.verify_attempts > 0
                && i.verify_interval_ms > 0
                && i.cooldown_ms > 0,
            "invalid IRQ settings"
        );
        ensure!(f.rps_cooldown_ms > 0, "invalid RPS cooldown");
        ensure!(
            f.slack_points <= 100
                && f.slots > 0
                && f.choices > 0
                && f.idle_ms.checked_mul(1_000_000).is_some()
                && (1..=16384).contains(&f.queue_size),
            "invalid flow settings"
        );
        ensure!(
            f.slots <= 1 << 24 && f.choices <= 1 << 16,
            "flow array exceeds resource limit"
        );
        Ok(cfg)
    }
    pub fn cpus(&self) -> Result<Set> {
        let status = fs::read_to_string("/proc/self/status")?;
        let mask = status
            .lines()
            .find_map(|s| s.strip_prefix("Cpus_allowed_list:"))
            .context("missing kernel affinity")?;
        select(
            &list(&fs::read_to_string("/sys/devices/system/cpu/online")?)?,
            &list(mask)?,
            &self.monitor.cpus,
        )
    }
    pub fn delay(&self) -> Duration {
        Duration::from_millis(self.monitor.interval_ms)
    }
}

pub struct Sample {
    pub counters: BTreeMap<u32, u64>,
    times: BTreeMap<u32, [u64; 8]>,
}
impl Sample {
    pub fn read(irq: bool) -> Result<Self> {
        let mut times = BTreeMap::new();
        for line in fs::read_to_string("/proc/stat")?.lines() {
            let mut row = line.split_whitespace();
            let Some(cpu) = row
                .next()
                .and_then(|s| s.strip_prefix("cpu"))
                .and_then(|s| s.parse().ok())
            else {
                continue;
            };
            let mut a = [0; 8];
            for v in &mut a {
                *v = row.next().context("short /proc/stat")?.parse()?;
            }
            times.insert(cpu, a);
        }
        let mut counters = BTreeMap::new();
        if irq {
            let raw = fs::read_to_string("/proc/interrupts")?;
            let mut lines = raw.lines();
            let width = lines
                .next()
                .context("empty interrupts")?
                .split_whitespace()
                .count();
            for line in lines {
                if let Some((irq, body)) = line.split_once(':') {
                    if let Ok(n) = irq.trim().parse() {
                        let fields: Vec<u64> = body
                            .split_whitespace()
                            .take(width)
                            .filter_map(|s| s.parse().ok())
                            .collect();
                        if fields.len() == width {
                            counters.insert(n, fields.iter().sum());
                        }
                    }
                }
            }
        }
        Ok(Self { times, counters })
    }
    pub fn busy(&self, prev: &Self, cpus: &Set) -> Busy {
        cpus.iter()
            .filter_map(|&c| {
                let now = self.times.get(&c)?;
                let old = prev.times.get(&c)?;
                let mut d = [0; 8];
                for j in 0..8 {
                    d[j] = now[j].checked_sub(old[j])?;
                }
                let total: u64 = d.iter().sum();
                if total == 0 {
                    return None;
                }
                Some((
                    c,
                    (((total - d[3] - d[4]) as u128 * 10000) / total as u128) as u32,
                ))
            })
            .collect()
    }
}

// Keep the stratified quotas, but spread each CPU's tickets evenly over
// the cycle. Short bursts of new connections should not all hit one CPU.
pub fn choices(load: &Busy, f: &Flow) -> Result<Vec<u32>> {
    let floor = *load.values().min().context("no valid load")?;
    let eligible = load.iter().filter_map(|(&cpu, &busy)| {
        crate::rules::eligible(busy, floor, f.slack_points)
            .then_some((cpu, u64::from((10000 - busy).max(1))))
    });
    let total: u64 = eligible.clone().map(|(_, w)| w).sum();
    let mut tickets = Vec::with_capacity(f.choices as usize);
    let mut prefix = 0;
    for (cpu, weight) in eligible {
        prefix += weight;
        // Count midpoints (2*i + 1)*total < 2*choices*prefix. A tie
        // belongs to the next CPU, as in the original prefix search.
        let end = (2 * u64::from(f.choices) * prefix + total - 1) / (2 * total);
        let quota = end - tickets.len() as u64;
        for i in 0..quota {
            tickets.push((((2 * i + 1) << 32) / quota, cpu));
        }
    }
    tickets.sort_unstable();
    Ok(tickets.into_iter().map(|(_, cpu)| cpu).collect())
}

#[derive(Clone, Debug, PartialEq, Eq, Ord, PartialOrd)]
pub struct Binding {
    pub dev: String,
    pub index: u32,
    pub irq: u32,
    pub cpu: u32,
    pub pool: Set,
    pub up: bool,
}
pub type Links = BTreeMap<u32, Binding>;
#[derive(Default)]
pub struct Decision {
    streaks: BTreeMap<Binding, u32>,
    until: Duration,
}
impl Decision {
    pub fn decide(
        &mut self,
        cfg: &Irq,
        links: &Links,
        active: &Set,
        load: &Busy,
        now: Duration,
    ) -> Option<(Binding, u32)> {
        let prev = std::mem::take(&mut self.streaks);
        if now < self.until {
            return None;
        }
        let mut moves = Vec::new();
        for (&irq, b) in links {
            if !b.up || !active.contains(&irq) {
                continue;
            }
            let Some(&source) = load.get(&b.cpu) else {
                continue;
            };
            let dst = b
                .pool
                .iter()
                .filter(|&&d| {
                    crate::rules::free(
                        d,
                        b.cpu,
                        links.values().any(|x| x.up && x.irq != irq && x.cpu == d),
                        b.pool.contains(&d),
                    )
                })
                .filter_map(|&d| Some((*load.get(&d)?, d)))
                .min();
            let Some((cost, d)) = dst else { continue };
            if !crate::rules::improves(source, cost, cfg.busy_percent, cfg.gap_points) {
                continue;
            }
            let n = prev.get(b).copied().unwrap_or_default().saturating_add(1);
            self.streaks.insert(b.clone(), n);
            if crate::rules::ready(
                b.up,
                active.contains(&irq),
                now < self.until,
                n,
                cfg.consecutive,
            ) {
                // A single vector cannot be split. Relieve CPUs receiving
                // multiple active vectors before moving isolated ones.
                let shared = links.values().any(|other| {
                    other.irq != irq
                        && other.up
                        && other.cpu == b.cpu
                        && active.contains(&other.irq)
                });
                moves.push((shared, source - cost, source, irq, d));
            }
        }
        let (_, _, _, irq, d) = moves.into_iter().max()?;
        self.streaks.clear();
        self.until = now.saturating_add(Duration::from_millis(cfg.cooldown_ms));
        Some((links[&irq].clone(), d))
    }
}

//! RPS offers one bit per CPU. Approximate spare capacity by the number
//! of enabled CPUs in each capacity class, never by editing a flow hash.
use crate::policy::{Busy, Set};
use crate::rules;
use std::{cmp::Reverse, collections::BTreeMap, fs, time::Duration};

// Changing a Linux RPS mask rehashes existing connections, including
// packets still queued on the old CPU. Do not move a busy RX queue.
#[derive(Default)]
pub struct RxQuiet(Option<BTreeMap<String, (u32, u64)>>);

impl RxQuiet {
    pub fn sample(&mut self, ports: &BTreeMap<String, u32>) -> bool {
        let counters = ports
            .iter()
            .map(|(name, &index)| {
                let path = format!("/sys/class/net/{name}/statistics/rx_packets");
                let packets = fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()?;
                Some((name.clone(), (index, packets)))
            })
            .collect();
        self.update(counters)
    }

    fn update(&mut self, now: Option<BTreeMap<String, (u32, u64)>>) -> bool {
        let quiet = now.as_ref().is_some_and(|m| !m.is_empty()) && now == self.0;
        self.0 = now;
        quiet
    }
}

pub struct Adaptive {
    capacity: BTreeMap<u32, u32>,
    pool: Set,
    active: Set,
    average: Busy,
    candidate: Option<Set>,
    until: Duration,
    cooldown: Duration,
}

impl Adaptive {
    pub fn detect(pool: &Set, cooldown_ms: u64) -> Self {
        let reported: Option<BTreeMap<_, _>> = pool
            .iter()
            .map(|&cpu| {
                let text =
                    fs::read_to_string(format!("/sys/devices/system/cpu/cpu{cpu}/cpu_capacity"))
                        .ok()?;
                let capacity = text.trim().parse::<u32>().ok()?;
                (1..=1024).contains(&capacity).then_some((cpu, capacity))
            })
            .collect();
        // Do not mix unrelated scales or infer core type from CPU numbers.
        let capacity = reported.unwrap_or_else(|| {
            info!("CPU capacity unavailable, using equal RPS weights");
            pool.iter().map(|&cpu| (cpu, 1024)).collect()
        });
        info!("Adaptive RPS CPU capacity {capacity:?}, cooldown {cooldown_ms} ms");
        Self::new(capacity, cooldown_ms)
    }

    fn new(capacity: BTreeMap<u32, u32>, cooldown_ms: u64) -> Self {
        let pool: Set = capacity.keys().copied().collect();
        Self {
            active: pool.clone(),
            pool,
            capacity,
            average: Busy::new(),
            candidate: None,
            until: Duration::ZERO,
            cooldown: Duration::from_millis(cooldown_ms),
        }
    }

    fn target(&self) -> Set {
        let high = self.average.values().max().copied().unwrap_or(0);
        let low = self.average.values().min().copied().unwrap_or(0);
        let mixed = self.capacity.values().min() != self.capacity.values().max();
        let reduced = self.active != self.pool;
        // Basis points. Enter and leave at different levels so idle noise
        // does not rehash live traffic. Equal cores require a real imbalance.
        let pressure = if mixed {
            high >= if reduced { 250 } else { 500 }
        } else if reduced {
            high >= 4000 && high - low >= 1000
        } else {
            high >= 5000 && high - low >= 2000
        };
        if !pressure || self.pool.len() < 2 {
            return self.pool.clone();
        }
        let mut classes: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        let mut peak = 0;
        for (&cpu, &cap) in &self.capacity {
            classes.entry(cap).or_default().push(cpu);
            peak = peak.max(rules::rps_spare(cap, self.average[&cpu]));
        }
        if peak == 0 {
            return self.pool.clone();
        }
        let mut selected = Set::new();
        for (cap, mut group) in classes {
            let sum: u64 = group
                .iter()
                .map(|cpu| rules::rps_spare(cap, self.average[cpu]))
                .sum();
            let mut count = ((sum + peak / 2) / peak) as usize;
            if !mixed {
                // Avoid concentrating the entire load on one idle core.
                count = count.clamp(group.len().div_ceil(2), group.len() - 1);
            }
            // Require a five-point advantage to displace a similar active CPU.
            group.sort_by_key(|cpu| {
                (
                    self.average[cpu] + if self.active.contains(cpu) { 0 } else { 500 },
                    Reverse(self.active.contains(cpu)),
                    *cpu,
                )
            });
            selected.extend(group.into_iter().take(count));
        }
        selected
    }

    pub fn reset_samples(&mut self) {
        self.average.clear();
        self.candidate = None;
    }

    // Keep measuring pressure during traffic, but never commit a new
    // receive mask until all observed interfaces have an idle interval.
    pub fn observe(&mut self, load: &Busy, now: Duration, quiet: bool) -> Option<Set> {
        if !load.keys().eq(self.pool.iter()) || load.values().any(|&v| v > 10000) {
            self.reset_samples();
            return None;
        }
        for (&cpu, &v) in load {
            let old = self.average.entry(cpu).or_insert(v);
            *old = (*old + v).div_ceil(2);
        }
        let target = self.target();
        let ready = rules::rps_ready(
            self.candidate.as_ref() == Some(&target),
            target != self.active,
            now < self.until,
            target.is_subset(&self.pool),
            !target.is_empty(),
            quiet,
        );
        if ready {
            self.candidate = None;
            Some(target)
        } else {
            self.candidate = Some(target);
            None
        }
    }

    pub fn committed(&mut self, active: Set, now: Duration) {
        self.active = active;
        self.until = now.saturating_add(self.cooldown);
        self.candidate = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rps_requires_unchanged_counters_and_devices() {
        let mut q = RxQuiet::default();
        let sample = |id, count| Some(BTreeMap::from([("lan".to_owned(), (id, count))]));
        assert!(!q.update(sample(2, 91)));
        assert!(q.update(sample(2, 91)));
        assert!(!q.update(sample(2, 99)));
        assert!(!q.update(sample(3, 99)));
        assert!(!q.update(sample(3, 0)));
        assert!(!q.update(None));
        assert!(!q.update(None));
        assert!(!q.update(sample(3, 0)));
        assert!(q.update(sample(3, 0)));
    }

    fn seconds(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    #[test]
    fn pressure_is_sampled_in_traffic_but_only_applied_in_a_gap() {
        let mut a = Adaptive::new((4..8).map(|c| (c, 1024)).collect(), 1000);
        let hot = Busy::from([(4, 9500), (5, 1000), (6, 1000), (7, 1000)]);
        for t in 0..10 {
            assert_eq!(a.observe(&hot, seconds(t), false), None);
        }
        let target = a.observe(&hot, seconds(10), true).unwrap();
        assert_eq!(target, Set::from([5, 6, 7]));
        a.committed(target, seconds(10));
        let shifted = Busy::from([(4, 1000), (5, 9500), (6, 1000), (7, 1000)]);
        for t in 11..20 {
            assert_eq!(a.observe(&shifted, seconds(t), false), None);
        }
        assert_eq!(
            a.observe(&shifted, seconds(20), true),
            Some(Set::from([4, 6, 7]))
        );
    }

    #[test]
    fn hot_core_requires_confirmation_and_cooling_down() {
        let mut a = Adaptive::new((4..8).map(|c| (c, 1024)).collect(), 30000);
        let hot = Busy::from([(4, 9000), (5, 1000), (6, 1000), (7, 1000)]);
        assert_eq!(a.observe(&hot, seconds(1), true), None);
        assert_eq!(a.observe(&Busy::new(), seconds(2), true), None);
        assert_eq!(a.observe(&hot, seconds(3), true), None);
        let picked = a.observe(&hot, seconds(4), true).unwrap();
        assert_eq!(picked, Set::from([5, 6, 7]));
        a.committed(picked, seconds(4));
        let cool = (4..8).map(|c| (c, 1000)).collect();
        for t in 5..34 {
            assert_eq!(a.observe(&cool, seconds(t), true), None);
        }
        assert_eq!(a.observe(&cool, seconds(34), true), Some((4..8).collect()));
    }

    #[test]
    fn mixed_cores_follow_capacity_and_spare_time() {
        let mut a = Adaptive::new(
            (0..8)
                .map(|c| (c, if c < 4 { 397 } else { 1024 }))
                .collect(),
            30000,
        );
        let even = (0..8).map(|c| (c, 1000)).collect();
        assert_eq!(a.observe(&even, seconds(1), true), None);
        let picked = a.observe(&even, seconds(2), true).unwrap();
        assert_eq!(picked, Set::from([0, 1, 4, 5, 6, 7]));
        a.committed(picked, seconds(2));
        a.average.insert(0, 1499);
        assert_eq!(a.target(), a.active);
        a.average.insert(0, 9000);
        assert_eq!(a.target(), Set::from([1, 4, 5, 6, 7]));
        a.average = (0..8).map(|c| (c, 10000)).collect();
        assert_eq!(a.target(), a.pool);
    }

    #[test]
    fn sparse_pool_does_not_imply_core_type() {
        let mut a = Adaptive::new(
            BTreeMap::from([(1, 1024), (3, 397), (5, 1024), (7, 397)]),
            10,
        );
        a.average = Busy::from([(1, 1000), (3, 3500), (5, 1000), (7, 500)]);
        assert_eq!(a.target(), Set::from([1, 5, 7]));
        a.average = a.pool.iter().map(|&c| (c, 100)).collect();
        assert_eq!(a.target(), a.pool);
    }

    #[test]
    fn variable_pool_sizes_cover_sparse_masks_and_single_cpu_fallback() {
        for n in [1u32, 2, 3, 4, 5, 8, 12, 16, 31, 32, 33, 64, 65, 128, 256] {
            let cpus: Set = (0..n).map(|i| 3 * i + 1).collect();
            let mut a = Adaptive::new(cpus.iter().map(|&c| (c, 1024)).collect(), 100);
            let load: Busy = cpus
                .iter()
                .map(|&c| (c, if c == 1 { 9600 } else { 100 }))
                .collect();
            assert!(a.observe(&load, seconds(0), false).is_none());
            let target = a.observe(&load, seconds(1), true);
            if n == 1 {
                assert_eq!(target, None);
                assert_eq!(a.active, cpus);
                continue;
            }
            let selected = target.unwrap();
            assert_eq!(
                selected,
                cpus.difference(&Set::from([1])).copied().collect()
            );
            let words = crate::device::rps_mask(&selected);
            let decoded: Set = words
                .split(',')
                .rev()
                .enumerate()
                .flat_map(|(i, word)| {
                    let v = u32::from_str_radix(word, 16).unwrap();
                    (0..32)
                        .filter(move |j| v & (1 << j) != 0)
                        .map(move |j| 32 * i as u32 + j)
                })
                .collect();
            assert_eq!(decoded, selected);
            a.committed(selected, seconds(1));
            let idle: Busy = cpus.iter().map(|&c| (c, 100)).collect();
            let mut restored = None;
            for t in 2..10 {
                restored = a.observe(&idle, seconds(t), true);
                if restored.is_some() {
                    break;
                }
            }
            assert_eq!(restored, Some(cpus));
        }
    }

    #[test]
    fn all_nonempty_eight_cpu_pools() {
        for bits in 1..256 {
            let mut a = Adaptive::new(
                (0..8)
                    .filter(|c| bits & (1 << c) != 0)
                    .map(|c| (c, if c < 4 { 397 } else { 1024 }))
                    .collect(),
                100,
            );
            for busy in 0..256 {
                a.average = a
                    .pool
                    .iter()
                    .map(|&c| (c, if busy & (1 << c) == 0 { 0 } else { 10000 }))
                    .collect();
                let selected = a.target();
                assert!(!selected.is_empty() && selected.is_subset(&a.pool));
                a.active = selected;
            }
        }
    }
}

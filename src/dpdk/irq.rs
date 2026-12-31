//! Only Linux netdevs with an identifiable device and a live dedicated
//! interrupt qualify. TAPs and UIO link-change events have no packet IRQ.
use crate::{
    device::{Devices, Journal},
    policy::{Config, Decision, Links, Sample, Set},
};
use anyhow::Result;
use std::time::Instant;

pub(super) struct Balancer {
    start: Instant,
    last: Instant,
    sample: Option<Sample>,
    links: Links,
    decision: Decision,
    journal: Journal,
}

impl Balancer {
    pub(super) fn new() -> Self {
        let start = Instant::now();
        Self {
            start,
            last: start,
            sample: None,
            links: Links::new(),
            decision: Decision::default(),
            journal: Journal::new(None),
        }
    }
    pub(super) fn tick(&mut self, cfg: &Config) {
        if !cfg.irq.enabled || self.last.elapsed() < cfg.delay() {
            return;
        }
        self.last = Instant::now();
        if let Err(e) = self.update(cfg) {
            self.sample = None;
            self.decision = Decision::default();
            eprintln!("IRQ migration deferred: {e:#}");
        }
    }
    fn update(&mut self, cfg: &Config) -> Result<()> {
        let pool = cfg.cpus()?;
        let dev = Devices::kernel_irqs(cfg)?;
        dev.validate(false)?;
        let links = dev.links(&pool)?;
        let current = Sample::read(!links.is_empty())?;
        let prev = self.sample.replace(current);
        let old = std::mem::replace(&mut self.links, links);
        let Some(prev) = prev.filter(|_| old == self.links && !old.is_empty()) else {
            self.journal.forget_removed(&dev);
            return Ok(());
        };
        let current = self.sample.as_ref().unwrap();
        let load = current.busy(&prev, &pool);
        let active = self.links.keys().copied().filter(|id| {
            matches!((prev.counters.get(id), current.counters.get(id)), (Some(a),Some(b)) if b>a)
        }).collect::<Set>();
        if let Some((link, dest)) =
            self.decision
                .decide(&cfg.irq, &self.links, &active, &load, self.start.elapsed())
        {
            if cfg.cpus()? == pool && dev.links(&pool)? == self.links {
                self.journal.migrate(&link, dest, &cfg.irq)?;
            }
        }
        Ok(())
    }
}

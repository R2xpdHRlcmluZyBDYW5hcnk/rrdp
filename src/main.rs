use std::sync::atomic::{AtomicBool, Ordering};

static INFO: AtomicBool = AtomicBool::new(false);
macro_rules! info {
    ($($args:tt)*) => {{
        if crate::INFO.load(std::sync::atomic::Ordering::Relaxed) {
            eprintln!($($args)*);
        }
    }};
}

mod adaptive;
// The shared BPF crate declares its own fast and router features.
#[cfg(any(test, feature = "dpdk"))]
#[allow(unexpected_cfgs, dead_code)]
#[path = "../bpf/src/decision.rs"]
mod decision;
mod device;
#[cfg(feature = "dpdk")]
mod dpdk;
mod egress;
mod endpoint;
mod fast;
mod geo;
mod memory;
mod policy;
mod relay_io;
mod reload;
mod route;
mod rules;
mod xdp;
use anyhow::{ensure, Context, Result};
use device::{Devices, Journal};
use policy::*;
use std::{collections::BTreeMap, env, fs, thread::sleep, time::Instant};

fn kernel() -> Result<()> {
    let version = fs::read_to_string("/proc/sys/kernel/osrelease")?;
    let mut nums = version.split('.');
    let major = nums.next().context("kernel")?.parse::<u32>()?;
    let minor = nums.next().context("kernel")?.parse::<u32>()?;
    ensure!((major, minor) >= (6, 12), "requires Linux >= 6.12");
    Ok(())
}

fn summary(picks: &[u32]) -> BTreeMap<u32, usize> {
    let mut count = BTreeMap::new();
    for cpu in picks {
        *count.entry(*cpu).or_default() += 1;
    }
    count
}

fn notify_guard() -> Result<()> {
    notify_service(b"READY=1\nSTATUS=Network configuration may proceed")
}

fn notify_service(message: &[u8]) -> Result<()> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    if let Some(name) = env::var_os("NOTIFY_SOCKET") {
        let addr = if let Some(name) = name.as_encoded_bytes().strip_prefix(b"@") {
            SocketAddr::from_abstract_name(name)?
        } else {
            SocketAddr::from_pathname(name)?
        };
        UnixDatagram::unbound()?.send_to_addr(message, &addr)?;
    }
    Ok(())
}

fn monitor(cfg: &mut Config, mode: &str, reload: Option<&reload::Server>) -> Result<()> {
    kernel()?;
    let service = mode == "serve";
    let guard = if service {
        let guard = fast::kernel_guard(&cfg.routing)?;
        notify_guard()?;
        guard
    } else {
        fast::Guards::new()
    };
    let mode = if service { "run" } else { mode };
    let pool = cfg.cpus()?;
    let xdp_enabled = cfg.flow.enabled && cfg.flow.mode != Mode::Rps;
    let rps = (cfg.flow.enabled && cfg.flow.mode == Mode::Rps).then(|| device::rps_mask(&pool));
    let mut quiet = adaptive::RxQuiet::default();
    let mut adaptive = (rps.is_some() && cfg.flow.rps_adaptive)
        .then(|| adaptive::Adaptive::detect(&pool, cfg.flow.rps_cooldown_ms));
    let mut dev = match Devices::scan(cfg) {
        Ok(dev) => dev,
        Err(e) if mode == "run" => {
            eprintln!("CPU steering deferred: {e:#}");
            Devices::default()
        }
        Err(e) => return Err(e),
    };
    if mode != "run" {
        dev.validate(false)?;
    }
    info!(
        "CPUs {pool:?}, ports {:?}, IRQ {:?}, RX queues {:?}",
        dev.ports, dev.irqs, dev.queues
    );
    if mode != "run" && xdp_enabled {
        for name in dev.queues.keys() {
            xdp::vacant(dev.ports[name], &cfg.flow.mode)?;
        }
    }
    let mut prev = Sample::read(!dev.irqs.is_empty())?;
    let mut last = if mode == "run" {
        Links::new()
    } else {
        dev.links(&pool)?
    };
    sleep(cfg.delay());
    let mut current = Sample::read(!dev.irqs.is_empty())?;
    let load = current.busy(&prev, &pool);
    ensure!(!load.is_empty(), "no valid CPU sample");
    let picks = if xdp_enabled {
        let picks = choices(&load, &cfg.flow)?;
        info!(
            "busy (basis points) {load:?}, new slot weights {:?}",
            summary(&picks)
        );
        picks
    } else {
        info!("busy (basis points) {load:?}, RPS mask {rps:?}");
        Vec::new()
    };
    if mode == "preview" {
        return Ok(());
    }
    let mut x = if xdp_enabled {
        Some(xdp::Xdp::prepare(&pool, &cfg.flow, &picks)?)
    } else {
        None
    };
    if mode == "probe" {
        eprintln!("PROBE passed without attaching or writing IRQ/RPS");
        return Ok(());
    }
    let mut journal = Journal::new(rps);
    let mut tcp_policy = egress::tcp_policy(cfg)?;
    let mut egress = egress::Ports::default();
    egress.reconcile(cfg, &mut journal)?;
    ensure!(cfg.cpus()? == pool, "affinity changed");
    if let Some(x) = x.as_mut() {
        if let Err(e) = x.reconcile(&dev, &cfg.flow.mode, &mut journal) {
            eprintln!("XDP activation deferred: {e:#}");
        }
        x.activate()?;
    } else if let Err(e) = journal.reconcile_rps(&dev) {
        eprintln!("RPS activation deferred: {e:#}");
    }
    let mut routing = if cfg.routing.enabled {
        Some(route::Runtime::start(&cfg.routing, cfg.delay(), guard)?)
    } else {
        None
    };
    let start = Instant::now();
    let mut decision = Decision::default();
    let mut n = 0u64;
    info!(
        "READY effective CPUs {pool:?}, mode {:?}",
        cfg.flow.enabled.then_some(&cfg.flow.mode)
    );
    loop {
        if let Some(server) = reload {
            server.poll(cfg, routing.as_mut());
        }
        if let Some(state) = routing.as_mut() {
            state.poll(&cfg.routing, n % cfg.monitor.report_samples == 0)?;
        }
        ensure!(cfg.cpus()? == pool, "effective CPU set changed, restarting");
        egress.reconcile(cfg, &mut journal)?;
        if n % cfg.monitor.report_samples == 0 {
            if let Some(policy) = tcp_policy.as_mut() {
                policy.report()?;
            }
        }
        let busy = current.busy(&prev, &pool);
        let mut rps_ready = false;
        let links = (|| -> Result<Links> {
            let scan = Devices::scan(cfg)?;
            if scan != dev {
                info!("CPU steering ports {:?}, IRQ {:?}", scan.ports, scan.irqs);
                dev = scan;
                journal.forget_removed(&dev);
                decision = Decision::default();
            }
            if let Some(x) = x.as_mut() {
                x.reconcile(&dev, &cfg.flow.mode, &mut journal)?;
            } else if let Err(e) = journal.reconcile_rps(&dev) {
                eprintln!("RPS activation deferred: {e:#}");
            } else {
                rps_ready = !dev.queues.is_empty();
            }
            dev.validate(xdp_enabled)?;
            dev.links(&pool)
        })()
        .unwrap_or_else(|e| {
            rps_ready = false;
            eprintln!("CPU steering deferred: {e:#}");
            Links::new()
        });
        let active = links
            .iter()
            .filter_map(|(&irq, l)| {
                let inc = current.counters.get(&irq)? > prev.counters.get(&irq)?;
                (inc && last.get(&irq) == Some(l)).then_some(irq)
            })
            .collect::<Set>();
        if let Some(x) = x.as_mut() {
            if !busy.is_empty() {
                x.update(&choices(&busy, &cfg.flow)?)?;
            }
            if n % cfg.monitor.report_samples == 0 {
                let s = x.stats()?;
                info!("STATS {s:?} busy_bp={busy:?}");
                ensure!(s.redirect_failed == 0, "CPUMAP redirect lookup failure");
            }
        }
        // Bring any IRQ outside the service's allowed set into that set before
        // balancing. Do not disturb an idle interface or an already eligible IRQ.
        let outside = links.values().find(|l| !pool.contains(&l.cpu));
        let next = if let Some(l) = outside {
            busy.iter()
                .min_by_key(|(cpu, b)| (links.values().any(|a| a.cpu == **cpu), **b, **cpu))
                .map(|(&d, _)| (l.clone(), d))
        } else {
            decision.decide(&cfg.irq, &links, &active, &busy, start.elapsed())
        };
        if let Some((link, d)) = next {
            rps_ready = false;
            if cfg.cpus()? == pool && dev.links(&pool).is_ok_and(|now| now == links) {
                if let Err(e) = journal.migrate(&link, d, &cfg.irq) {
                    eprintln!("IRQ migration deferred: {e:#}");
                }
            }
        }
        if let Some(planner) = &mut adaptive {
            if !rps_ready {
                quiet = adaptive::RxQuiet::default();
                planner.reset_samples();
            } else if let Some(selection) =
                planner.observe(&busy, start.elapsed(), quiet.sample(&dev.ports))
            {
                ensure!(cfg.cpus()? == pool, "CPU set changed during RPS selection");
                match journal.remap_rps(&selection) {
                    Ok(()) => planner.committed(selection, start.elapsed()),
                    Err(e) => eprintln!("RPS remap deferred: {e:#}"),
                }
            }
        }
        last = links;
        prev = current;
        n = n.wrapping_add(1);
        if let Some(state) = routing.as_mut() {
            state.wait(&cfg.routing, cfg.delay(), reload)?;
        } else if let Some(server) = reload {
            server.wait(cfg.delay());
        } else {
            sleep(cfg.delay());
        }
        current = Sample::read(!dev.irqs.is_empty())?;
    }
}

fn cleanup() -> Result<()> {
    device::restore()
}
fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    if matches!(
        args.first().map(String::as_str),
        Some("run" | "serve" | "dpdk")
    ) {
        memory::limit()?;
    }
    match args.as_slice() {
        [cmd] if cmd == "reload" => reload::request(),
        [cmd] if cmd == "restart" => reload::restart(),
        [cmd, path] if cmd == "serve" => {
            kernel()?;
            let mut cfg = Config::parse(&fs::read_to_string(path)?)?;
            INFO.store(cfg.monitor.log_level == LogLevel::Info, Ordering::Relaxed);
            let _lock = device::lock()?;
            cleanup()?;
            let server = reload::Server::bind(path, &cfg)?;
            let result = match cfg.forwarding {
                Forwarding::Kernel => monitor(&mut cfg, "serve", Some(&server)),
                #[cfg(feature = "dpdk")]
                Forwarding::Dpdk => dpdk::run(
                    &mut cfg,
                    server.ports.clone().context("missing ports")?,
                    Some(&server),
                ),
                #[cfg(not(feature = "dpdk"))]
                Forwarding::Dpdk => anyhow::bail!("rebuild with --features dpdk"),
            };
            result.and(cleanup())
        }
        #[cfg(feature = "dpdk")]
        [cmd, path, ports] if cmd == "dpdk" => {
            kernel()?;
            let mut cfg = Config::parse(&fs::read_to_string(path)?)?;
            INFO.store(cfg.monitor.log_level == LogLevel::Info, Ordering::Relaxed);
            let _lock = device::lock()?;
            cleanup()?;
            let ports = dpdk::ports(&cfg, std::path::Path::new(ports))?;
            let result = dpdk::run(&mut cfg, ports, None);
            result.and(cleanup())
        }
        [cmd, iface, path] if cmd == "guard" => {
            kernel()?;
            let cfg = Config::parse(&fs::read_to_string(path)?)?;
            INFO.store(cfg.monitor.log_level == LogLevel::Info, Ordering::Relaxed);
            fast::guard(iface, &cfg.routing)
        }
        [cmd, iface] if cmd == "unguard" => fast::unguard(iface),
        [cmd] if cmd == "defaults" => {
            print!("{TEMPLATE}");
            Ok(())
        }
        [cmd] if cmd == "restore" => {
            let _lock = device::lock()?;
            cleanup()
        }
        [cmd, path]
            if matches!(
                cmd.as_str(),
                "plan" | "fetch" | "check" | "preview" | "probe" | "run"
            ) =>
        {
            let mut cfg = Config::parse(&fs::read_to_string(path).context("read configuration")?)?;
            INFO.store(
                cmd != "run" || cfg.monitor.log_level == LogLevel::Info,
                Ordering::Relaxed,
            );
            if cmd == "plan" {
                print!("{}", route::plan(&cfg.routing)?);
                return Ok(());
            }
            if cmd == "fetch" {
                return route::fetch(&cfg.routing);
            }
            if cmd == "check" {
                println!("configuration OK");
                return Ok(());
            }
            if cmd != "run" {
                return monitor(&mut cfg, cmd, None);
            }
            let _lock = device::lock()?;
            cleanup()?;
            // systemd also runs restore in ExecStopPost after signals or a crash.
            let result = monitor(&mut cfg, cmd, None);
            let recovery = cleanup();
            result.and(recovery)
        }
        _ => {
            let methods = if cfg!(feature = "dpdk") {
                " | dpdk <config.toml> <ports.toml>"
            } else {
                ""
            };
            anyhow::bail!("rrdp defaults | reload | restart | restore | plan|fetch|check|preview|probe|run|serve <config.toml>{methods}")
        }
    }
}

#[cfg(test)]
mod tests;

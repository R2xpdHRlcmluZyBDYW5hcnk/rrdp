//! Only the running service reads configuration. The control socket accepts
//! one fixed operation and never takes a path, policy text or shell command.
use crate::{
    policy::{Config, Forwarding, LogLevel},
    route::Runtime,
    INFO,
};
use anyhow::{bail, ensure, Context, Result};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::Ordering,
    time::Duration,
};

const SOCKET: &str = "/run/rrdp/reload.sock";
const REQUEST: &[u8; 7] = b"reload\n";

pub fn request() -> Result<()> {
    let mut peer =
        UnixStream::connect(SOCKET).context("cannot reach rrdp.service reload socket")?;
    peer.set_read_timeout(Some(Duration::from_secs(60)))?;
    peer.write_all(REQUEST)?;
    let mut reply = String::new();
    peer.take(4096)
        .read_to_string(&mut reply)
        .context("reload result unknown")?;
    ensure!(
        !reply.is_empty(),
        "service disconnected, reload result unknown"
    );
    ensure!(reply.starts_with("OK "), "{}", reply.trim_end());
    print!("{reply}");
    Ok(())
}

fn read_config(path: &Path) -> Result<Config> {
    Config::parse(&fs::read_to_string(path).context("read main configuration")?)
}

pub fn restart() -> Result<()> {
    let path = Path::new("/etc/rrdp/config.toml");
    let cfg = read_config(path)?;
    if cfg.forwarding == Forwarding::Dpdk {
        #[cfg(not(feature = "dpdk"))]
        bail!("this build lacks DPDK support");
        #[cfg(feature = "dpdk")]
        crate::dpdk::ports(&cfg, &path.with_file_name("ports.toml"))?;
    }
    if cfg.routing.enabled {
        crate::route::check_cache(&cfg.routing)?;
    }
    // PID 1 owns the job once the manager acknowledges it. Do not wait
    // for the old SSH route to be torn down or the replacement to be ready.
    let status = Command::new("/usr/bin/systemctl")
        .args(["--system", "--no-block", "restart", "rrdp.service"])
        .status()
        .context("submit restart to systemd")?;
    ensure!(status.success(), "systemd rejected restart ({status})");
    println!("Restart queued by systemd. Network access may be interrupted. Check systemctl status rrdp.service after reconnecting.");
    Ok(())
}

pub struct Server {
    pub socket: UnixListener,
    path: PathBuf,
    #[cfg(feature = "dpdk")]
    pub ports: Option<crate::dpdk::Ports>,
}

impl Server {
    // The caller holds the service lock. The runtime directory is private.
    pub fn bind(path: &str, cfg: &Config) -> Result<Self> {
        let path = PathBuf::from(path);
        #[cfg(feature = "dpdk")]
        let ports = if cfg.forwarding == Forwarding::Dpdk {
            Some(crate::dpdk::ports(cfg, &path.with_file_name("ports.toml"))?)
        } else {
            None
        };
        #[cfg(not(feature = "dpdk"))]
        ensure!(
            cfg.forwarding == Forwarding::Kernel,
            "this build lacks DPDK support"
        );
        match fs::remove_file(SOCKET) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        let socket = UnixListener::bind(SOCKET)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            path,
            #[cfg(feature = "dpdk")]
            ports,
        })
    }

    pub fn wait(&self, delay: Duration) {
        use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
        use std::os::fd::AsFd;
        let mut fds = [PollFd::new(self.socket.as_fd(), PollFlags::POLLIN)];
        let _ = poll(
            &mut fds,
            PollTimeout::try_from(delay).unwrap_or(PollTimeout::MAX),
        );
    }

    fn apply(&self, cfg: &mut Config, runtime: Option<&mut Runtime>) -> Result<()> {
        let next = read_config(&self.path)?;
        #[cfg(feature = "dpdk")]
        let mut next = next;
        #[cfg(feature = "dpdk")]
        if let Some(ports) = &self.ports {
            let candidate = crate::dpdk::ports(&next, &self.path.with_file_name("ports.toml"))?;
            ensure!(&candidate == ports, "ports.toml changed, use rrdp restart");
            ports.map_capture(&mut next);
        }
        compatible(cfg, &next)?;
        if next.routing != cfg.routing {
            runtime
                .context("routing disabled, use rrdp restart")?
                .reload(&cfg.routing, &next.routing)?;
        }
        INFO.store(next.monitor.log_level == LogLevel::Info, Ordering::Relaxed);
        *cfg = next;
        Ok(())
    }

    pub fn poll(&self, cfg: &mut Config, runtime: Option<&mut Runtime>) {
        let mut peer = match self.socket.accept() {
            Ok((peer, _)) => peer,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
            Err(e) => {
                eprintln!("reload accept: {e}");
                return;
            }
        };
        let handle = || -> Result<()> {
            let cred =
                nix::sys::socket::getsockopt(&peer, nix::sys::socket::sockopt::PeerCredentials)?;
            ensure!(
                cred.uid() == 0 || cred.uid() == unsafe { libc::geteuid() },
                "invalid reload peer"
            );
            peer.set_read_timeout(Some(Duration::from_millis(500)))?;
            let mut bytes = [0; REQUEST.len()];
            (&peer).read_exact(&mut bytes)?;
            ensure!(&bytes == REQUEST, "invalid reload request");
            self.apply(cfg, runtime)
        };
        let reply = match handle() {
            Ok(()) => "OK configuration reloaded\n".to_owned(),
            Err(e) => format!("Reload rejected, previous configuration retained: {e:#}\n"),
        };
        eprint!("{reply}");
        let _ = peer.set_write_timeout(Some(Duration::from_secs(1)));
        let _ = peer.write_all(reply.as_bytes());
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = fs::remove_file(SOCKET);
    }
}

// Start from the live typed configuration. Every future setting is
// restart-only unless explicitly admitted here.
fn compatible(live: &Config, next: &Config) -> Result<()> {
    let mut allowed = live.clone();
    allowed.monitor.log_level = next.monitor.log_level.clone();
    allowed.monitor.report_samples = next.monitor.report_samples;
    let r = &mut allowed.routing;
    r.rules.clone_from(&next.routing.rules);
    r.default_output.clone_from(&next.routing.default_output);
    if let (Some(old), Some(new)) = (&mut r.firewall, &next.routing.firewall) {
        ensure!(
            old.rules
                .iter()
                .filter(|v| v.early)
                .eq(new.rules.iter().filter(|v| v.early)),
            "early WAN protection changed, use rrdp restart"
        );
        if !old.rules.iter().any(|v| v.early) {
            old.default.clone_from(&new.default);
        }
        old.rules.clone_from(&new.rules);
    }
    if allowed != *next {
        bail!("reload supports routing rules, default_output, regular firewall rules, firewall default without early rules, log_level and report_samples. Other changes require rrdp restart");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn online_settings_are_opt_in() {
        let live = Config::parse(crate::policy::TEMPLATE).unwrap();
        let mut next = live.clone();
        next.monitor.log_level = LogLevel::Info;
        next.monitor.report_samples = 1;
        next.routing.rules.clear();
        next.routing.default_output = "uplink".into();
        compatible(&live, &next).unwrap();
        next.irq.cooldown_ms += 1;
        assert!(compatible(&live, &next).is_err());
        next.irq = live.irq.clone();
        next.flow.rps_adaptive = !live.flow.rps_adaptive;
        assert!(compatible(&live, &next).is_err());
        next.flow = live.flow.clone();
        next.forwarding = match live.forwarding {
            Forwarding::Kernel => Forwarding::Dpdk,
            Forwarding::Dpdk => Forwarding::Kernel,
        };
        assert!(compatible(&live, &next).is_err());
        assert!(compatible(&next, &live).is_err());
    }

    #[test]
    fn pinned_guard_and_static_strict_checks_cannot_drift() {
        let live = Config::parse(&format!(
            "{}\n{}",
            crate::policy::TEMPLATE,
            include_str!("../examples/one-way.toml")
        ))
        .unwrap();
        let mut next = live.clone();
        next.routing.firewall.as_mut().unwrap().rules.remove(0);
        compatible(&live, &next).unwrap();
        next.routing.firewall.as_mut().unwrap().strict = false;
        assert!(compatible(&live, &next).is_err());
        next.routing.firewall.as_mut().unwrap().strict = true;
        next.routing.firewall.as_mut().unwrap().rules.remove(0);
        assert!(compatible(&live, &next).is_err());
    }
}

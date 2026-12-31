//! Linux readiness hints only. The PMDs remain the sole packet consumers.
use anyhow::{ensure, Result};
use nix::poll::{poll, PollFd, PollFlags};
use std::{
    fs,
    os::fd::{AsFd, FromRawFd, OwnedFd},
    time::Duration,
};

#[derive(Default)]
pub(super) struct Sources(Vec<OwnedFd>);

impl Sources {
    // net_af_packet has no RX interrupt callback. Discover the one ETH_P_ALL
    // ring and the paired TAP queue(s) after PMD start, before publishing
    // the device. Never read, change flags or take ownership of a PMD fd.
    pub(super) fn open(wire: &str, tap: &str) -> Result<Self> {
        let index = crate::device::index(wire)?.to_string();
        let table = fs::read_to_string("/proc/self/net/packet")?;
        let sockets = table
            .lines()
            .filter_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                match fields.as_slice() {
                    [_, _, "3", "0003", dev, "1", _, _, ino] if *dev == index => {
                        Some(format!("socket:[{ino}]"))
                    }
                    _ => None,
                }
            })
            .collect::<Vec<_>>();
        let mut fds = Vec::new();
        let mut wire_count = 0;
        for item in fs::read_dir("/proc/self/fd")? {
            let entry = item?;
            let Ok(fd) = entry.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            let Ok(link) = fs::read_link(entry.path()) else {
                continue;
            };
            let is_wire = sockets.iter().any(|s| link.as_os_str() == s.as_str());
            if !is_wire {
                if link != std::path::Path::new("/dev/net/tun") {
                    continue;
                }
                let info = fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))?;
                if !info
                    .lines()
                    .any(|l| l.strip_prefix("iff:").is_some_and(|n| n.trim() == tap))
                {
                    continue;
                }
            }
            // F_DUPFD_CLOEXEC returns a fresh descriptor on success. Hold the
            // reference until the workers join and drop it before port close.
            let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
            ensure!(copy >= 0, "idle descriptor");
            fds.push(unsafe { OwnedFd::from_raw_fd(copy) });
            wire_count += usize::from(is_wire);
        }
        ensure!(wire_count == 1 && fds.len() >= 2, "missing wake source");
        Ok(Self(fds))
    }
}

pub(super) struct Wait<'a> {
    fds: Vec<PollFd<'a>>,
    empty: u32,
    spurious: u32,
}

impl<'a> Wait<'a> {
    pub(super) fn new(groups: &'a [Sources]) -> Self {
        let mut fds = Vec::new();
        if groups.iter().all(|s| !s.0.is_empty()) {
            for fd in groups.iter().flat_map(|s| &s.0) {
                fds.push(PollFd::new(fd.as_fd(), PollFlags::POLLIN));
            }
        }
        eprintln!("DPDK idle wake_fds={}", fds.len());
        Self {
            fds,
            empty: 0,
            spurious: 0,
        }
    }

    // At most one bounded wait per empty round. Check the stop flag and
    // drain control updates on every wake, even with no packets arriving.
    pub(super) fn after_round(&mut self, work: bool) -> bool {
        self.empty = crate::rules::idle_rounds(self.empty, work);
        if work {
            self.spurious = 0;
        }
        if self.empty < 32 {
            return false;
        }
        if self.fds.is_empty() || self.spurious >= 3 {
            // PCI polling, unavailable procfs or repeated false readiness.
            std::thread::sleep(Duration::from_micros(25));
            self.spurious = 0;
        } else {
            match poll(&mut self.fds[..], 5u16) {
                Ok(0) => self.spurious = 0,
                _ => self.spurious += 1,
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;
    #[test]
    fn idle_does_not_consume_a_packet() {
        let (reader, writer) = UnixDatagram::pair().unwrap();
        let src = [Sources(vec![reader.try_clone().unwrap().into()])];
        let mut wait = Wait::new(&src);
        for _ in 0..31 {
            assert!(!wait.after_round(false));
        }
        writer.send(b"x").unwrap();
        assert!(wait.after_round(false));
        assert_eq!(wait.fds[0].revents(), Some(PollFlags::POLLIN));
        let mut byte = [0];
        assert_eq!(reader.recv(&mut byte).unwrap(), 1);
        assert_eq!(byte, *b"x");
        assert!(!wait.after_round(true));
        assert_eq!(wait.empty, 0);
    }
}

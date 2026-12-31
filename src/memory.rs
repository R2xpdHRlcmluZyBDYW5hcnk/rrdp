//! The service cgroup limits charged memory across all children. Also bound
//! the daemon's mappings (including packet rings and PCI huge pages) when
//! started directly. Never raise an inherited limit.
use anyhow::{ensure, Context, Result};
use std::{fs, path::Path};

fn ceiling(total: u64, inherited: u64) -> u64 {
    (total / 2).min(inherited)
}

fn cgroup_max(mut limit: u64) -> u64 {
    let Ok(cgroup) = fs::read_to_string("/proc/self/cgroup") else {
        return limit;
    };
    let Some(rel) = cgroup.lines().find_map(|s| s.strip_prefix("0::/")) else {
        return limit;
    };
    if Path::new(rel)
        .components()
        .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return limit;
    }
    let root = Path::new("/sys/fs/cgroup");
    let path = root.join(rel);
    for dir in path.ancestors().take_while(|dir| dir.starts_with(root)) {
        if let Some(n) = fs::read_to_string(dir.join("memory.max"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
        {
            limit = limit.min(n);
        }
    }
    limit
}

pub(crate) fn address_limit() -> Result<u64> {
    let mut old = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut old) } != 0 {
        return Err(std::io::Error::last_os_error()).context("read address space limit");
    }
    Ok(old.rlim_cur)
}

pub(crate) fn limit() -> Result<()> {
    let mem = fs::read_to_string("/proc/meminfo")?;
    let kib = mem
        .lines()
        .find_map(|s| s.strip_prefix("MemTotal:"))
        .and_then(|s| s.split_whitespace().next()?.parse::<u64>().ok())
        .context("missing MemTotal")?;
    let total = kib.checked_mul(1024).context("invalid MemTotal")?;
    let bytes = cgroup_max(ceiling(total, address_limit()?));
    ensure!(bytes > 0, "empty memory budget");
    let cap = libc::rlimit {
        rlim_cur: bytes,
        rlim_max: bytes,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_AS, &cap) } != 0 {
        return Err(std::io::Error::last_os_error()).context("limit address space");
    }
    eprintln!("rrdp memory limit={bytes} bytes (at most 50% of MemTotal)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn physical_ceiling_preserves_stricter_limits() {
        assert_eq!(ceiling(513, u64::MAX), 256);
        assert_eq!(ceiling(1024, 256), 256);
        assert_eq!(ceiling(u64::MAX, u64::MAX), u64::MAX / 2);
    }
}

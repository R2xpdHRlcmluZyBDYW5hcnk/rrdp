//! Notifications are wakeups, never a second route database. Rebuild from
//! the same authoritative snapshot on a burst or a receive queue overflow.
use nix::{
    errno::Errno,
    poll::{poll, PollFd, PollFlags, PollTimeout},
    sys::socket::{
        bind, recv, socket, AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType,
    },
};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::time::Duration;

pub(super) fn subscribe() -> nix::Result<OwnedFd> {
    let fd = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )?;
    let groups = libc::RTMGRP_LINK
        | libc::RTMGRP_IPV4_IFADDR
        | libc::RTMGRP_IPV6_IFADDR
        | libc::RTMGRP_IPV4_ROUTE
        | libc::RTMGRP_IPV6_ROUTE
        | libc::RTMGRP_IPV4_RULE
        | (1 << (libc::RTNLGRP_IPV6_RULE - 1));
    bind(fd.as_raw_fd(), &NetlinkAddr::new(0, groups as u32))?;
    Ok(fd)
}

pub(super) fn ready(
    fd: &OwnedFd,
    timeout: Duration,
    reload: Option<&crate::reload::Server>,
) -> nix::Result<bool> {
    let route = PollFd::new(fd.as_fd(), PollFlags::POLLIN);
    let mut fds = [route.clone(), route];
    let timeout = PollTimeout::try_from(timeout).unwrap_or(PollTimeout::MAX);
    if let Some(server) = reload {
        fds[1] = PollFd::new(server.socket.as_fd(), PollFlags::POLLIN);
        poll(&mut fds, timeout)?;
        if fds[1].any() == Some(true) {
            return Ok(false);
        }
    } else {
        poll(&mut fds[..1], timeout)?;
    }
    Ok(fds[0].any() == Some(true))
}

pub(super) fn drain(fd: &OwnedFd) -> nix::Result<()> {
    // Bound work during churn so the CPU sampler and GeoIP worker still run.
    for _ in 0..512 {
        match recv(fd.as_raw_fd(), &mut [0u8; 1], MsgFlags::MSG_TRUNC) {
            Ok(0) => return Err(Errno::EIO),
            Ok(_) | Err(Errno::ENOBUFS | Errno::EINTR) => (),
            Err(Errno::EAGAIN) => return Ok(()),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

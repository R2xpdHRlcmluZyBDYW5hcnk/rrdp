//! Optional local control channel. A disconnected broker must not silently
//! create a second set of network listeners.
use nix::sys::socket::{MsgFlags, getsockopt, recv, sockopt};
use socket2::{Domain, SockAddr, Socket, Type};
use std::{io, os::fd::AsRawFd, time::Duration};

pub const HEADER: usize = 48;
pub fn enabled() -> bool {
    std::env::var_os("RELAY_IO_SOCKET").is_some()
}

pub fn connect(device: &str, role: u8) -> io::Result<Socket> {
    let name = std::env::var("RELAY_IO_SOCKET").map_err(io::Error::other)?;
    let peer = Socket::new(Domain::UNIX, Type::SEQPACKET, None)?;
    peer.connect(&SockAddr::unix(format!("\0{name}"))?)?;
    if getsockopt(&peer, sockopt::PeerCredentials)?.uid() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "control peer is not root",
        ));
    }
    peer.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut request = vec![1, role];
    request.extend_from_slice(device.as_bytes());
    peer.send(&request)?;
    let mut ack = [0];
    if recv(peer.as_raw_fd(), &mut ack, MsgFlags::MSG_TRUNC)? != 1 || ack[0] != 1 {
        return Err(io::Error::other("control registration failed"));
    }
    peer.set_nonblocking(true)?;
    Ok(peer)
}

pub fn receive(peer: &Socket, buf: &mut [u8]) -> io::Result<(usize, [u8; HEADER])> {
    let mut frame = vec![0; HEADER + buf.len()];
    let n = recv(peer.as_raw_fd(), &mut frame, MsgFlags::MSG_TRUNC)?;
    if !crate::policy::control_frame(n, HEADER, frame.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid control record",
        ));
    }
    buf[..n - HEADER].copy_from_slice(&frame[HEADER..n]);
    Ok((n - HEADER, frame[..HEADER].try_into().unwrap()))
}

pub fn transmit(peer: &Socket, addr: &[u8], src: &[u8], port: u16, data: &[u8]) -> io::Result<()> {
    let mut frame = vec![0; HEADER];
    frame[..addr.len()].copy_from_slice(addr);
    frame[16..16 + src.len()].copy_from_slice(src);
    frame[32..34].copy_from_slice(&port.to_be_bytes());
    frame.extend_from_slice(data);
    peer.send(&frame)?;
    Ok(())
}

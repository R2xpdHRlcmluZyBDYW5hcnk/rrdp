//! Optional local control channel. A disconnected broker must not silently
//! create a second set of network listeners.
use nix::sys::socket::{MsgFlags, getsockopt, recv, sockopt};
use socket2::{Domain, SockAddr, Socket, Type};
use std::{io, os::fd::AsRawFd, time::Duration};

pub const HEADER: usize = 48;
pub fn enabled() -> bool {
    std::env::var_os("RELAY_IO_SOCKET").is_some()
}

// Only a missing setting selects the legacy root broker. Malformed values
// must not grant access or fall back to a different identity.
fn broker_uid(value: Result<String, std::env::VarError>) -> io::Result<u32> {
    match value {
        Err(std::env::VarError::NotPresent) => Ok(0),
        Ok(s) if !s.is_empty() && s.bytes().all(|v| v.is_ascii_digit()) => s
            .parse::<u32>()
            .ok()
            .filter(|v| *v != u32::MAX)
            .ok_or_else(|| io::Error::other("invalid RELAY_IO_UID")),
        _ => Err(io::Error::other("invalid RELAY_IO_UID")),
    }
}

#[test]
fn exact_broker_identity() {
    assert_eq!(broker_uid(Err(std::env::VarError::NotPresent)).unwrap(), 0);
    assert_eq!(broker_uid(Ok("721".into())).unwrap(), 721);
    for s in ["", "-1", "4294967295", "4294967296", "0 ", "root"] {
        assert!(broker_uid(Ok(s.into())).is_err());
    }
}

pub fn connect(device: &str, role: u8) -> io::Result<Socket> {
    let name = std::env::var("RELAY_IO_SOCKET").map_err(io::Error::other)?;
    let peer = Socket::new(Domain::UNIX, Type::SEQPACKET, None)?;
    peer.connect(&SockAddr::unix(format!("\0{name}"))?)?;
    let expected = broker_uid(std::env::var("RELAY_IO_UID"))?;
    if getsockopt(&peer, sockopt::PeerCredentials)?.uid() != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected relay control peer UID",
        ));
    }
    peer.set_read_timeout(Some(Duration::from_secs(5)))?;
    let version = if role == 6 { 2 } else { 1 };
    let mut request = vec![version, role];
    request.extend_from_slice(device.as_bytes());
    peer.send(&request)?;
    let mut ack = [0; 5];
    let len = recv(peer.as_raw_fd(), &mut ack, MsgFlags::MSG_TRUNC)?;
    if version == 2 {
        let millis = u32::from_be_bytes(ack[1..].try_into().unwrap());
        if len != 5 || ack[0] != 2 || millis == 0 {
            return Err(io::Error::other(
                "probe completion requires rrdp >= 0.2.3",
            ));
        }
        let timeout = Some(Duration::from_millis(millis.into()));
        peer.set_read_timeout(timeout)?;
        peer.set_write_timeout(timeout)?;
    } else {
        if len != 1 || ack[0] != 1 {
            return Err(io::Error::other("control registration failed"));
        }
        peer.set_nonblocking(true)?;
    }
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
    if peer.send(&frame)? != frame.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

// A single outstanding request per dedicated probe socket. A malformed
// record, EOF or timeout invalidates the socket, even if a reply arrives later.
pub fn completion(peer: &Socket) -> io::Result<i32> {
    let mut record = [0; 4];
    let len = recv(peer.as_raw_fd(), &mut record, MsgFlags::MSG_TRUNC)?;
    crate::policy::probe_status(len, i32::from_be_bytes(record)).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing or invalid probe status",
        )
    })
}

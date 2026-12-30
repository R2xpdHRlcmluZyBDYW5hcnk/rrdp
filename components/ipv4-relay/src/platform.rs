//! Linux bindings used at the event loop boundary.
use crate::broker;
pub use nix::poll::{PollFd, poll};
pub use nix::sys::signalfd::SignalFd;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
pub use std::os::fd::AsFd;

pub fn open_dhcp(device: &str, port: u16) -> io::Result<UdpSocket> {
    if broker::enabled() {
        return broker::connect(device, if port == 67 { 1 } else { 2 }).map(UdpSocket::Channel);
    }
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.bind_device(Some(device.as_bytes()))?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    socket.set_broadcast(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;
    Ok(UdpSocket::Direct(socket.into()))
}

pub enum UdpSocket {
    Direct(std::net::UdpSocket),
    Channel(Socket),
}
impl AsFd for UdpSocket {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        match self {
            Self::Direct(sock) => sock.as_fd(),
            Self::Channel(sock) => sock.as_fd(),
        }
    }
}
impl UdpSocket {
    pub fn send_to(&self, payload: &[u8], target: SocketAddrV4) -> io::Result<usize> {
        match self {
            Self::Direct(sock) => sock.send_to(payload, target),
            Self::Channel(sock) => {
                broker::transmit(sock, &target.ip().octets(), &[], target.port(), payload)?;
                Ok(payload.len())
            }
        }
    }
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, std::net::SocketAddr)> {
        match self {
            Self::Direct(sock) => sock.recv_from(buf),
            Self::Channel(sock) => {
                let (n, h) = broker::receive(sock, buf)?;
                Ok((
                    n,
                    SocketAddrV4::new(
                        Ipv4Addr::new(h[0], h[1], h[2], h[3]),
                        u16::from_be_bytes([h[32], h[33]]),
                    )
                    .into(),
                ))
            }
        }
    }
}

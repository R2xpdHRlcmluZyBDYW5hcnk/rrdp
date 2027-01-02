// Linux IPv6 relay socket bindings adapted under MIT. See LICENSE.
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::size_of;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::os::fd::AsRawFd;

use nix::libc;
use nix::sys::socket::{
    recvfrom, recvmsg, sendmsg, setsockopt, sockopt, ControlMessage, ControlMessageOwned, LinkAddr,
    MsgFlags, SockaddrIn6,
};
use socket2::{Domain, Protocol, SockFilter, Socket, Type};

use std::{fs, os::fd::AsFd, time::Duration};

fn dhcp_socket(name: &str, index: u32) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.bind_device(Some(name.as_bytes()))?;
    socket.set_nonblocking(true)?;
    socket.set_only_v6(true)?;
    socket.set_reuse_address(true)?;
    socket.set_multicast_hops_v6(u32::from(32u8))?;
    socket.set_multicast_loop_v6(false)?;
    socket.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 547, 0, 0).into())?;
    socket.join_multicast_v6(&RELAY_GROUP, index)?;
    Ok(socket)
}

fn icmp_socket(name: &str, allowed: &[u8]) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))?;
    socket.bind_device(Some(name.as_bytes()))?;
    socket.set_nonblocking(true)?;
    socket.set_unicast_hops_v6(255)?;
    socket.set_multicast_hops_v6(255)?;
    set_option(&socket, libc::IPPROTO_RAW, libc::IPV6_CHECKSUM, &2i32)?;
    let mut filter = [u32::MAX; 8];
    for &kind in allowed {
        filter[usize::from(kind) / 32] &= !(1 << (kind % 32));
    }
    // ICMP6_FILTER in the Linux UAPI.
    set_option(&socket, libc::IPPROTO_ICMPV6, 1, &filter)?;
    Ok(socket)
}

fn router_socket(name: &str, index: u32, upstream: bool) -> io::Result<Socket> {
    let socket = icmp_socket(name, &[134, 133])?;
    socket.set_multicast_loop_v6(false)?;
    set_option(&socket, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, &1i32)?;
    setsockopt(&socket, sockopt::Ipv6RecvHopLimit, &true)?;
    let group = if upstream {
        "ff02::1".parse().unwrap()
    } else {
        "ff02::2".parse().unwrap()
    };
    socket.join_multicast_v6(&group, index)?;
    Ok(socket)
}

fn capture_socket(index: u32) -> io::Result<Socket> {
    // A protocol of zero receives nothing until bind selects IPv6. Install the filter first.
    let socket = Socket::new(Domain::PACKET, Type::DGRAM, None)?;
    socket.set_nonblocking(true)?;
    socket.attach_filter(&[
        SockFilter::new(0x30, 0, 0, 6), // load next header from the IPv6 header
        SockFilter::new(0x15, 0, 3, libc::IPPROTO_ICMPV6 as u32),
        SockFilter::new(0x30, 0, 0, 40), // load ICMPv6 type
        SockFilter::new(0x15, 0, 1, u32::from(135u8)),
        SockFilter::new(0x06, 0, 0, u32::MAX),
        SockFilter::new(0x06, 0, 0, 0),
    ])?;
    let ifindex = i32::try_from(index).map_err(io::Error::other)?;
    let address = libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as libc::sa_family_t,
        sll_protocol: (libc::ETH_P_IPV6 as u16).to_be(),
        sll_ifindex: ifindex,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    };
    // SAFETY: address is a fully initialized sockaddr_ll and the kernel copies it during bind.
    let status = unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&raw const address).cast(),
            size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    let membership = libc::packet_mreq {
        mr_ifindex: ifindex,
        mr_type: libc::PACKET_MR_ALLMULTI as u16,
        mr_alen: 0,
        mr_address: [0; 8],
    };
    set_option(
        &socket,
        libc::SOL_PACKET,
        libc::PACKET_ADD_MEMBERSHIP,
        &membership,
    )?;
    Ok(socket)
}

fn set_option<T>(
    socket: &Socket,
    level: libc::c_int,
    option: libc::c_int,
    value: &T,
) -> io::Result<()> {
    // SAFETY: callers supply the Linux ABI value for the named option; setsockopt copies it.
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (value as *const T).cast(),
            size_of::<T>() as libc::socklen_t,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub struct Datagram {
    pub size: usize,
    pub source: SocketAddrV6,
    pub hop_limit: Option<i32>,
    pub interface: Option<u32>,
}

pub fn recv_ipv6(
    socket: &Socket,
    buffer: &mut [u8],
    control: &mut [u8],
) -> io::Result<Option<Datagram>> {
    let mut slices = [IoSliceMut::new(buffer)];
    let message = recvmsg::<SockaddrIn6>(
        socket.as_raw_fd(),
        &mut slices,
        Some(control),
        MsgFlags::empty(),
    )?;
    if message
        .flags
        .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
    {
        return Ok(None);
    }
    let Some(source) = message.address else {
        return Ok(None);
    };
    let mut datagram = Datagram {
        size: message.bytes,
        source: source.into(),
        hop_limit: None,
        interface: None,
    };
    for info in message.cmsgs()? {
        match info {
            ControlMessageOwned::Ipv6HopLimit(hops) => datagram.hop_limit = Some(hops),
            ControlMessageOwned::Ipv6PacketInfo(info) => {
                datagram.interface = Some(info.ipi6_ifindex)
            }
            _ => {}
        }
    }
    Ok(Some(datagram))
}

pub fn recv_neighbor(socket: &Socket, buffer: &mut [u8]) -> io::Result<Option<(usize, [u8; 6])>> {
    let (size, from) = recvfrom::<LinkAddr>(socket.as_raw_fd(), buffer)?;
    let Some(from) = from else {
        return Ok(None);
    };
    if from.pkttype() == libc::PACKET_OUTGOING {
        return Ok(None);
    }
    Ok(from.addr().map(|mac| (size, mac)))
}

pub fn send(
    socket: &Socket,
    index: u32,
    source: Option<Ipv6Addr>,
    destination: Ipv6Addr,
    port: u16,
    packet: &[u8],
) -> io::Result<()> {
    let scope = if destination.is_unicast_link_local() || destination.is_multicast() {
        index
    } else {
        0
    };
    let address = SockaddrIn6::from(SocketAddrV6::new(destination, port, 0, scope));
    let info = libc::in6_pktinfo {
        ipi6_addr: libc::in6_addr {
            s6_addr: source.unwrap_or(Ipv6Addr::UNSPECIFIED).octets(),
        },
        ipi6_ifindex: index,
    };
    let sent = sendmsg(
        socket.as_raw_fd(),
        &[IoSlice::new(packet)],
        &[ControlMessage::Ipv6PacketInfo(&info)],
        MsgFlags::empty(),
        Some(&address),
    )?;
    if sent != packet.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

// Each channel is a local, ordered record socket. Registration:
// version, socket role, interface name. Data header in network byte order:
// peer address, requested source, port, link address, hop limit, ingress ID.
use crate::route::Routing;
use anyhow::{ensure, Context, Result};
use nix::{
    poll::{poll, PollFd, PollFlags, PollTimeout},
    sys::socket::{getsockopt, recv},
};
const RELAY_GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
const HEADER: usize = 48;
const LIMIT: usize = HEADER + 65535;
#[derive(serde::Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub ports: Option<[String; 2]>,
    #[serde(default = "default_probe_timeout")]
    pub probe_timeout_ms: u32,
    pub enabled: bool,
    pub socket: String,
    pub socket_context: String,
    pub ipv4_service: String,
    pub ipv6_service: String,
}
fn default_probe_timeout() -> u32 {
    crate::policy::packaged(&["routing", "relay_io", "probe_timeout_ms"])
}
impl Settings {
    pub fn active_ports(&self) -> Result<Option<&[String; 2]>> {
        if !self.enabled {
            return Ok(None);
        }
        Ok(Some(
            self.ports
                .as_ref()
                .context("enabled relay_io requires ports")?,
        ))
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.probe_timeout_ms > 0,
            "probe_timeout_ms must be positive"
        );
        if let Some([down, up]) = &self.ports {
            ensure!(
                down != up && crate::route::iface(down) && crate::route::iface(up),
                "invalid relay port pair"
            );
        }
        for name in [&self.socket, &self.ipv4_service, &self.ipv6_service] {
            ensure!(
                !name.is_empty()
                    && name.len() < 107
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._@".contains(&b)),
                "bad relay I/O configuration"
            );
        }
        ensure!(
            self.ipv4_service != self.ipv6_service,
            "relay service collision"
        );
        Ok(())
    }
}
pub fn start(r: &Routing, interval: Duration) -> Result<()> {
    let settings = r.relay_io.clone();
    let Some(ports) = settings.active_ports()?.cloned() else {
        return Ok(());
    };
    // The optional SELinux create context is per-thread. No other socket
    // inherits it, including when socket() fails.
    let create = || Socket::new(Domain::UNIX, Type::SEQPACKET, None);
    let listener = if settings.socket_context.is_empty() {
        create()?
    } else {
        let label = settings.socket_context.clone();
        std::thread::Builder::new()
            .spawn(move || {
                fs::write("/proc/thread-self/attr/sockcreate", label)?;
                create()
            })?
            .join()
            .map_err(|_| anyhow::anyhow!("failed creating labeled socket"))??
    };
    listener.bind(&socket2::SockAddr::unix(format!("\0{}", settings.socket))?)?;
    listener.listen(16)?;
    std::thread::Builder::new()
        .name("relay-io".into())
        .spawn(move || loop {
            let (peer, _) = match listener.accept() {
                Ok(x) => x,
                Err(e) => {
                    eprintln!("relay accept: {e}");
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                }
            };
            let register = || -> Result<_> {
                let cred = getsockopt(&peer, sockopt::PeerCredentials)?;
                let group = fs::read_to_string(format!("/proc/{}/cgroup", cred.pid()))?;
                let service = |unit: &str| {
                    group
                        .lines()
                        .any(|l| l == format!("0::/system.slice/{unit}"))
                };
                let v4 = cred.uid() == 0 || service(&settings.ipv4_service);
                let v6 = cred.uid() == 0 || service(&settings.ipv6_service);
                ensure!(v4 || v6, "unregistered relay peer");
                peer.set_read_timeout(Some(Duration::from_secs(2)))?;
                let mut request = [0u8; 18];
                let n = recv(peer.as_raw_fd(), &mut request, MsgFlags::MSG_TRUNC)?;
                ensure!(
                    (3..18).contains(&n) && crate::rules::relay_version(request[0], request[1]),
                    "invalid registration"
                );
                let kind = request[1];
                let name = std::str::from_utf8(&request[2..n])?;
                let up = name == ports[1];
                let device = &ports[usize::from(up)];
                ensure!(
                    device == name && crate::rules::control_role(kind as u32, v4, v6, up),
                    "invalid relay role"
                );
                let index = crate::device::index(device)?;
                let socket = match kind {
                    1 | 2 => {
                        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
                        sock.bind_device(Some(name.as_bytes()))?;
                        sock.set_reuse_address(true)?;
                        sock.set_reuse_port(true)?;
                        sock.set_broadcast(true)?;
                        sock.bind(
                            &std::net::SocketAddrV4::new(
                                std::net::Ipv4Addr::UNSPECIFIED,
                                if kind == 1 { 67 } else { 68 },
                            )
                            .into(),
                        )?;
                        sock
                    }
                    3 => dhcp_socket(name, index)?,
                    4 => router_socket(name, index, up)?,
                    5 => capture_socket(index)?,
                    6 => icmp_socket(name, &[])?,
                    _ => anyhow::bail!("unknown role"),
                };
                socket.set_nonblocking(true)?;
                peer.set_nonblocking(true)?;
                let confirm = request[0] == 2;
                if confirm {
                    let mut hello = [2; 5];
                    hello[1..].copy_from_slice(&settings.probe_timeout_ms.to_be_bytes());
                    peer.send(&hello)?;
                } else {
                    peer.send(&[1])?;
                }
                Ok((kind, index, socket, device.clone(), confirm))
            };
            match register() {
                Ok((kind, index, sock, name, confirm)) => {
                    info!("relay I/O registered role={kind} ifindex={index}");
                    let _ = std::thread::Builder::new()
                        .name(format!("relay-{kind}"))
                        .spawn(move || {
                            if let Err(e) =
                                exchange(peer, sock, kind, index, &name, interval, confirm)
                            {
                                eprintln!("relay channel {kind}: {e:#}");
                            }
                        });
                }
                Err(e) => eprintln!("relay registration: {e:#}"),
            }
        })?;
    Ok(())
}
fn exchange(
    peer: Socket,
    net: Socket,
    kind: u8,
    index: u32,
    name: &str,
    interval: Duration,
    confirm: bool,
) -> Result<()> {
    let mut record = vec![0u8; LIMIT];
    let mut control = nix::cmsg_space!(libc::in6_pktinfo, libc::c_int);
    let mut fds = [
        PollFd::new(peer.as_fd(), PollFlags::POLLIN),
        PollFd::new(net.as_fd(), PollFlags::POLLIN),
    ];
    // Closing a stale channel asks its worker to register on the new device.
    let timeout = PollTimeout::try_from(interval).unwrap_or(PollTimeout::MAX);
    let mut checked = std::time::Instant::now();
    loop {
        if checked.elapsed() >= interval {
            ensure!(
                crate::device::index(name)? == index,
                "relay interface replaced"
            );
            checked = std::time::Instant::now();
        }
        let watched = if confirm { &mut fds[..1] } else { &mut fds[..] };
        if let Err(e) = poll(watched, timeout) {
            if e == nix::errno::Errno::EINTR {
                continue;
            }
            return Err(e.into());
        }
        let events = fds[0].revents().unwrap_or(PollFlags::empty());
        if events.intersects(PollFlags::POLLHUP | PollFlags::POLLERR) {
            break;
        }
        if events.contains(PollFlags::POLLIN) {
            let n = recv(peer.as_raw_fd(), &mut record, MsgFlags::MSG_TRUNC)?;
            if n == 0 {
                break;
            }
            ensure!(n > HEADER && n <= LIMIT, "invalid control frame");
            let port = u16::from_be_bytes([record[32], record[33]]);
            let data = &record[HEADER..n];
            let tx = match kind {
                1 if matches!(port, 67 | 68) && data.len() >= 236 => {
                    let a = std::net::Ipv4Addr::from(<[u8; 4]>::try_from(&record[..4])?);
                    net.send_to(data, &std::net::SocketAddrV4::new(a, port).into())
                        .map(|_| ())
                }
                3..=6
                    if (kind == 3 && matches!(port, 546 | 547))
                        || (kind == 4 && matches!(data[0], 133 | 134))
                        || (kind == 6
                            && port == libc::IPPROTO_ICMPV6 as u16
                            && data.len() == 8
                            && data[..2] == [128, 0]) =>
                {
                    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&record[..16])?);
                    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&record[16..32])?);
                    send(&net, index, Some(src), dst, port, data)
                }
                _ => anyhow::bail!("invalid control message for role {kind}"),
            };
            if confirm {
                // Reply only after sendmsg returns. The sole in-flight probe
                // holds a temporary /128 route until it gets this status.
                let errno = tx
                    .as_ref()
                    .err()
                    .and_then(io::Error::raw_os_error)
                    .unwrap_or(libc::EIO);
                let status = crate::rules::send_status(tx.is_ok(), errno);
                peer.send(&status.to_be_bytes())
                    .context("acknowledge probe")?;
            } else if let Err(e) = tx {
                eprintln!("relay send role {kind}: {e}");
            }
        }
        if confirm {
            continue;
        }
        if fds[1]
            .revents()
            .unwrap_or(PollFlags::empty())
            .intersects(PollFlags::POLLIN | PollFlags::POLLERR)
        {
            let (h, buf) = record.split_at_mut(HEADER);
            h.fill(0);
            let rx = (|| -> io::Result<Option<usize>> {
                if kind <= 2 {
                    let (n, source) =
                        recvfrom::<nix::sys::socket::SockaddrIn>(net.as_raw_fd(), buf)?;
                    let Some(src) = source else { return Ok(None) };
                    h[..4].copy_from_slice(&src.ip().octets());
                    h[32..34].copy_from_slice(&src.port().to_be_bytes());
                    return Ok(Some(n));
                }
                if kind == 5 {
                    let Some((n, mac)) = recv_neighbor(&net, buf)? else {
                        return Ok(None);
                    };
                    h[34..40].copy_from_slice(&mac);
                    return Ok(Some(n));
                }
                let Some(d) = recv_ipv6(&net, buf, &mut control)? else {
                    return Ok(None);
                };
                h[..16].copy_from_slice(&d.source.ip().octets());
                h[32..34].copy_from_slice(&d.source.port().to_be_bytes());
                h[40..44].copy_from_slice(&d.hop_limit.unwrap_or(-1).to_be_bytes());
                h[44..].copy_from_slice(&d.interface.unwrap_or(index).to_be_bytes());
                Ok(Some(d.size))
            })();
            match rx {
                Ok(Some(n)) => {
                    if let Err(e) = peer.send(&record[..HEADER + n]) {
                        if e.kind() != io::ErrorKind::WouldBlock {
                            return Err(e).context("relay peer send");
                        }
                    }
                }
                Ok(None) => (),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::ConnectionRefused
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(())
}

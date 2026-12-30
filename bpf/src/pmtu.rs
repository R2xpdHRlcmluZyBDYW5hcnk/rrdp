//! Interface MSS limits and host-only IPv4/IPv6 path MTU discovery.
use super::*;
use core::intrinsics::{atomic_cxchg, AtomicOrdering::SeqCst};

record!(Destination {
    remote: Addr,
    index: u32,
    af: u32
});
// Atomic timestamp and MTU protect against stale results from another CPU.
// The low 16 bits replace sub-66us precision in the monotonic clock.
map!(rr_pmtu, Destination, u64, 9, 1);

#[inline(always)]
fn limits(p: &Packet) -> (u32, u32) {
    if p.key.af == 6 {
        (p.cfg.min6, p.cfg.max6)
    } else {
        (p.cfg.min4, p.cfg.max4)
    }
}
#[inline(always)]
fn version(now: u64, mtu: u32) -> u64 {
    (now & !65535) | mtu as u16 as u64
}
#[inline(always)]
fn stale(p: &Packet, stamp: u64) -> bool {
    (stamp & !65535) + p.cfg.cache as u64 * SECOND <= p.now
}
#[inline(always)]
pub(super) unsafe fn apply(s: *mut Skb, p: &Packet, id: u32, reverse: bool, transit: bool) -> i32 {
    if p.cfg.clamp == 0 || p.key.proto != 6 || p.later != 0 || p.more != 0 {
        return 0;
    }
    if p.flags & 2 == 0 {
        return 0;
    }
    mtu_syn(s, p, id, reverse as u32, transit as u32)
}

// RFC 6691. Update the existing option only, including at odd offsets.
// The helper also handles CHECKSUM_PARTIAL on local egress.
#[no_mangle]
#[inline(never)]
unsafe extern "C" fn mtu_option(s: *mut Skb, p: *const Packet, cap: u32, limit: u32) -> i32 {
    let Some(p) = p.as_ref() else { return 0 };
    let mut i = 20;
    while i < 60 && i < p.port_len {
        let Some(b) = bytes::<2>(s, p.l4 + i) else {
            return 0;
        };
        if b[0] == 0 {
            break;
        }
        if b[0] == 1 {
            i += 1;
            continue;
        }
        let len = b[1] as u32;
        if len < 2 || i + len > p.port_len {
            break;
        }
        if b[0] != 2 {
            i += len;
            continue;
        }
        if len != 4 {
            break;
        }
        let off = p.l4 + i + 2;
        let Some(raw) = bytes::<2>(s, off) else { break };
        let old = be(raw[0], raw[1]);
        let new =
            decision::limit_mss(decision::clamp_mss(old as u32, cap, p.key.af == 6), limit) as u16;
        if new != old {
            let a = if i & 1 == 0 { old.to_be() } else { old };
            let b = if i & 1 == 0 { new.to_be() } else { new };
            if l4(s, p.l4 + 16, a as u32, b as u32, 2) || !put(s, off, &new.to_be()) {
                return -1;
            }
            if let Some(st) = rr_stats.get(&0).as_mut() {
                if p.key.af == 6 {
                    st.clamp6 += 1;
                } else {
                    st.clamp4 += 1;
                }
            }
        }
        return 0;
    }
    0
}

#[no_mangle]
#[inline(never)]
unsafe extern "C" fn mtu_syn(
    s: *mut Skb,
    p: *const Packet,
    id: u32,
    reverse: u32,
    transit: u32,
) -> i32 {
    let Some(p) = p.as_ref() else { return 0 };
    let Some(dev) = port(p, id).as_ref() else {
        return 0;
    };
    let (_, maximum) = limits(p);
    let mut cap = dev.mtu.min(maximum);
    let v6 = p.key.af == 6;
    let local = decision::host_mss(
        if v6 { p.cfg.local6 } else { p.cfg.local4 },
        transit != 0,
        reverse != 0,
    );
    let mut mss_limit = decision::combine_limits(if v6 { dev.adjust6 } else { dev.adjust4 }, local);
    if transit != 0 {
        let other = if reverse != 0 { p.flow.out } else { p.input };
        if let Some(link) = port(p, other).as_ref() {
            cap = cap.min(link.mtu);
            let other_mss = if v6 { link.adjust6 } else { link.adjust4 };
            mss_limit = decision::combine_limits(mss_limit, other_mss);
        }
    }
    // A forwarded handshake never reads the host PMTU cache.
    let mut learned = 0;
    let mut fresh = false;
    if transit == 0 && p.cfg.discover != 0 {
        let path = Destination {
            remote: if reverse != 0 { p.key.src } else { p.key.dst },
            index: dev.index,
            af: p.key.af as u32,
        };
        if let Some(e) = rr_pmtu.get(&path).as_ref() {
            let stamp = *e;
            learned = stamp as u16 as u32;
            fresh = !stale(p, stamp);
        }
    }
    cap = decision::path_cap(cap, learned, fresh, transit != 0);
    mtu_option(s, p, cap, mss_limit)
}

// The quoted wire tuple has already matched a live host flow on this interface.
#[no_mangle]
#[inline(never)]
pub(super) unsafe extern "C" fn feedback(s: *mut Skb, p: *const Packet) -> i32 {
    let Some(p) = p.as_ref() else { return 0 };
    let Some(dev) = port(p, p.input).as_ref() else {
        return 0;
    };
    let Some(icmp) = bytes::<8>(s, p.l4) else {
        return 0;
    };
    let q = p.l4 + 8;
    let (remote, reported, quoted) = match (p.key.af, icmp[0], icmp[1]) {
        (4, 3, 4) => {
            let Some(ip) = bytes::<20>(s, q) else {
                return 0;
            };
            if ip[6] & 0x40 == 0 {
                return 0;
            }
            (
                v4(read!(ip, 16, u32)),
                be(icmp[6], icmp[7]) as u32,
                be(ip[2], ip[3]) as u32,
            )
        }
        (6, 2, 0) => {
            let Some(ip) = bytes::<40>(s, q) else {
                return 0;
            };
            (
                read!(ip, 24, Addr),
                u32::from_be_bytes([icmp[4], icmp[5], icmp[6], icmp[7]]),
                be(ip[4], ip[5]) as u32 + 40,
            )
        }
        _ => return 0,
    };
    let (floor, maximum) = limits(p);
    if !decision::ptb_valid(reported, quoted, dev.mtu.min(maximum), p.key.af == 6) {
        return 0;
    }
    let path = Destination {
        remote,
        index: dev.index,
        af: p.key.af as u32,
    };
    let value = reported.max(floor);
    let next = version(p.now, value);
    let e = rr_pmtu.get(&path);
    let changed = if e.is_null() {
        rr_pmtu.put(&path, &next, 1)
    } else {
        let stamp = *e;
        (stale(p, stamp) || value < stamp as u16 as u32)
            && atomic_cxchg::<u64, { SeqCst }, { SeqCst }>(e, stamp, next).1
    };
    if changed {
        if let Some(st) = rr_stats.get(&0).as_mut() {
            st.ptb += 1;
        }
    }
    0
}

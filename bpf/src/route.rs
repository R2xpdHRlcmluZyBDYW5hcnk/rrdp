//! TCX transit, stateful filtering and address translation. All addresses
//! are in network byte order. Ports in map keys use host byte order.
use super::*;
use aya_ebpf_bindings::bindings::{__sk_buff as Skb, bpf_redir_neigh, bpf_sock};
use core::{
    mem::{size_of, zeroed},
    ptr,
};

const NEXT: i32 = -1;
const PASS: i32 = 0;
const DROP: i32 = 2;
// Internal track() result. Only a miss can enter start_session().
const NEW_FLOW: i32 = 3;
const SECOND: u64 = 1_000_000_000;
const IP: u32 = 0x0008;
const V6: u32 = 0xdd86;
const ARP: u32 = 0x0608;
include!("wire.rs");
// Linux UAPI types: hash 1, array 2, per-CPU array 6, LRU hash 9, LPM 11.
// A hash update replaces the whole record under RCU. An in-place array
// write could expose a new bank with the previous filter bounds.
map!(rr_cfg, u32, Config, 1, 1);
map!(rr_ports, u32, Port, 2, 128);
map!(rr_filters, u32, Filter, 2, 1024);
map!(rr_tcp, u32, u32, 2, 384);
map!(rr_udp, u32, u32, 2, 4);
map!(rr_echo, u32, u32, 2, 8);
map!(rr_rpf, u32, u32, 2, 4);
map!(rr_permit, u32, u32, 2, 16);
map!(rr_iface, u32, u32, 2, 1024);
map!(rr_tables, u32, [u32; 4], 2, 32);
map!(rr_in, u32, u32, 1, 64);
map!(rr_comm, [u32; 5], u32, 1, 1);
map!(rr_cgroup, [u32; 3], u32, 1, 1);
map!(rr_cookies, u64, u32, 9, 1);
map!(rr_ct, Tuple, Session, 9, 1);
map!(rr_reverse, Tuple, Reference, 9, 1);
map!(rr_host, Tuple, HostFlow, 9, 1);
map!(rr_frag, FragKey, Fragment, 9, 1);
map!(rr_stats, u32, Stats, 6, 1);
map!(rr_scratch, u32, Packet, 6, 1);
map!(rr_routes, Lpm, Path, 11, 1, 1);

#[inline(always)]
unsafe fn load<T>(s: *mut Skb, off: u32, out: &mut T) -> bool {
    bpf_skb_load_bytes(
        s.cast(),
        off,
        ptr::from_mut(out).cast(),
        size_of::<T>() as u32,
    ) == 0
}
#[inline(always)]
unsafe fn put<T>(s: *mut Skb, off: u32, value: &T) -> bool {
    bpf_skb_store_bytes(
        s,
        off,
        ptr::from_ref(value).cast(),
        size_of::<T>() as u32,
        0,
    ) == 0
}
#[inline(always)]
fn same(a: Addr, b: Addr) -> bool {
    a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3]
}
#[inline(always)]
fn v4(a: u32) -> Addr {
    [a, 0, 0, 0]
}
#[inline(always)]
fn icmp(t: &Tuple) -> bool {
    matches!((t.af, t.proto), (4, 1) | (6, 58))
}
#[inline(always)]
fn flip(t: Tuple) -> Tuple {
    Tuple {
        src: t.dst,
        dst: t.src,
        sport: t.dport,
        dport: t.sport,
        zone: 0,
        ..t
    }
}
#[inline(always)]
unsafe fn lookup(p: &Packet, ip: Addr, class: u32) -> *mut Path {
    let key = Lpm {
        bits: if p.key.af == 4 { 64 } else { 160 },
        domain: p.cfg.bank * 1048576 + class * 256 + p.key.af as u32,
        ip,
    };
    rr_routes.get(&key)
}
// Per-CPU exact hits for the main routing table only. A full address
// and the publication revision must match even after a bank is reused.
record!(CachedPath {
    revision: u64,
    ip: Addr,
    af: u32,
    path: Path,
    pad: u32
});
map!(rr_exact, u32, CachedPath, 6, 64);
#[inline(always)]
unsafe fn main_path(p: &Packet, ip: Addr, source: bool) -> *const Path {
    // Keep source and destination in separate sets even on hash collisions.
    let hash = (ip[0] ^ ip[1] ^ ip[2] ^ ip[3]).wrapping_mul(0x9e3779b9);
    let k = (hash >> 27) + if source { 32 } else { 0 };
    let slot = rr_exact.get(&k);
    let rev = p.cfg.revision;
    let af = p.key.af as u32;
    if !slot.is_null()
        && rev != 0
        && (*slot).revision == rev
        && (*slot).af == af
        && same(ip, (*slot).ip)
    {
        return ptr::addr_of!((*slot).path);
    }
    let r = lookup(p, ip, 0);
    if !r.is_null() && !slot.is_null() {
        (*slot).ip = ip;
        (*slot).af = af;
        copy_words(ptr::addr_of_mut!((*slot).path), r);
        (*slot).revision = rev;
    }
    r
}
#[inline(always)]
unsafe fn port(p: &Packet, id: u32) -> *mut Port {
    rr_ports.get(&(p.cfg.bank * 64 + id))
}
#[inline(always)]
unsafe fn number<const N: usize>(map: &Map<u32, u32, 2, N, 0>, k: u32) -> u32 {
    map.get(&k).as_ref().copied().unwrap_or(0)
}
#[inline(always)]
unsafe fn begin(s: *mut Skb) -> *mut Packet {
    let p = rr_scratch.get(&0);
    let cfg = rr_cfg.get(&0);
    let ifindex = (*s).ifindex;
    let id = rr_in.get(&ifindex);
    if p.is_null() || cfg.is_null() || id.is_null() {
        return ptr::null_mut();
    }
    // Config is completely overwritten below. Clear both sides, including
    // padding, without relying on the field order of any other record.
    const START: usize = core::mem::offset_of!(Packet, cfg);
    const END: usize = START + size_of::<Config>();
    const { assert!(START % 8 == 0 && END % 8 == 0 && size_of::<Packet>() % 8 == 0) };
    for i in 0..START / 8 {
        p.cast::<u64>().add(i).write_volatile(0);
    }
    for i in END / 8..size_of::<Packet>() / 8 {
        p.cast::<u64>().add(i).write_volatile(0);
    }
    copy_words(ptr::addr_of_mut!((*p).cfg), cfg);
    (*p).ifindex = (*s).ifindex;
    (*p).mark = (*s).mark;
    (*p).input = *id;
    (*p).now = bpf_ktime_get_ns();
    let link = port(&*p, *id);
    if link.is_null() {
        return ptr::null_mut();
    }
    (*p).l2 = if (*link).l3 == 0 { 14 } else { 0 };
    p
}
#[no_mangle]
#[link_section = "cgroup/sock_create"]
pub unsafe extern "C" fn remember_comm(sk: *mut bpf_sock) -> i32 {
    let Some(cfg) = rr_cfg.get(&0).as_ref() else {
        return 1;
    };
    let mut key = core::mem::MaybeUninit::<[u32; 5]>::uninit();
    let words = key.as_mut_ptr().cast::<u32>();
    words.write(cfg.bank);
    if bpf_get_current_comm(words.add(1).cast(), 16) == 0 {
        if let Some(id) = rr_comm.get(&key.assume_init()).as_ref() {
            let cookie = bpf_get_socket_cookie(sk.cast());
            if cookie != 0 {
                rr_cookies.put(&cookie, id, 0);
            }
        }
    }
    1
}

// Fixed offsets are bounds-checked at compile time. A failed helper load
// never exposes a partial tuple to the firewall.
macro_rules! read {
    ($buf:ident,$off:expr,$t:ty) => {{
        assert!($off + size_of::<$t>() <= core::mem::size_of_val(&$buf));
        ptr::read_unaligned($buf.as_ptr().cast::<u8>().add($off).cast::<$t>())
    }};
}
#[inline(always)]
fn be(a: u8, b: u8) -> u16 {
    u16::from_be_bytes([a, b])
}

// Read only the linear region, retaining skb_load_bytes for split headers
// and long IPv6 extension chains. Bound the variable offset for the verifier.
#[inline(always)]
unsafe fn header<const N: usize>(s: *mut Skb, off: u32) -> Option<[u8; N]> {
    let start = (*s).data as *const u8;
    let end = (*s).data_end as *const u8;
    if off <= 4095 {
        let h = start.wrapping_add(off as usize);
        if h.wrapping_add(N) <= end {
            return Some(core::ptr::read_unaligned(h.cast::<[u8; N]>()));
        }
    }
    bytes::<N>(s, off)
}
#[no_mangle]
#[inline(never)]
unsafe extern "C" fn decode(s: *mut Skb, p: *mut Packet) -> i32 {
    let Some(p) = p.as_mut() else { return -1 };
    let t = &mut p.key;
    let mut off;
    if (*s).protocol == IP {
        let Some(h) = header::<20>(s, p.l2) else {
            return -1;
        };
        if h[0] >> 4 != 4 || h[0] & 15 < 5 {
            return -1;
        }
        t.af = 4;
        t.proto = h[9];
        p.ttl = h[8] as _;
        p.dscp = (h[1] >> 2) as _;
        p.length = be(h[2], h[3]) as _;
        off = p.l2 + (h[0] & 15) as u32 * 4;
        t.src = v4(read!(h, 12, u32));
        t.dst = v4(read!(h, 16, u32));
        let flags = be(h[6], h[7]) as u32;
        p.more = flags & 8192;
        p.later = flags & 8191;
        p.fragkey.id = be(h[4], h[5]) as _;
    } else {
        let Some(h) = header::<40>(s, p.l2) else {
            return -1;
        };
        if h[0] >> 4 != 6 {
            return -1;
        }
        t.af = 6;
        t.proto = h[6];
        p.ttl = h[7] as _;
        p.dscp = ((h[0] & 15) * 4 + (h[1] >> 6)) as _;
        p.length = be(h[4], h[5]) as u32 + 40;
        off = p.l2 + 40;
        t.src = read!(h, 8, Addr);
        t.dst = read!(h, 24, Addr);
        for _ in 0..8 {
            if !matches!(t.proto, 0 | 43 | 60 | 44) {
                break;
            }
            let Some(ext) = header::<8>(s, off) else {
                return -1;
            };
            if t.proto == 44 {
                if p.more != 0 || p.later != 0 {
                    return -1;
                }
                let f = be(ext[2], ext[3]) as u32;
                p.more = f & 1;
                p.later = f >> 3;
                p.fragkey.id = read!(ext, 4, u32);
                off += 8;
            } else {
                if t.proto == 43 && ext[3] != 0 {
                    return -1;
                }
                off += 8 + 8 * ext[1] as u32;
            }
            t.proto = ext[0];
            if p.later != 0 {
                break;
            }
        }
        if matches!(t.proto, 0 | 43 | 60 | 44) {
            return -1;
        }
    }
    if p.length + p.l2 > (*s).len || off > p.length + p.l2 {
        return -1;
    }
    let available = p.length + p.l2 - off;
    p.l4 = off;
    if p.later != 0 || p.more != 0 {
        p.fragkey.src = t.src;
        p.fragkey.dst = t.dst;
        p.fragkey.input = p.input;
        p.fragkey.proto = t.proto as _;
        p.fragkey.af = t.af as _;
        if p.later != 0 {
            return 0;
        }
    }
    let mut h = [0u8; 8];
    if ports(t.proto) || icmp(t) {
        if available < 8 {
            return -1;
        }
        let Some(first) = header::<8>(s, off) else {
            return -1;
        };
        h = first;
    }
    if ports(t.proto) {
        t.sport = be(h[0], h[1]);
        t.dport = be(h[2], h[3]);
        p.port_len = 8;
        if t.proto == 6 {
            let Some(b) = header::<2>(s, off + 12) else {
                return -1;
            };
            p.flags = (b[1] & 23) as _;
            p.port_len = (b[0] >> 4) as u32 * 4;
            if p.port_len < 20 || available < p.port_len {
                return -1;
            }
        } else if t.proto == 17 {
            let n = be(h[4], h[5]) as u32;
            if n < 8 || (p.more == 0 && n > available) || (t.af == 6 && be(h[6], h[7]) == 0) {
                return -1;
            }
        }
    } else if icmp(t) {
        p.kind = h[0] as u32;
        match (t.af, h[0]) {
            (4, 8) | (6, 128) => {
                if h[1] != 0 {
                    return -1;
                }
                t.sport = be(h[4], h[5]);
                p.echo = 1;
            }
            (4, 0) | (6, 129) => {
                if h[1] != 0 {
                    return -1;
                }
                t.dport = be(h[4], h[5]);
                p.echo = 2;
            }
            (4, 3 | 11 | 12) | (6, 0..=127) => p.icmp_error = 1,
            _ => {
                t.sport = p.kind as u16 + 1;
                t.dport = h[1] as u16 + 1;
            }
        }
    }
    0
}

#[no_mangle]
#[inline(never)]
unsafe extern "C" fn match_one(s: *mut Skb, p: *mut Packet, k: u32) -> i32 {
    let Some(p) = p.as_mut() else { return -1 };
    let Some(r) = rr_filters.get(&(p.cfg.bank * 512 + k)).as_ref() else {
        return -1;
    };
    if !matches_fields(p, r)
        || (r.interface != 0 && number(&rr_iface, p.cfg.bank * 512 + k) != p.ifindex)
    {
        return 0;
    }
    if r.mac_set != 0 {
        // Share one header read between all eligible ACL and routing rules.
        const ETHERNET: u32 = 8;
        if p.resolved & ETHERNET == 0 {
            if !load(s, 0, &mut p.ethernet) {
                return -1;
            }
            p.resolved |= ETHERNET;
        }
        if !matches_mac(&p.ethernet, r) {
            return 0;
        }
    }
    let bank = p.cfg.bank;
    if (r.geo != 0 && lookup(p, p.key.dst, r.geo).is_null())
        || !matches_owner(
            p,
            r,
            || bpf_get_socket_uid(s),
            || {
                rr_cookies
                    .get(&bpf_get_socket_cookie(s.cast()))
                    .as_ref()
                    .copied()
                    .unwrap_or(0)
            },
            || {
                let id = bpf_skb_ancestor_cgroup_id(s, 2);
                let key = [bank, id as u32, (id >> 32) as u32];
                rr_cgroup.get(&key).as_ref().copied().unwrap_or(0)
            },
        )
    {
        return 0;
    }
    r.action as i32
}
#[no_mangle]
#[inline(never)]
unsafe extern "C" fn match_rules(s: *mut Skb, p: *mut Packet, start: u32, end: u32) -> i32 {
    if p.is_null() {
        return -1;
    }
    for i in 0..256 {
        let k = start + i;
        if k >= end {
            break;
        }
        let a = match_one(s, p, k);
        if a != 0 {
            return a;
        }
    }
    0
}
#[inline(always)]
unsafe fn choose(s: *mut Skb, p: &mut Packet) -> u32 {
    let a = match_rules(s, p, p.cfg.nacl, p.cfg.end);
    if a < 0 {
        return 65;
    }
    let action = if a == 0 { p.cfg.fallback } else { a as u32 };
    // 64 means direct. Local sockets preserve the output chosen for
    // their namespace, socket mark and optional SO_BINDTODEVICE.
    let selected = decision::output(
        action,
        p.local != 0,
        p.input,
        matches!(p.path.kind, 1 | 3),
        p.path.id,
    );
    let Some(out) = port(p, selected).as_ref() else {
        return 65;
    };
    decision::egress(selected, out.index, out.masq & 16 != 0)
}
#[inline(always)]
unsafe fn allowed(s: *mut Skb, p: &mut Packet) -> bool {
    let a = match_rules(s, p, 0, p.cfg.nacl);
    let ok = decision::access(a != 0, a == 1, p.cfg.allow != 0) as u32;
    number(&rr_permit, 2 + ok) != 0
}
#[inline(always)]
unsafe fn bytes<const N: usize>(s: *mut Skb, off: u32) -> Option<[u8; N]> {
    let mut a = core::mem::MaybeUninit::<[u8; N]>::uninit();
    if bpf_skb_load_bytes(s.cast(), off, a.as_mut_ptr().cast(), N as u32) != 0 {
        return None;
    }
    Some(a.assume_init())
}

// The reverse index only identifies a candidate. Authorization needs the
// current generation, wire address, port, interface and a live session.
#[inline(always)]
unsafe fn step(p: &Packet, state: u32, inbound: u32) -> u32 {
    if p.later != 0 || p.icmp_error != 0 {
        return state;
    }
    if p.key.proto != 6 || p.cfg.strict == 0 {
        return 3;
    }
    // decode() retains SYN, ACK, FIN and RST. A plain ACK in either
    // direction preserves an established session, including data + PSH.
    if decision::established_ack(state, p.flags) {
        return state;
    }
    number(&rr_tcp, state * 64 + (p.reply ^ inbound) * 32 + p.flags)
}
#[inline(always)]
fn expiry(p: &Packet, state: u32) -> u64 {
    let c = &p.cfg;
    let seconds = match p.key.proto {
        6 => match state {
            0..=2 => c.opening,
            3 => c.established,
            _ => c.closing,
        },
        17 => c.udp,
        _ if icmp(&p.key) => {
            if p.key.af == 4 {
                c.icmp4
            } else {
                c.icmp6
            }
        }
        _ => c.other,
    };
    p.now + SECOND * seconds as u64
}
#[no_mangle]
#[inline(never)]
unsafe extern "C" fn reserve(p: *mut Packet) -> i32 {
    let Some(p) = p.as_mut() else { return 0 };
    let f = &mut p.flow;
    let r = Reference {
        generation: p.now,
        key: p.key,
    };
    let range = p.cfg.high - p.cfg.low + 1;
    if range == 0 {
        return 0;
    }
    let seed = bpf_get_prandom_u32();
    for i in 0..64 {
        if i >= p.cfg.tries {
            break;
        }
        if f.nat != 0 && (matches!(p.key.proto, 6 | 17 | 33 | 136) || p.echo != 0) {
            f.xport = p.cfg.low + (seed + i) % range;
        } else if i != 0 {
            break;
        }
        let w = Tuple {
            src: f.xip,
            sport: f.xport as u16,
            zone: f.out as u16,
            ..p.key
        };
        if let Some(old) = rr_reverse.get(&w).as_ref() {
            if let Some(s) = rr_ct.get(&old.key).as_ref() {
                if s.generation == old.generation && s.expires > p.now {
                    continue;
                }
            } else if old.generation >= p.now {
                continue;
            }
            rr_reverse.delete(&w);
        }
        if !rr_reverse.put(&w, &r, 1) {
            continue;
        }
        return rr_ct.put(&p.key, f, 1) as i32;
    }
    0
}
#[inline(always)]
unsafe fn valid_echo(p: &Packet, reverse: u32, live: u32) -> bool {
    p.echo == 0 || number(&rr_echo, (p.echo == 2) as u32 + 2 * reverse + 4 * live) != 0
}
#[no_mangle]
#[inline(never)]
unsafe extern "C" fn start_session(s: *mut Skb, p: *mut Packet) -> i32 {
    let Some(p) = p.as_mut() else { return 0 };
    if p.later != 0 || p.icmp_error != 0 || !valid_echo(p, 0, 0) {
        return 0;
    }
    if !allowed(s, p) {
        return -1;
    }
    p.flow.state = step(p, 0, 0);
    if p.flow.state == 0 {
        return 0;
    }
    let id = choose(s, p);
    if id > 62 {
        return -1;
    }
    let Some(out) = port(p, id).as_ref() else {
        return 0;
    };
    p.flow.generation = p.now;
    p.flow.expires = expiry(p, p.flow.state);
    p.flow.out = id;
    p.flow.origin_index = p.ifindex;
    p.flow.exit_index = out.index;
    p.flow.nat = translation(p, out);
    if p.flow.nat != 0
        && (if p.key.af == 4 {
            out.v4 == 0
        } else {
            same(out.v6, [0; 4])
        })
    {
        return 0;
    }
    p.flow.xip = if p.flow.nat == 0 {
        p.key.src
    } else if p.key.af == 4 {
        v4(out.v4)
    } else {
        out.v6
    };
    p.flow.xport = p.key.sport as u32;
    reserve(p)
}
#[no_mangle]
#[inline(never)]
unsafe extern "C" fn track(p: *mut Packet) -> i32 {
    use core::intrinsics::{atomic_cxchg, AtomicOrdering::SeqCst};
    let Some(p) = p.as_mut() else { return 0 };
    let mut key = Tuple {
        zone: p.input as u16,
        ..p.key
    };
    let mut gen = 0;
    let wire = Tuple {
        zone: p.input as u16,
        ..flip(p.key)
    };
    // Keep the RCU-protected session from the reverse lookup. Repeating
    // the hash lookup on every reply can also return a different record.
    let mut f = ptr::null_mut();
    if let Some(r) = rr_reverse.get(&wire).as_ref() {
        let candidate = rr_ct.get(&r.key);
        if !candidate.is_null()
            && (*candidate).generation == r.generation
            && (*candidate).expires > p.now
        {
            copy_words(&mut key, &r.key);
            gen = r.generation;
            p.reply = 1;
            f = candidate;
        }
    }
    if p.reply == 0 && p.host_input != 0 {
        return 0;
    }
    if p.reply == 0 {
        f = rr_ct.get(&key);
    }
    if f.is_null()
        || (*f).expires <= p.now
        || ((*f).state == 5 && p.reply == 0 && p.flags == 2)
        || !valid_interfaces(p, &key, f)
    {
        if p.reply != 0 {
            return -2;
        }
        if !f.is_null() {
            rr_ct.delete(&key)
        }
        p.key.zone = p.input as u16;
        return NEW_FLOW;
    }
    if p.later != 0 && p.frag_generation != (*f).generation {
        return -2;
    }
    if p.reply != 0 {
        // The reverse index is only a hint. Check all five conditions
        // directly instead of consulting two immutable truth tables.
        if !decision::reply_live(
            gen == (*f).generation,
            (*f).xport == p.key.dport as u32,
            same((*f).xip, p.key.dst),
            (*f).out == p.input,
            (*f).expires <= p.now,
        ) {
            return -2;
        }
    }
    let state = (*f).state;
    if !valid_echo(p, p.reply, 1) {
        return -2;
    }
    let next = step(p, state, 0);
    if next == 0 {
        return -2;
    }
    if p.icmp_error == 0 && p.later == 0 {
        if next != state
            && !atomic_cxchg::<u32, { SeqCst }, { SeqCst }>(
                ptr::addr_of_mut!((*f).state),
                state,
                next,
            )
            .1
        {
            return -2;
        }
        if p.key.proto == 17 {
            let phase = (*f).seen
                + 2 * (p.now > (*f).generation + p.cfg.stream_after as u64 * SECOND) as u32;
            let seconds = number(&rr_udp, phase);
            if seconds == 0 {
                return -2;
            }
            if p.reply != 0 {
                (*f).seen = 1
            }
            (*f).expires = p.now + SECOND * seconds as u64;
        } else {
            (*f).expires = expiry(p, next)
        }
    }
    // Forwarding only needs the translation, output and fragment identity.
    // Leave the shared session's mutable timer/state out of the scratch copy.
    p.flow.generation = (*f).generation;
    p.flow.nat = (*f).nat;
    if p.reply != 0 {
        p.flow.out = key.zone as u32;
        p.flow.xip = key.src;
        p.flow.xport = key.sport as u32;
    } else {
        p.flow.out = (*f).out;
        copy_words(&mut p.flow.xip, ptr::addr_of!((*f).xip));
        p.flow.xport = (*f).xport;
    }
    1
}

// BPF has no C runtime. Copy fixed ABI records word by word, without
// introducing out-of-line calls to libc or unaligned map accesses.
#[inline(always)]
unsafe fn copy_words<T: Copy>(dst: *mut T, src: *const T) {
    const {
        assert!(size_of::<T>() % 4 == 0 && core::mem::align_of::<T>() >= 4);
    }
    for i in 0..size_of::<T>() / 4 {
        dst.cast::<u32>()
            .add(i)
            .write_volatile(src.cast::<u32>().add(i).read_volatile());
    }
}
#[inline(always)]
unsafe fn l4(s: *mut Skb, off: u32, a: u32, b: u32, flags: u64) -> bool {
    bpf_l4_csum_replace(s, off, a as u64, b as u64, flags) != 0
}
#[inline(always)]
unsafe fn l3(s: *mut Skb, off: u32, a: u32, b: u32) -> bool {
    bpf_l3_csum_replace(s, off, a as u64, b as u64, 4) != 0
}
#[no_mangle]
#[inline(never)]
unsafe extern "C" fn rewrite(s: *mut Skb, p: *const Packet) -> i32 {
    let Some(p) = p.as_ref() else { return -1 };
    let t = &p.key;
    let v6 = t.af == 6;
    let addr = p.l2
        + match (v6, p.reply != 0) {
            (true, true) => 24,
            (true, false) => 8,
            (false, true) => 16,
            _ => 12,
        };
    let off = p.l4;
    let cs = if p.later != 0 {
        0
    } else {
        match t.proto {
            6 => off + 16,
            17 | 136 | 33 => off + 6,
            _ if icmp(t) => off + 2,
            _ => 0,
        }
    };
    let extra = if t.proto == 17 { 32 } else { 0 };
    let old = if p.reply != 0 { t.dst } else { t.src };
    for i in 0..4 {
        let a = old[i];
        let b = p.flow.xip[i];
        if (v6 || i == 0) && a != b {
            if (!v6 && l3(s, p.l2 + 10, a, b))
                || (cs != 0 && (v6 || !icmp(t)) && l4(s, cs, a, b, 20 | extra))
                || !put(s, addr + i as u32 * 4, &b)
            {
                return -1;
            }
        }
    }
    let a = if p.reply != 0 { t.dport } else { t.sport }.to_be();
    let b = (p.flow.xport as u16).to_be();
    if cs != 0
        && a != b
        && (l4(s, cs, a as _, b as _, 2 | extra)
            || !put(
                s,
                off + if p.echo != 0 {
                    4
                } else if p.reply != 0 {
                    2
                } else {
                    0
                },
                &b,
            ))
    {
        return -1;
    }
    0
}
// Both local redirection and transit can select a different route by rule.
// Never borrow another interface's gateway. Replies have their own lookup.
#[inline(always)]
unsafe fn forward_gateway(p: &Packet, id: u32) -> Addr {
    if p.path.id == id && matches!(p.path.kind, 1 | 3) {
        return p.path.via;
    }
    let mut k = Lpm {
        bits: 32,
        domain: p.cfg.bank * 1048576 + p.key.af as u32,
        ip: p.key.dst,
    };
    for x in &mut k.ip {
        ptr::write_volatile(x, 0)
    }
    if let Some(rt) = rr_routes.get(&k).as_ref() {
        if rt.id == id && rt.kind == 3 {
            return rt.via;
        }
    }
    [0; 4]
}
#[inline(always)]
unsafe fn send_port(s: *mut Skb, p: &Packet, out: &Port, nh: Addr) -> i32 {
    if out.l3 != 0 {
        return bpf_redirect(out.index, 0) as i32;
    }
    if p.l2 == 0 {
        let proto = (*s).protocol as u16;
        if bpf_skb_change_head(s, 14, 0) != 0 || !put(s, 12, &proto) {
            return DROP;
        }
    }
    let mut next: bpf_redir_neigh = zeroed();
    next.nh_family = if p.key.af == 4 { 2 } else { 10 };
    next.__bindgen_anon_1.ipv6_nh = nh;
    bpf_redirect_neigh(out.index, &mut next, 20, 0) as i32
}
#[inline(always)]
unsafe fn local_dst(p: &mut Packet) -> bool {
    if let Some(dst) = main_path(p, p.key.dst, false).as_ref() {
        copy_words(&mut p.path, dst)
    }
    let a = p.key.dst[0].to_be();
    p.path.kind == 2
        || if p.key.af == 4 {
            a >= 0xe0000000 || a == 0 || a >> 24 == 127
        } else {
            a >> 24 == 255 || a >> 22 == 1018
        }
}
#[inline(always)]
unsafe fn is_ip(s: *mut Skb) -> bool {
    matches!((*s).protocol, IP | V6)
}
#[inline(always)]
unsafe fn host_flow(s: *mut Skb, p: &mut Packet, boot: bool) -> u32 {
    let f = rr_host.get(&p.key);
    if !f.is_null() && (*f).expires > p.now {
        let id = (*f).out;
        let Some(dev) = port(p, id).as_ref() else {
            return 65;
        };
        if dev.index == (*f).index {
            (*f).expires = expiry(p, 3);
            return decision::egress(id, dev.index, dev.masq & 16 != 0);
        }
        // Never give an old redirected TCP flow the direct path on replacement.
        if p.key.proto == 6 && p.flags != 2 {
            return 65;
        }
    }
    if p.key.proto == 6 && p.flags != 2 {
        return p.input;
    }
    let id = if boot || p.cfg.local_output == 0 {
        p.input
    } else {
        choose(s, p)
    };
    if id <= 62 {
        let Some(dev) = port(p, id).as_ref() else {
            return 65;
        };
        rr_host.put(
            &p.key,
            &HostFlow {
                expires: expiry(p, 3),
                out: id,
                index: dev.index,
            },
            0,
        );
    }
    id
}
#[no_mangle]
#[link_section = "tcx/egress"]
pub unsafe extern "C" fn rr_local(s: *mut Skb) -> i32 {
    if (*s).ingress_ifindex != 0 || !is_ip(s) {
        return NEXT;
    }
    let Some(p) = begin(s).as_mut() else {
        return DROP;
    };
    p.local = 1;
    if decode(s, p) != 0
        || p.later != 0
        || p.more != 0
        || p.icmp_error != 0
        || p.echo == 2
        || local_dst(p)
    {
        return NEXT;
    }
    let Some(src) = main_path(p, p.key.src, true).as_ref() else {
        return NEXT;
    };
    if src.kind != 2 {
        return NEXT;
    }
    let id = host_flow(s, p, false);
    if id <= 62 && pmtu::apply(s, p, id, false, false) != 0 {
        return DROP;
    }
    if id == p.input {
        return NEXT;
    }
    if id > 62 {
        return DROP;
    }
    let Some(out) = port(p, id).as_ref() else {
        return DROP;
    };
    let mut nh = if p.key.af == 4 { v4(out.gw4) } else { out.gw6 };
    if out.l3 == 0 && same(nh, [0; 4]) {
        nh = forward_gateway(p, id);
    }
    if same(nh, [0; 4]) {
        nh = p.key.dst
    }
    send_port(s, p, out, nh)
}
#[no_mangle]
#[inline(never)]
unsafe extern "C" fn host_ok(s: *mut Skb, p: *mut Packet) -> i32 {
    let Some(p) = p.as_mut() else { return 0 };
    if p.icmp_error == 0 && p.echo != 1 && p.later == 0 {
        let f = rr_host.get(&flip(p.key));
        if !f.is_null() && (*f).out == p.input && (*f).index == p.ifindex && (*f).expires > p.now {
            (*f).expires = expiry(p, 3);
            return 1;
        }
    }
    allowed(s, p) as i32
}

#[inline(always)]
fn fold(x: u32) -> u16 {
    let x = (x & 65535) + (x >> 16);
    !((x & 65535) + (x >> 16)) as u16
}
#[inline(always)]
unsafe fn diff(buf: *mut u32, len: u32, seed: u32) -> u32 {
    bpf_csum_diff(ptr::null_mut(), 0, buf, len, seed) as u32
}
#[inline(always)]
unsafe fn seed6(a: Addr, b: Addr, len: u32) -> u32 {
    let mut q = [
        a[0],
        a[1],
        a[2],
        a[3],
        b[0],
        b[1],
        b[2],
        b[3],
        len.to_be(),
        58u32.to_be(),
    ];
    diff(q.as_mut_ptr(), 40, 0)
}
// Relay ownership is explicit. Do not proxy host addresses or DAD probes.
#[no_mangle]
#[inline(never)]
unsafe extern "C" fn answer_arp(s: *mut Skb, p: *mut Packet) -> i32 {
    let Some(p) = p.as_mut() else { return NEXT };
    if p.l2 != 14 || p.cfg.relay_down == 0 {
        return NEXT;
    }
    let Some(mut a) = bytes::<42>(s, 0) else {
        return NEXT;
    };
    if be(a[14], a[15]) != 1
        || be(a[16], a[17]) != 0x0800
        || a[18] != 6
        || a[19] != 4
        || be(a[20], a[21]) != 1
    {
        return NEXT;
    }
    let sip = read!(a, 28, u32);
    let tip = read!(a, 38, u32);
    if sip == 0 || tip == sip || a[6] & 1 != 0 {
        return NEXT;
    }
    p.key.af = 4;
    let target = v4(tip);
    let Some(route) = lookup(p, target, 0).as_ref() else {
        return NEXT;
    };
    if route.kind != 1 || route.id == p.input {
        return NEXT;
    }
    let downstream = p.input + 1 == p.cfg.relay_down;
    if downstream && route.id + 1 != p.cfg.relay_up
        || !downstream && lookup(p, target, 1024 + p.input).is_null()
    {
        return NEXT;
    }
    let Some(link) = port(p, p.input).as_ref() else {
        return DROP;
    };
    for i in 0..6 {
        a[i] = a[i + 6];
        a[i + 6] = link.mac[i];
        a[i + 32] = a[i + 22];
        a[i + 22] = link.mac[i];
    }
    a[21] = 2;
    a[28..32].copy_from_slice(&tip.to_ne_bytes());
    a[38..42].copy_from_slice(&sip.to_ne_bytes());
    if !put(s, 0, &a) {
        return DROP;
    }
    bpf_redirect(link.index, 0) as i32
}
#[no_mangle]
#[inline(never)]
unsafe extern "C" fn answer_ns(s: *mut Skb, p: *const Packet) -> i32 {
    let Some(p) = p.as_ref() else { return NEXT };
    if p.cfg.relay_down == 0
        || p.l2 != 14
        || p.ttl != 255
        || p.l4 != 54
        || p.length != 72
        || same(p.key.src, [0; 4])
    {
        return NEXT;
    }
    let mut msg = core::mem::MaybeUninit::<[u32; 8]>::uninit();
    let Some(remote) = bytes::<6>(s, 6) else {
        return NEXT;
    };
    if bpf_skb_load_bytes(s.cast(), 54, msg.as_mut_ptr().cast(), 32) != 0 {
        return NEXT;
    }
    let mut msg = msg.assume_init();
    if msg[0] & 0xffff != 135 {
        return NEXT;
    }
    let target = read!(msg, 8, Addr);
    if lookup(p, target, 1024 + p.input).is_null() {
        return NEXT;
    }
    if fold(diff(msg.as_mut_ptr(), 32, seed6(p.key.src, p.key.dst, 32))) != 0 {
        return DROP;
    }
    let Some(link) = port(p, p.input).as_ref() else {
        return DROP;
    };
    let local = ptr::read_unaligned(link.mac.as_ptr().cast::<Mac>());
    msg[0] = 136;
    msg[1] = 0x60000000u32.to_be();
    msg[6] = 0x0102;
    ptr::write_unaligned(msg.as_mut_ptr().cast::<u8>().add(26).cast::<Mac>(), local);
    msg[0] |= (fold(diff(msg.as_mut_ptr(), 32, seed6(target, p.key.src, 32))) as u32) << 16;
    if !put(s, 0, &remote)
        || !put(s, 6, &local)
        || !put(s, 22, &target)
        || !put(s, 38, &p.key.src)
        || !put(s, 54, &msg)
    {
        return DROP;
    }
    bpf_redirect(link.index, 0) as i32
}

// Quote the original IP packet before changing the hop count or applying NAT.
#[no_mangle]
#[inline(never)]
unsafe extern "C" fn problem(s: *mut Skb, p: *const Packet, mtu: u32) -> i32 {
    let Some(p) = p.as_ref() else { return DROP };
    if p.icmp_error != 0 || p.later != 0 || (*s).gso_size != 0 {
        return DROP;
    }
    let Some(link) = port(p, p.input).as_ref() else {
        return DROP;
    };
    let l = p.l2;
    let expired = p.ttl <= 1;
    let mut ip = p.key.src;
    if p.key.af == 4 {
        let mut frame = core::mem::MaybeUninit::<[u32; 14]>::uninit();
        let a = frame.as_mut_ptr().cast::<u32>();
        if link.v4 == 0
            || p.l4 - l != 20
            || bpf_skb_load_bytes(s.cast(), l, a.add(7).cast(), 28) != 0
        {
            return DROP;
        }
        a.write(0x38000045);
        a.add(1).write(0);
        a.add(2).write(0x140);
        a.add(3).write(link.v4);
        a.add(4).write(ip[0]);
        a.add(5).write(if expired { 11 } else { 0x403 });
        a.add(6).write(if expired { 0 } else { mtu.to_be() });
        *a.add(2) |= (fold(diff(a, 20, 0)) as u32) << 16;
        *a.add(5) |= (fold(diff(a.add(5), 36, 0)) as u32) << 16;
        if bpf_skb_change_tail(s, l + 56, 0) != 0 || !put(s, l, frame.assume_init_ref()) {
            return DROP;
        }
    } else {
        let mut frame = core::mem::MaybeUninit::<[u32; 24]>::uninit();
        let a = frame.as_mut_ptr().cast::<u32>();
        if same(link.v6, [0; 4]) || bpf_skb_load_bytes(s.cast(), l, a.add(12).cast(), 48) != 0 {
            return DROP;
        }
        a.write(0x60);
        a.add(1).write(0x403a3800);
        a.add(2).cast::<Addr>().write(link.v6);
        a.add(6).cast::<Addr>().write(ip);
        a.add(10).write(if expired { 3 } else { 2 });
        a.add(11).write(if expired { 0 } else { mtu.to_be() });
        *a.add(10) |= (fold(diff(a.add(10), 56, seed6(link.v6, ip, 56))) as u32) << 16;
        if bpf_skb_change_tail(s, l + 96, 0) != 0 || !put(s, l, frame.assume_init_ref()) {
            return DROP;
        }
    }
    if let Some(rt) = lookup(p, ip, 0).as_ref() {
        if rt.id == p.input && !same(rt.via, [0; 4]) {
            ip = rt.via
        }
    }
    send_port(s, p, link, ip)
}

// Decode the original transport tuple quoted in an ICMP error. A related
// error may use an existing translation, but cannot create or refresh one.
#[no_mangle]
#[inline(never)]
unsafe extern "C" fn related(s: *mut Skb, p: *mut Packet) -> i32 {
    let Some(p) = p.as_mut() else { return 0 };
    if p.later != 0 || p.more != 0 {
        return 0;
    }
    let q = p.l4 + 8;
    let h;
    let mut w: Tuple;
    let src;
    let dst;
    let proto;
    if p.key.af == 4 {
        let Some(ip) = bytes::<20>(s, q) else {
            return 0;
        };
        if ip[0] != 0x45 || be(ip[6], ip[7]) & 8191 != 0 {
            return 0;
        }
        src = v4(read!(ip, 12, u32));
        dst = v4(read!(ip, 16, u32));
        proto = ip[9];
        h = q + 20;
    } else {
        let Some(ip) = bytes::<40>(s, q) else {
            return 0;
        };
        if ip[0] >> 4 != 6 {
            return 0;
        }
        src = read!(ip, 8, Addr);
        dst = read!(ip, 24, Addr);
        proto = ip[6];
        h = q + 40;
    }
    w = Tuple {
        src,
        dst,
        sport: 0,
        dport: 0,
        proto,
        af: p.key.af,
        zone: p.input as _,
    };
    if h + 8 > p.l2 + p.length || !same(w.src, p.key.dst) {
        return 0;
    }
    let Some(b) = bytes::<8>(s, h) else { return 0 };
    if ports(w.proto) {
        w.sport = be(b[0], b[1]);
        w.dport = be(b[2], b[3]);
    } else if icmp(&w) {
        match (w.af, b[0]) {
            (4, 8) | (6, 128) => w.sport = be(b[4], b[5]),
            (4, 0) | (6, 129) => w.dport = be(b[4], b[5]),
            _ => return 0,
        }
    }
    if rr_reverse.get(&w).is_null() && p.host_input == 0 {
        let k = Tuple {
            zone: p.input as u16,
            ..flip(w)
        };
        let Some(f) = rr_ct.get(&k).as_ref() else {
            return 0;
        };
        if f.expires <= p.now || f.nat != 0 || !valid_interfaces(p, &k, f) {
            return 0;
        }
        copy_words(&mut p.flow, f);
        return 1;
    }
    let Some(r) = rr_reverse.get(&w).as_ref() else {
        if p.host_input != 0 {
            w.zone = 0;
            if let Some(f) = rr_host.get(&w).as_ref() {
                if f.out == p.input && f.index == p.ifindex && f.expires > p.now {
                    return 2;
                }
            }
        }
        return 0;
    };
    let Some(f) = rr_ct.get(&r.key).as_ref() else {
        return 0;
    };
    if !valid_interfaces(p, &r.key, f)
        || f.generation != r.generation
        || f.expires <= p.now
        || f.out != p.input
        || !same(f.xip, w.src)
        || f.xport != w.sport as u32
    {
        return 0;
    }
    copy_words(&mut p.flow, f);
    p.reply = 1;
    p.flow.out = r.key.zone as u32;
    copy_words(&mut p.flow.xip, &r.key.src);
    p.flow.xport = r.key.sport as _;
    if f.nat == 0 {
        return 1;
    }
    let outer = p.l4 + 2;
    let mut cs = match w.proto {
        17 | 136 | 33 => h + 6,
        _ if icmp(&w) => h + 2,
        6 if h + 18 <= p.l2 + p.length => h + 16,
        _ => 0,
    };
    let mut before = 0u16;
    let mut after = 0u16;
    let mut ipcheck = 0u16;
    if cs != 0 && !load(s, cs, &mut before) {
        return -2;
    }
    if w.proto == 17 && before == 0 {
        cs = 0
    }
    if w.af == 4 && !load(s, q + 10, &mut ipcheck) {
        return -2;
    }
    for i in 0..4 {
        let a = w.src[i];
        let b = p.flow.xip[i];
        if a == b {
            continue;
        }
        if (w.af == 4 && (l3(s, q + 10, a, b) || l3(s, p.l2 + 10, a, b)))
            || (cs != 0 && (w.af == 6 || !icmp(&w)) && l4(s, cs, a, b, 20))
            || (w.af == 6 && l4(s, outer, a, b, 20))
            || l4(s, outer, a, b, 4)
            || !put(s, q + if w.af == 4 { 12 } else { 8 } + 4 * i as u32, &b)
            || !put(s, p.l2 + if w.af == 4 { 16 } else { 24 } + 4 * i as u32, &b)
        {
            return -2;
        }
    }
    if w.af == 4 && (!load(s, q + 10, &mut after) || l4(s, outer, ipcheck as _, after as _, 2)) {
        return -2;
    }
    let a = w.sport.to_be();
    let b = (p.flow.xport as u16).to_be();
    if a != b
        && ((cs != 0 && l4(s, cs, a as _, b as _, 2))
            || l4(s, outer, a as _, b as _, 2)
            || !put(s, h + if icmp(&w) { 4 } else { 0 }, &b))
    {
        return -2;
    }
    if cs != 0 && (!load(s, cs, &mut after) || l4(s, outer, before as _, after as _, 2)) {
        return -2;
    }
    p.flow.nat = 0;
    1
}

#[no_mangle]
#[link_section = "tcx/egress"]
pub unsafe extern "C" fn rr_boot_out(s: *mut Skb) -> i32 {
    if (*s).ingress_ifindex != 0 || !is_ip(s) {
        return NEXT;
    }
    if let Some(p) = begin(s).as_mut() {
        if decode(s, p) == 0 && p.later == 0 && p.icmp_error == 0 && p.echo != 2 {
            host_flow(s, p, true);
        }
    }
    NEXT
}
#[no_mangle]
#[link_section = "tcx/ingress"]
pub unsafe extern "C" fn rr_boot(s: *mut Skb) -> i32 {
    if !is_ip(s) {
        return NEXT;
    }
    let Some(p) = begin(s).as_mut() else {
        return DROP;
    };
    if decode(s, p) != 0 {
        return DROP;
    }
    p.host_input = 1;
    p.reply = 1;
    if (p.icmp_error != 0 && related(s, p) == 2) || host_ok(s, p) != 0 {
        NEXT
    } else {
        DROP
    }
}

#[inline(always)]
fn drop_count(counter: &mut u64) -> i32 {
    *counter += 1;
    DROP
}
#[inline(always)]
unsafe fn host_verdict(s: *mut Skb, p: &mut Packet, stats: &mut Stats) -> i32 {
    if host_ok(s, p) != 0 {
        if pmtu::apply(s, p, p.input, true, false) != 0 {
            return drop_count(&mut stats.error);
        }
        PASS
    } else {
        drop_count(&mut stats.deny)
    }
}
// Stateless forwarding for packets without a usable session (e.g. ICMP
// errors after restart). Never guess a missing reverse NAT mapping.
#[no_mangle]
#[inline(never)]
unsafe extern "C" fn untracked(s: *mut Skb, p: *mut Packet) -> i32 {
    let Some(p) = p.as_mut() else { return 0 };
    if !allowed(s, p) {
        return -1;
    }
    let id = choose(s, p);
    if id > 62 {
        return -1;
    }
    let Some(link) = port(p, id).as_ref() else {
        return 0;
    };
    if translation(p, link) != 0 {
        return 0;
    }
    p.flow.out = id;
    p.flow.nat = 0;
    1
}

// A unicast DHCP offer precedes installation of the leased local route.
// Keep it subject to the normal host firewall, never forward it as transit.
#[inline(always)]
unsafe fn lease_reply(s: *mut Skb, p: &Packet) -> bool {
    if p.key.af != 4
        || p.key.proto != 17
        || p.key.sport != 67
        || p.key.dport != 68
        || p.later != 0
        || p.more != 0
        || p.l2 != 14
        || p.length + p.l2 < p.l4 + 248
    {
        return false;
    }
    let Some(h) = bytes::<42>(s, p.l4) else {
        return false;
    };
    if be(h[4], h[5]) < 248
        || h[8] != 2
        || h[9] != 1
        || h[10] != 6
        || read!(h, 24, u32) != p.key.dst[0]
        || bytes::<4>(s, p.l4 + 244) != Some([99, 130, 83, 99])
    {
        return false;
    }
    let Some(link) = port(p, p.input).as_ref() else {
        return false;
    };
    for i in 0..6 {
        if h[i + 36] != link.mac[i] {
            return false;
        }
    }
    true
}
#[no_mangle]
#[link_section = "tcx/ingress"]
pub unsafe extern "C" fn rr_forward(s: *mut Skb) -> i32 {
    if (*s).protocol == ARP {
        return answer_arp(s, begin(s));
    }
    if !is_ip(s) {
        return NEXT;
    }
    let Some(stats) = rr_stats.get(&0).as_mut() else {
        return DROP;
    };
    let Some(p) = begin(s).as_mut() else {
        return DROP;
    };
    if decode(s, p) != 0 {
        return drop_count(&mut stats.invalid);
    }
    if p.kind == 135 && p.key.af == 6 {
        let a = answer_ns(s, p);
        if a != NEXT {
            return a;
        }
    }
    let local = local_dst(p) || lease_reply(s, p);
    p.reply = 0;
    p.host_input = local as u32;
    if local && p.path.kind != 2 {
        return host_verdict(s, p, stats);
    }
    if decision::check_source(local, p.cfg.rpf) {
        let bits = match main_path(p, p.key.src, true).as_ref() {
            Some(src) if !matches!(src.kind, 2 | 4) => 1 + 2 * (src.id == p.input) as u32,
            _ => 0,
        };
        if number(&rr_rpf, bits) == 0 {
            return drop_count(&mut stats.invalid);
        }
    }
    if p.later != 0 {
        let f = rr_frag.get(&p.fragkey);
        if !f.is_null() && (*f).expires > p.now {
            p.frag_generation = (*f).generation;
            p.key.sport = (*f).sport;
            p.key.dport = (*f).dport;
        } else if local {
            return host_verdict(s, p, stats);
        } else if p.cfg.strict != 0 {
            return drop_count(&mut stats.invalid);
        }
    }
    let mut ok = if p.icmp_error != 0 {
        related(s, p)
    } else {
        track(p)
    };
    if p.icmp_error != 0
        && p.cfg.clamp != 0
        && p.cfg.discover != 0
        && decision::learn_pmtu(ok == 2, p.host_input != 0)
    {
        pmtu::feedback(s, p);
    }
    if ok == 2 {
        return PASS;
    }
    if ok > 0 && p.icmp_error != 0 {
        stats.related += 1
    }
    if ok == 0 && local {
        return host_verdict(s, p, stats);
    }
    // Preserve the main-table result until we know the direction. New
    // flows and untracked packets need the policy path for onlink rules.
    let resolved = ok == NEW_FLOW || (ok == 0 && p.cfg.strict == 0);
    if resolved && p.cfg.table_count != 0 {
        policy(p);
    }
    if ok == NEW_FLOW {
        ok = start_session(s, p)
    }
    if ok == 0 && p.cfg.strict == 0 {
        ok = untracked(s, p)
    }
    if ok <= 0 {
        return match ok {
            -1 => drop_count(&mut stats.deny),
            -2 => drop_count(&mut stats.invalid),
            _ => drop_count(&mut stats.miss),
        };
    }
    if p.more != 0 && p.later == 0 {
        let f = Fragment {
            expires: p.now + SECOND * p.cfg.frag as u64,
            generation: p.flow.generation,
            sport: p.key.sport,
            dport: p.key.dport,
            pad: 0,
        };
        if !rr_frag.put(&p.fragkey, &f, 0) {
            return drop_count(&mut stats.error);
        }
    }
    let id = p.flow.out;
    let Some(out) = port(p, id).as_ref() else {
        return drop_count(&mut stats.error);
    };
    if decision::egress(id, out.index, out.masq & 16 != 0) > 62 {
        return drop_count(&mut stats.miss);
    }
    let dst = if p.reply != 0 { p.flow.xip } else { p.key.dst };
    let mut nh = if p.key.af == 4 { v4(out.gw4) } else { out.gw6 };
    let fixed = !same(nh, [0; 4]);
    if decision::needs_policy(
        resolved,
        p.reply != 0,
        out.l3 != 0,
        fixed,
        p.cfg.table_count,
    ) {
        policy(p);
    }
    if !fixed && out.l3 == 0 {
        if decision::reuse_main(p.reply != 0, same(dst, p.key.dst)) {
            // local_dst already resolved this exact address in the same
            // snapshot. A translated reply must resolve the original peer.
            if p.path.id == id {
                nh = p.path.via
            }
        } else if p.reply != 0 {
            if let Some(rt) = main_path(p, dst, false).as_ref() {
                if rt.id == id {
                    nh = rt.via
                }
            }
        } else {
            nh = forward_gateway(p, id);
        }
        if same(nh, [0; 4]) {
            nh = dst
        }
    }
    let gso = (*s).gso_size;
    if p.ttl <= 1 || (p.length > out.mtu && (gso == 0 || gso + p.l4 - p.l2 + p.port_len > out.mtu))
    {
        stats.mtu += 1;
        return problem(s, p, out.mtu);
    }
    let reply = p.reply != 0;
    if pmtu::apply(s, p, if reply { p.input } else { id }, reply, true) != 0 {
        return drop_count(&mut stats.error);
    }
    let ttl = (p.ttl - 1) as u8;
    if (p.key.af == 4 && bpf_l3_csum_replace(s, p.l2 + 10, p.ttl as _, ttl as _, 2) != 0)
        || !put(s, p.l2 + if p.key.af == 4 { 8 } else { 7 }, &ttl)
    {
        return drop_count(&mut stats.error);
    }
    if p.flow.nat != 0 {
        if rewrite(s, p) != 0 {
            return drop_count(&mut stats.error);
        }
        stats.nat += 1;
    }
    stats.tx += 1;
    send_port(s, p, out, nh)
}

// Resolve simple ordered Linux policy lookups before the main table.
// Each layer is a distinct LPM trie domain in the same snapshot bank.
#[no_mangle]
#[inline(never)]
unsafe extern "C" fn policy(p: *mut Packet) -> i32 {
    let Some(p) = p.as_mut() else { return 0 };
    for i in 0..16 {
        if i >= p.cfg.table_count {
            break;
        }
        let Some(rule) = rr_tables.get(&(16 * p.cfg.bank + i)).as_ref() else {
            break;
        };
        if rule[0] != p.key.af as u32 || p.mark & rule[1] != rule[2] {
            continue;
        }
        if rule[3] == 0 {
            break;
        }
        if let Some(dst) = lookup(p, p.key.dst, 2048 + i).as_ref() {
            copy_words(&mut p.path, dst);
            break;
        }
    }
    0
}
#[inline(always)]
unsafe fn valid_interfaces(p: &Packet, key: &Tuple, f: *const Session) -> bool {
    let a = port(p, key.zone as u32);
    let b = port(p, (*f).out);
    !a.is_null()
        && !b.is_null()
        && decision::identities((*a).index, (*f).origin_index, (*b).index, (*f).exit_index)
        && ((*f).nat == 0 || same((*f).xip, if key.af == 4 { v4((*b).v4) } else { (*b).v6 }))
}
#[inline(always)]
unsafe fn translation(p: &Packet, out: &Port) -> u32 {
    let from = port(p, p.input);
    let mut flags = out.masq;
    if !from.is_null() && out.l3 == 0 && out.index != p.ifindex {
        flags |= (*from).masq >> 2
    }
    flags & if p.key.af == 4 { 1 } else { 2 }
}

#[path = "pmtu.rs"]
mod pmtu;

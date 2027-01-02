// Shared fixed-width ABI and packet predicates for TCX and native Rust.
type Addr = [u32; 4];
#[cfg(target_arch = "bpf")]
type Mac = [u8; 6];
macro_rules! record {
    ($name:ident {$($field:ident:$t:ty),*$(,)?})=>{
        #[repr(C)] #[derive(Default,Clone,Copy)] struct $name{$($field:$t,)*}
    }
}
record!(Tuple {
    src: Addr,
    dst: Addr,
    sport: u16,
    dport: u16,
    af: u8,
    proto: u8,
    zone: u16
});
record!(Port {
    index: u32,
    l3: u32,
    mtu: u32,
    v4: u32,
    v6: Addr,
    masq: u32,
    gw4: u32,
    gw6: Addr,
    mac: [u8; 8],
    adjust4: u32,
    adjust6: u32
});
record!(Config {
    bank: u32,
    relay_up: u32,
    fallback: u32,
    nacl: u32,
    end: u32,
    allow: u32,
    opening: u32,
    established: u32,
    closing: u32,
    udp: u32,
    other: u32,
    frag: u32,
    low: u32,
    high: u32,
    tries: u32,
    stream_after: u32,
    icmp4: u32,
    icmp6: u32,
    strict: u32,
    relay_down: u32,
    local_output: u32,
    table_count: u32,
    clamp: u32,
    discover: u32,
    min4: u32,
    min6: u32,
    max4: u32,
    max6: u32,
    cache: u32,
    rpf: u32,
    local4: u32,
    local6: u32,
    revision: u64
});
record!(Filter {
    src: Addr,
    sm: Addr,
    dst: Addr,
    dm: Addr,
    sl: u32,
    sh: u32,
    dl: u32,
    dh: u32,
    af: u32,
    proto: u32,
    action: u32,
    dscp: u32,
    mark: u32,
    uid: u32,
    uid_set: u32,
    local: u32,
    onlink: u32,
    nlo: u32,
    nhi: u32,
    interface: u32,
    comm: u32,
    service: u32,
    geo: u32,
    kind: u32,
    ttl: u32,
    host_input: u32,
    mac_set: u32,
    ethernet: [u8; 12]
});
record!(Lpm {
    bits: u32,
    domain: u32,
    ip: Addr
});
record!(Path {
    kind: u32,
    id: u32,
    via: Addr
});
#[cfg(target_arch = "bpf")]
record!(Stats {
    tx: u64,
    nat: u64,
    deny: u64,
    invalid: u64,
    miss: u64,
    mtu: u64,
    error: u64,
    related: u64,
    clamp4: u64,
    clamp6: u64,
    ptb: u64
});
record!(Session {
    generation: u64,
    expires: u64,
    xip: Addr,
    xport: u32,
    out: u32,
    nat: u32,
    state: u32,
    origin_index: u32,
    seen: u32,
    exit_index: u32,
    pad: u32
});
record!(Reference {
    generation: u64,
    key: Tuple
});
record!(FragKey {
    src: Addr,
    dst: Addr,
    id: u32,
    input: u32,
    af: u16,
    proto: u16
});
#[cfg(target_arch = "bpf")]
record!(Fragment {
    expires: u64,
    generation: u64,
    sport: u16,
    dport: u16,
    pad: u32
});
#[cfg(target_arch = "bpf")]
record!(HostFlow {
    expires: u64,
    out: u32,
    index: u32
});
record!(Packet {
    key: Tuple,
    flow: Session,
    cfg: Config,
    path: Path,
    fragkey: FragKey,
    now: u64,
    frag_generation: u64,
    input: u32,
    l2: u32,
    l4: u32,
    flags: u32,
    ttl: u32,
    dscp: u32,
    length: u32,
    more: u32,
    later: u32,
    echo: u32,
    icmp_error: u32,
    port_len: u32,
    reply: u32,
    local: u32,
    ifindex: u32,
    mark: u32,
    uid: u32,
    comm: u32,
    service: u32,
    resolved: u32,
    kind: u32,
    host_input: u32,
    ethernet: [u8; 12]
});
#[inline(always)]
fn matches_mac(ethernet: &[u8; 12], r: &Filter) -> bool {
    let mut src = 0;
    let mut dst = 0;
    for i in 0..6 {
        src |= ethernet[6 + i] ^ r.ethernet[6 + i];
        dst |= ethernet[i] ^ r.ethernet[i];
    }
    (r.mac_set & 1 == 0 || src == 0) && (r.mac_set & 2 == 0 || dst == 0)
}
#[inline(always)]
fn ports(proto: u8) -> bool {
    matches!(proto, 6 | 17 | 33 | 132 | 136)
}
#[inline(always)]
fn matches_fields(p: &Packet, r: &Filter) -> bool {
    let t = &p.key;
    let d = t.dport as u32;
    let s = t.sport as u32;
    if (r.host_input != 0 && r.host_input != p.host_input + 1)
        || (r.kind != 0 && r.kind != p.kind + 1)
        || (r.ttl != 0 && r.ttl != p.ttl + 1)
        || (r.af != 0 && r.af != t.af as u32)
        || (r.proto != 0 && r.proto != t.proto as u32 + 1)
        || (r.dscp != 0 && r.dscp != p.dscp + 1)
        || p.mark & r.mark != r.mark
        || (r.local != 0 && r.local != p.local + 1)
        || (r.mac_set != 0 && p.l2 != 14)
        || (r.onlink != 0 && r.onlink != 1 + (p.path.kind == 1) as u32)
        || (p.local == 0 && (r.uid_set | r.comm | r.service) != 0)
        || (r.nhi != 0 && d >= r.nlo && d < r.nhi && ports(t.proto))
        || ((r.sh != 0 || r.dh != 0) && !ports(t.proto))
        || (r.sh != 0 && (s < r.sl || s >= r.sh))
        || (r.dh != 0 && (d < r.dl || d >= r.dh))
    {
        return false;
    }
    let mut bad = 0;
    for i in 0..4 {
        bad |= ((t.src[i] & r.sm[i]) ^ r.src[i]) | ((t.dst[i] & r.dm[i]) ^ r.dst[i]);
    }
    bad == 0
}

// Local TCX only. Cache misses as well as hits. UID zero is a valid owner.
#[cfg(any(target_arch = "bpf", test))]
#[inline(always)]
fn matches_owner(
    p: &mut Packet,
    r: &Filter,
    uid: impl FnOnce() -> u32,
    comm: impl FnOnce() -> u32,
    service: impl FnOnce() -> u32,
) -> bool {
    const UID: u32 = 1;
    const COMM: u32 = 2;
    const SERVICE: u32 = 4;
    if r.uid_set != 0 {
        if p.resolved & UID == 0 {
            p.uid = uid();
            p.resolved |= UID;
        }
        if p.uid != r.uid {
            return false;
        }
    }
    if r.comm != 0 {
        if p.resolved & COMM == 0 {
            p.comm = comm();
            p.resolved |= COMM;
        }
        if p.comm != r.comm {
            return false;
        }
    }
    if r.service != 0 {
        if p.resolved & SERVICE == 0 {
            p.service = service();
            p.resolved |= SERVICE;
        }
        if p.service != r.service {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod owner_tests {
    use super::*;

    #[test]
    fn ethernet_only_matches_present_addresses() {
        let mut rule = Filter {
            mac_set: 3,
            ethernet: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
            ..Default::default()
        };
        assert!(!matches_fields(&Packet::default(), &rule));
        assert!(matches_fields(
            &Packet {
                l2: 14,
                ..Default::default()
            },
            &rule
        ));
        for bits in 0..=3 {
            rule.mac_set = bits;
            assert!(matches_mac(&rule.ethernet, &rule));
            for index in 0..12 {
                let mut changed = rule.ethernet;
                changed[index] ^= 1;
                let flag = if index < 6 { 2 } else { 1 };
                assert_eq!(matches_mac(&changed, &rule), bits & flag == 0);
            }
        }
    }

    fn run(local: u32, rules: &[Filter]) -> (Option<u32>, [u32; 3]) {
        let mut p = Packet {
            local,
            mark: 4097,
            dscp: 4,
            ..Default::default()
        };
        let (mut u, mut c, mut s) = (0, 0, 0);
        let hit = rules.iter().find(|r| {
            matches_fields(&p, r)
                && matches_owner(
                    &mut p,
                    r,
                    || {
                        u += 1;
                        0
                    },
                    || {
                        c += 1;
                        0
                    },
                    || {
                        s += 1;
                        7
                    },
                )
        });
        (hit.map(|r| r.action), [u, c, s])
    }

    #[test]
    fn ordered_lookups() {
        let mark = Filter {
            local: 2,
            mark: 4096,
            action: 64,
            ..Default::default()
        };
        let dscp = Filter {
            dscp: 5,
            action: 3,
            ..Default::default()
        };
        let process = Filter {
            comm: 1,
            action: 63,
            ..Default::default()
        };
        let root = Filter {
            uid_set: 1,
            action: 1,
            ..Default::default()
        };
        let service = Filter {
            service: 7,
            action: 2,
            ..Default::default()
        };
        let excluded = Filter { mark: 2, ..process };
        let wrong_uid = Filter {
            uid: 1,
            uid_set: 1,
            service: 7,
            ..process
        };
        assert_eq!(
            run(1, &[excluded, mark, process, root, service]),
            (Some(64), [0; 3])
        );
        assert_eq!(run(1, &[dscp, root]), (Some(3), [0; 3]));
        assert_eq!(run(1, &[wrong_uid, mark]), (Some(64), [1, 0, 0]));
        assert_eq!(
            run(1, &[process, process, wrong_uid, root, mark]),
            (Some(1), [1, 1, 0])
        );
        assert_eq!(
            run(
                1,
                &[
                    Filter {
                        service: 8,
                        ..service
                    },
                    service
                ]
            ),
            (Some(2), [0, 0, 1])
        );
        assert_eq!(
            run(0, &[root, service, process, mark, dscp]),
            (Some(3), [0; 3])
        );
    }
}

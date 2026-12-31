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
    wan: u32,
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
    relay: u32,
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
    local6: u32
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
    host_input: u32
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
    kind: u32,
    host_input: u32
});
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
        || (r.onlink != 0 && r.onlink != 1 + (p.path.kind == 1) as u32)
        || (r.uid_set != 0 && (p.local == 0 || r.uid != p.uid))
        || (r.comm != 0 && r.comm != p.comm)
        || (r.service != 0 && r.service != p.service)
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

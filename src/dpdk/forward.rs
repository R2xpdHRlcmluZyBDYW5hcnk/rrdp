//! Native transit for ordinary Ethernet TCP/UDP. Nothing enters the
//! transmit batch until the policy, neighbor and shared state all agree.
use super::{maps::SharedMap as Map, Neighbors};
use crate::{fast::Fast, rules};
use anyhow::{ensure, Context, Result};
use libbpf_sys::{BPF_EXIST, BPF_NOEXIST};
include!("../../bpf/src/wire.rs");
use crate::decision;
#[path = "packet.rs"]
mod packet;

const SECOND: u64 = 1_000_000_000;
fn now() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) },
        0
    );
    ts.tv_sec as u64 * SECOND + ts.tv_nsec as u64
}
fn flip(t: Tuple) -> Tuple {
    Tuple {
        src: t.dst,
        dst: t.src,
        sport: t.dport,
        dport: t.sport,
        ..t
    }
}
fn address(port: Port, af: u8) -> Addr {
    if af == 4 {
        [port.v4, 0, 0, 0]
    } else {
        port.v6
    }
}
pub(super) enum Action {
    Wire(usize),
    Host,
    Drop,
}
// Bounded one-way cache of exact lookups. A collision only forces
// another trie read. Publication invalidates positive and negative hits.
type Entry = std::cell::Cell<Option<(u32, Addr, Option<Path>)>>;
type Locks = std::sync::Arc<Vec<std::sync::Mutex<()>>>;
pub(super) struct Engine {
    locks: Option<Locks>,
    cache: Vec<Entry>,
    ct: Map<Tuple, Session>,
    reverse: Map<Tuple, Reference>,
    routes: Map<Lpm, Path>,
    cfg_map: Map<u32, Config>,
    ports: Map<u32, Port>,
    iface: Map<u32, u32>,
    filters: Map<u32, Filter>,
    tables: Map<u32, [u32; 4]>,
    filters_now: Vec<Filter>,
    layers: Vec<[u32; 4]>,
    cfg: Config,
    devices: [Port; 2],
    ids: [u32; 2],
    ifindices: [u32; 2],
    rev: u64,
    cfg_udp_stream: u32,
}
impl Engine {
    pub(super) fn open(
        fast: &Fast,
        ids: [u32; 2],
        ifindices: [u32; 2],
        locks: Option<Locks>,
    ) -> Result<Self> {
        let o = &fast.obj;
        // All map records come from the shared repr(C) ABI. The handle
        // checks both key and value sizes against the loaded BTF maps.
        unsafe {
            Ok(Self {
                locks,
                cache: vec![Entry::new(None); 4096],
                ct: Map::open(o, c"rr_ct")?,
                reverse: Map::open(o, c"rr_reverse")?,
                routes: Map::open(o, c"rr_routes")?,
                cfg_map: Map::open(o, c"rr_cfg")?,
                ports: Map::open(o, c"rr_ports")?,
                iface: Map::open(o, c"rr_iface")?,
                filters: Map::open(o, c"rr_filters")?,
                tables: Map::open(o, c"rr_tables")?,
                cfg: Config::default(),
                devices: Default::default(),
                ids,
                ifindices,
                rev: 0,
                cfg_udp_stream: Map::<u32, u32>::open(o, c"rr_udp")?
                    .get(3)?
                    .context("UDP timeout")?,
                filters_now: Vec::new(),
                layers: Vec::new(),
            })
        }
    }
    pub(super) fn sync(&mut self, rev: u64) -> Result<()> {
        if self.rev == rev {
            return Ok(());
        }
        let c = self.cfg_map.get(0)?.context("no routing config")?;
        ensure!(
            c.bank < 2
                && c.nacl <= c.end
                && c.end <= 512
                && c.table_count <= 16
                && self.ids[0] != self.ids[1]
                && self.ids.iter().all(|id| *id <= 62)
        );
        for i in 0..2 {
            self.devices[i] = self
                .ports
                .get(c.bank * 64 + self.ids[i])?
                .context("port missing")?;
            ensure!(
                self.devices[i].index == self.ifindices[i] && self.devices[i].l3 == 0,
                "logical port replaced"
            );
        }
        self.filters_now.clear();
        for i in 0..c.end {
            let mut r = self
                .filters
                .get(c.bank * 512 + i)?
                .context("filter missing")?;
            if r.interface != 0 {
                let expected = self.iface.get(c.bank * 512 + i)?.context("iface missing")?;
                r.interface = if expected == 0 { u32::MAX } else { expected };
            }
            self.filters_now.push(r);
        }
        self.layers.clear();
        for i in 0..c.table_count {
            self.layers
                .push(self.tables.get(16 * c.bank + i)?.context("rule missing")?);
        }
        self.cache.fill(Entry::new(None));
        self.cfg = c;
        self.rev = rev;
        Ok(())
    }
    fn lookup(&self, t: Tuple, ip: Addr, class: u32) -> Result<Option<Path>> {
        let domain = self.cfg.bank * 1048576 + class * 256 + u32::from(t.af);
        let tag = ip.into_iter().fold(domain, |h, w| {
            h.rotate_left(9) ^ w.to_be().wrapping_mul(0x9e3779b1)
        });
        let slot = &self.cache[tag as usize & (self.cache.len() - 1)];
        if let Some((d, a, path)) = slot.get() {
            if d == domain && a == ip {
                return Ok(path);
            }
        }
        let path = self.routes.get(Lpm {
            bits: if t.af == 4 { 64 } else { 160 },
            domain,
            ip,
        })?;
        slot.set(Some((domain, ip, path)));
        Ok(path)
    }
    fn policy(&self, t: Tuple, main: Path) -> Result<Path> {
        for (i, row) in self.layers.iter().enumerate() {
            if row[0] != u32::from(t.af) || row[2] != 0 {
                continue;
            }
            if row[3] == 0 {
                break;
            }
            if let Some(dst) = self.lookup(t, t.dst, 2048 + i as u32)? {
                return Ok(dst);
            }
        }
        Ok(main)
    }
    fn matches(&self, p: &Packet, ethernet: &[u8; 12], acl: bool) -> Result<Option<u32>> {
        let (fw, routes) = self.filters_now.split_at(self.cfg.nacl as usize);
        for f in if acl { fw } else { routes } {
            if matches_fields(p, f)
                && (f.interface == 0 || f.interface == p.ifindex)
                && (f.mac_set == 0 || matches_mac(ethernet, f))
                && (f.geo == 0 || self.lookup(p.key, p.key.dst, f.geo)?.is_some())
            {
                return Ok(Some(f.action));
            }
        }
        Ok(None)
    }
    fn reserve(&self, p: &mut Packet) -> Result<bool> {
        let mut rand = [0; 4];
        if p.flow.nat != 0 && (matches!(p.key.proto, 6 | 17 | 33 | 136) || p.echo != 0) {
            ensure!(
                unsafe { libc::getrandom(rand.as_mut_ptr().cast(), 4, libc::GRND_NONBLOCK) } == 4,
                "NAT random seed"
            );
        }
        let c = &p.cfg;
        let key = p.key;
        for i in 0..c.tries.min(64) {
            if p.flow.nat != 0 && (matches!(p.key.proto, 6 | 17 | 33 | 136) || p.echo != 0) {
                p.flow.xport =
                    c.low + u32::from_ne_bytes(rand).wrapping_add(i) % (c.high - c.low + 1);
            } else if i != 0 {
                break;
            }
            let wire = Tuple {
                src: p.flow.xip,
                sport: p.flow.xport as u16,
                zone: p.flow.out as u16,
                ..key
            };
            if let Some(r) = self.reverse.get(wire)? {
                if r.generation >= p.now
                    || self
                        .ct
                        .get(r.key)?
                        .is_some_and(|s| s.generation == r.generation && s.expires > p.now)
                {
                    continue;
                }
                self.reverse.remove(wire)?;
            }
            if !self.reverse.set(
                wire,
                Reference {
                    key,
                    generation: p.now,
                },
                BPF_NOEXIST,
            )? {
                continue;
            }
            if self.ct.set(key, p.flow, BPF_NOEXIST)? {
                return Ok(true);
            }
            if self
                .reverse
                .get(wire)?
                .is_some_and(|r| r.generation == p.now)
            {
                self.reverse.remove(wire)?
            }
            return Ok(false);
        }
        Ok(false)
    }
    pub(super) fn process(
        &self,
        side: usize,
        frame: &mut [u8],
        neighbors: &Neighbors,
    ) -> Result<Action> {
        use Action::*;
        let input = self.devices[side];
        if input.masq & 16 != 0 {
            return Ok(Drop);
        }
        if frame.len() < 14 || (frame[0] & 1 == 0 && frame[..6] != input.mac[..6]) {
            return Ok(Drop);
        }
        if frame[0] & 1 != 0 {
            return Ok(Host);
        }
        let Some(mut p) = packet::parse(frame) else {
            return Ok(Host);
        };
        let ethernet = frame.first_chunk::<12>().context("short Ethernet header")?;
        p.input = self.ids[side];
        p.ifindex = input.index;
        p.cfg = self.cfg;
        p.key.zone = p.input as u16;
        let t = p.key;
        if packet::lease_reply(&p, frame) {
            p.host_input = 1;
            let acl = self.matches(&p, ethernet, true)?;
            return Ok(
                if decision::access(acl.is_some(), acl == Some(1), p.cfg.allow != 0) {
                    Host
                } else {
                    Drop
                },
            );
        }
        let main = self.lookup(t, t.dst, 0)?.unwrap_or_default();
        let local = main.kind == 2;
        if decision::check_source(local, p.cfg.rpf) {
            let src = self
                .lookup(t, t.src, 0)?
                .filter(|r| !matches!(r.kind, 2 | 4));
            if !rules::rpf(
                p.cfg.rpf,
                src.is_some(),
                src.is_some_and(|s| s.id == p.input),
            ) {
                return Ok(Drop);
            }
        }
        let mut key = t;
        let mut live = None;
        let reference = self.reverse.get(flip(t))?;
        // A translated reply must take the same lock as its pre-NAT request.
        // Lookup and replace are one critical section across native workers.
        let original = reference.map_or(t, |r| r.key);
        let _guard = self.locks.as_ref().map(|locks| {
            let h = u32::from(original.sport)
                ^ u32::from(original.dport)
                ^ original.src[0].to_be()
                ^ original.dst[0].to_be();
            locks[h as usize & (locks.len() - 1)]
                .lock()
                .expect("session lock")
        });
        p.now = now();
        if let Some(r) = reference {
            if let Some(f) = self
                .ct
                .get(r.key)?
                .filter(|f| f.generation == r.generation && f.expires > p.now)
            {
                if f.xport != u32::from(t.dport) || f.xip != t.dst || f.out != p.input {
                    return Ok(Drop);
                }
                p.reply = 1;
                key = r.key;
                live = Some(f);
            } else {
                // A stale reverse key does not own the forward lock.
                return Ok(Host);
            }
        }
        let reply = p.reply != 0;
        if !reply {
            if local {
                return Ok(Host);
            }
            live = self.ct.get(t)?;
            if let Some(f) = live {
                if f.expires <= p.now || (f.state == 5 && p.flags == 2) {
                    // The slow path removes stale forward and reverse state together.
                    return Ok(Host);
                }
            }
        }
        p.path = if reply { main } else { self.policy(t, main)? };
        let other = rules::peer(side);
        let out = self.devices[other];
        if let Some(f) = live {
            if !self.ids.contains(&u32::from(key.zone)) || !self.ids.contains(&f.out) {
                return Ok(Host);
            }
            if (if reply { u32::from(key.zone) } else { f.out }) != self.ids[other] {
                return Ok(Host);
            }
            let (a, b) = if reply { (out, input) } else { (input, out) };
            if !decision::identities(a.index, f.origin_index, b.index, f.exit_index)
                || (f.nat != 0 && f.xip != address(b, t.af))
            {
                return Ok(Host);
            }
            p.flow = f;
        } else {
            let acl = self.matches(&p, ethernet, true)?;
            if !decision::access(acl.is_some(), acl == Some(1), p.cfg.allow != 0) {
                return Ok(Drop);
            }
            let selected = decision::output(
                self.matches(&p, ethernet, false)?.unwrap_or(p.cfg.fallback),
                false,
                p.input,
                matches!(p.path.kind, 1 | 3),
                p.path.id,
            );
            if selected > 62 {
                return Ok(Drop);
            }
            if selected != self.ids[other] {
                return Ok(Host);
            }
            let nat = (out.masq | (input.masq >> 2)) & if t.af == 4 { 1 } else { 2 };
            let xip = if nat != 0 { address(out, t.af) } else { t.src };
            if nat != 0 && xip == [0; 4] {
                return Ok(Drop);
            }
            p.flow = Session {
                generation: p.now,
                out: selected,
                nat,
                xip,
                xport: t.sport.into(),
                origin_index: input.index,
                exit_index: out.index,
                ..Default::default()
            };
        }
        if decision::egress(self.ids[other], out.index, out.masq & 16 != 0) > 62 {
            return Ok(Drop);
        }
        if p.length > out.mtu {
            return Ok(Host);
        }
        let dst = if reply { key.src } else { t.dst };
        let mut nh = if t.af == 4 {
            [out.gw4, 0, 0, 0]
        } else {
            out.gw6
        };
        if nh == [0; 4] {
            let path = if reply && dst != t.dst {
                self.lookup(t, dst, 0)?.unwrap_or_default()
            } else {
                p.path
            };
            if path.id == self.ids[other] && matches!(path.kind, 1 | 3) {
                nh = path.via
            } else if !reply {
                let k = Lpm {
                    bits: 32,
                    domain: self.cfg.bank * 1048576 + u32::from(t.af),
                    ip: [0; 4],
                };
                if let Some(d) = self
                    .routes
                    .get(k)?
                    .filter(|d| d.id == self.ids[other] && d.kind == 3)
                {
                    nh = d.via
                }
            }
            if nh == [0; 4] {
                nh = dst
            }
        }
        let Some(&mac) = neighbors.get(&(other, t.af, nh)) else {
            return Ok(Host);
        };
        if p.echo != 0 && !rules::echo_valid(p.cfg.strict != 0, p.echo == 2, reply, live.is_some())
        {
            return Ok(Drop);
        }
        let f = &mut p.flow;
        let c = &p.cfg;
        f.state = if t.proto == 6 && c.strict != 0 {
            rules::transition(
                f.state,
                reply,
                p.flags & 2 != 0,
                p.flags & 16 != 0,
                p.flags & 1 != 0,
                p.flags & 4 != 0,
            )
        } else {
            3
        };
        if f.state == 0 {
            return Ok(Drop);
        }
        let timeout = if t.proto == 17 {
            let stream = p.now > f.generation + u64::from(c.stream_after) * SECOND;
            let n = rules::stream_timeout(f.seen != 0, stream, c.udp, self.cfg_udp_stream);
            if reply {
                f.seen = 1
            }
            n
        } else if p.echo != 0 {
            if t.af == 4 {
                c.icmp4
            } else {
                c.icmp6
            }
        } else if t.proto != 6 {
            c.other
        } else {
            match f.state {
                1 | 2 => c.opening,
                3 => c.established,
                _ => c.closing,
            }
        };
        f.expires = p.now + u64::from(timeout) * SECOND;
        if live.is_some() {
            if !self.ct.set(key, *f, BPF_EXIST)? {
                return Ok(Drop);
            }
        } else if !self.reserve(&mut p)? {
            return Ok(Drop);
        }
        if reply {
            p.flow.xip = key.src;
            p.flow.xport = key.sport.into();
        }
        packet::rewrite(frame, &p, &input, &out, mac);
        Ok(Wire(other))
    }
}

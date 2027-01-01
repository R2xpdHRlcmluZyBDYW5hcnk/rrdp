//! Publish a complete routing snapshot before enabling TCX ingress.
use crate::{
    endpoint::words,
    route::{prefix, Database, Routing, Snapshot},
    rules,
    xdp::{rc, Object},
};
use anyhow::{ensure, Context, Result};
use libbpf_sys as b;
use std::{
    collections::BTreeMap,
    ffi::CStr,
    fs,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr,
};
const ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fast.bpf.o"));

struct Map<const K: usize, const V: usize>(i32);
impl<const K: usize, const V: usize> Map<K, V> {
    fn open(o: &Object, n: &CStr) -> Result<Self> {
        let m = o.map(n)?;
        ensure!(
            unsafe {
                b::bpf_map__key_size(m) as usize == 4 * K
                    && b::bpf_map__value_size(m) as usize == 4 * V
            },
            "map ABI {n:?}"
        );
        Ok(Self(rc(unsafe { b::bpf_map__fd(m) })?))
    }
    fn put(&self, k: [u32; K], v: [u32; V]) -> Result<()> {
        rc(unsafe { b::bpf_map_update_elem(self.0, k.as_ptr().cast(), v.as_ptr().cast(), 0) })?;
        Ok(())
    }
    fn remove(&self, k: [u32; K]) -> Result<()> {
        rc(unsafe { b::bpf_map_delete_elem(self.0, k.as_ptr().cast()) })?;
        Ok(())
    }
}
#[derive(Default)]
struct Bank {
    prefixes: Vec<[u32; 6]>,
    services: Vec<[u32; 3]>,
    processes: BTreeMap<String, u32>,
    last_process: u32,
}

fn comm_key(bank: u32, name: &str) -> [u32; 5] {
    let mut bytes = [0u8; 16];
    bytes[..name.len()].copy_from_slice(name.as_bytes());
    let mut key = [bank; 5];
    for (word, part) in key[1..].iter_mut().zip(bytes.chunks_exact(4)) {
        *word = u32::from_ne_bytes(part.try_into().unwrap());
    }
    key
}
// Config in bpf/src/wire.rs ends with a little-endian u64 revision.
type ConfigWords = [u32; 34];

fn advance_revision(config: &mut ConfigWords) -> Result<u64> {
    let old = u64::from(config[32]) | (u64::from(config[33]) << 32);
    let next = old.checked_add(1).context("routing revision exhausted")?;
    config[32] = next as u32;
    config[33] = (next >> 32) as u32;
    Ok(next)
}

// Only prepare() creates a bank ready for a single selector update.
pub(crate) struct Prepared(ConfigWords);

pub(crate) fn capacity(s: &Snapshot, geo: &Database, limit: u32) -> Result<()> {
    // Class domains are disjoint. Count each category independently even
    // when two categories contain the same address prefix.
    check_budget(routing_prefixes(s), geo, limit)
}

pub(crate) fn routing_prefixes(s: &Snapshot) -> u64 {
    (s.paths.len() + s.proxies.len() + s.layers.iter().map(|l| l.routes.len()).sum::<usize>())
        as u64
}

pub(crate) fn check_budget(base: u64, geo: &Database, limit: u32) -> Result<()> {
    let count = geo.values().map(|n| n.v4.len() + n.v6.len()).sum::<usize>();
    ensure!(
        rules::fits_bank(base, count as u64, limit as u64),
        "prefix limit exceeded (routing={base} GeoIP={count} limit={limit})"
    );
    Ok(())
}

pub struct Fast {
    #[cfg(feature = "dpdk")]
    pub(crate) revision: std::sync::Arc<std::sync::RwLock<u64>>,
    _links: Vec<OwnedFd>,
    pub(crate) obj: Object,
    banks: [Bank; 2],
    current: u32,
    socket_prog: Option<i32>,
    socket_link: Option<OwnedFd>,
    config: ConfigWords,
    pub retry_links: bool,
    tc: i32,
    local: Option<i32>,
    devices: std::collections::BTreeMap<u32, Vec<OwnedFd>>,
}
impl Fast {
    pub fn open(r: &Routing, s: &Snapshot, geo: &Database) -> Result<Self> {
        Self::attach(r, s, geo, false)
    }
    fn attach(r: &Routing, s: &Snapshot, geo: &Database, guard: bool) -> Result<Self> {
        Self::load(r, s, geo, guard, 2)
    }
    fn load(r: &Routing, s: &Snapshot, geo: &Database, guard: bool, retries: u8) -> Result<Self> {
        let comm = !guard && r.local_output;
        let raw =
            unsafe { b::bpf_object__open_mem(ELF.as_ptr().cast(), ELF.len() as _, ptr::null()) };
        rc(unsafe { b::libbpf_get_error(raw.cast()) } as i32)?;
        ensure!(!raw.is_null(), "open forwarding object");
        let obj = Object(raw);
        let prog = |name: &CStr, on: bool| -> Result<_> {
            let p = unsafe { b::bpf_object__find_program_by_name(raw, name.as_ptr()) };
            ensure!(!p.is_null(), "missing {name:?}");
            rc(unsafe { b::bpf_program__set_autoload(p, on) })?;
            Ok(p)
        };
        let mut tc = prog(c"rr_forward", !guard)?;
        let early = prog(c"rr_boot", guard)?;
        if guard {
            tc = early;
        }
        let socket = prog(c"remember_comm", comm)?;
        let m = &r.pmtu;
        let host = r.local_output || r.firewall.is_some() || m.enabled;
        let mut local = prog(c"rr_local", !guard && host)?;
        let early_out = prog(c"rr_boot_out", guard)?;
        if guard {
            local = early_out;
        }
        let fw = &r.conntrack;
        obj.resize(c"rr_comm", if comm { 2 * 256 } else { 1 })?;
        obj.resize(c"rr_cgroup", 2 * 512)?;
        obj.resize(c"rr_cookies", fw.sessions)?;
        obj.resize(c"rr_host", fw.sessions)?;
        if !guard {
            for n in [c"rr_ct", c"rr_reverse"] {
                obj.resize(n, fw.sessions)?;
            }
            if m.enabled && m.discover {
                obj.resize(c"rr_pmtu", m.paths)?;
            }
            obj.resize(c"rr_frag", fw.fragments)?;
            obj.resize(c"rr_routes", fw.prefixes * 2)?;
        }
        let status = unsafe { b::bpf_object__load(raw) };
        if status == -libc::EAGAIN && retries > 0 {
            // No links exist yet. A failed load requires a fresh libbpf object.
            drop(obj);
            std::thread::sleep(std::time::Duration::from_millis(25));
            return Self::load(r, s, geo, guard, retries - 1);
        }
        rc(status).context("load routing BPF")?;
        let mut links = vec![];
        let mut link = |p, dev, kind| -> Result<()> {
            let mut opts: b::bpf_link_create_opts = unsafe { std::mem::zeroed() };
            opts.sz = size_of::<b::bpf_link_create_opts>() as _;
            if !guard && kind == b::BPF_TCX_INGRESS {
                opts.flags = b::BPF_F_BEFORE;
            }
            let fd = rc(unsafe { b::bpf_link_create(b::bpf_program__fd(p), dev, kind, &opts) })?;
            links.push(unsafe { OwnedFd::from_raw_fd(fd) });
            Ok(())
        };
        let wan = r.wan_out().id;
        let transitions = Map::open(&obj, c"rr_tcp")?;
        for k in 0..384 {
            transitions.put(
                [k],
                [rules::transition(
                    k / 64,
                    k & 32 != 0,
                    k & 2 != 0,
                    k & 16 != 0,
                    k & 1 != 0,
                    k & 4 != 0,
                )],
            )?;
        }
        for k in 0..16 {
            Map::open(&obj, c"rr_permit")?.put(
                [k],
                [rules::permit(k & 8 != 0, k & 4 != 0, k & 2 != 0, k & 1 != 0) as u32],
            )?;
        }
        for i in 0..8 {
            let strict = r.firewall.as_ref().is_some_and(|f| f.strict);
            let echo = rules::echo_valid(strict, i & 1 != 0, i & 2 != 0, i & 4 != 0);
            Map::open(&obj, c"rr_echo")?.put([i], [echo as u32])?;
        }
        for i in 0..4 {
            let t = rules::stream_timeout(
                i & 1 != 0,
                i & 2 != 0,
                fw.udp_seconds,
                fw.udp_stream_seconds,
            );
            Map::open(&obj, c"rr_udp")?.put([i], [t])?;
            let ok = rules::rpf(r.rpf(), i & 1 != 0, i & 2 != 0);
            Map::open(&obj, c"rr_rpf")?.put([i], [ok as u32])?;
        }
        let config = [
            0,
            wan,
            0,
            0,
            0,
            0, // Policy and filter bounds are staged per bank.
            fw.handshake_seconds,
            fw.established_seconds,
            fw.closing_seconds,
            fw.udp_seconds,
            fw.other_seconds,
            fw.fragment_seconds,
            fw.nat_port_min.into(),
            fw.nat_port_max.into(),
            fw.nat_attempts,
            fw.udp_stream_after_seconds,
            fw.icmp_seconds,
            fw.icmpv6_seconds,
            u32::from(r.firewall.as_ref().is_some_and(|f| f.strict)),
            u32::from(r.relay_io.enabled),
            u32::from(r.local_output),
            0,
            u32::from(m.enabled),
            u32::from(m.discover),
            m.minimum_ipv4,
            m.minimum_ipv6,
            m.maximum_ipv4,
            m.maximum_ipv6,
            m.cache_seconds,
            r.rpf(),
            m.local_max_mss.ipv4.into(),
            m.local_max_mss.ipv6.into(),
            0,
            0,
        ];
        let mut this = Self {
            #[cfg(feature = "dpdk")]
            revision: Default::default(),
            _links: vec![],
            retry_links: false,
            tc: if guard {
                -1
            } else {
                unsafe { b::bpf_program__fd(tc) }
            },
            local: if host && !guard {
                Some(unsafe { b::bpf_program__fd(local) })
            } else {
                None
            },
            devices: Default::default(),
            obj,
            banks: Default::default(),
            current: 1,
            socket_prog: comm.then(|| unsafe { b::bpf_program__fd(socket) }),
            socket_link: None,
            config,
        };
        this.refresh(r, s, geo)?;

        if guard {
            let dev = s.ports[&wan][0];
            Map::open(&this.obj, c"rr_in")?.put([dev], [wan])?;
            link(tc, dev as i32, b::BPF_TCX_INGRESS)?;
            link(local, dev as i32, b::BPF_TCX_EGRESS)?;
        }
        this._links = links;
        Ok(this)
    }
    pub(crate) fn prepare(
        &mut self,
        r: &Routing,
        s: &Snapshot,
        geo: &Database,
    ) -> Result<Prepared> {
        capacity(s, geo, r.conntrack.prefixes)?;
        let next = rules::inactive_bank(self.current);
        // Only local steering sees socket identity. Keep IDs for retained
        // names and never recycle an ID that a live cookie could still hold.
        let names = Map::open(&self.obj, c"rr_comm")?;
        let [a, b] = &mut self.banks;
        let (live, bank) = if next == 1 { (a, b) } else { (b, a) };
        bank.last_process = live.last_process;
        while let Some((name, _)) = bank.processes.first_key_value() {
            names.remove(comm_key(next, name))?;
            bank.processes.pop_first();
        }
        if self.socket_prog.is_some() {
            for name in r.rules.iter().filter_map(|rule| rule.process.as_ref()) {
                if bank.processes.contains_key(name) {
                    continue;
                }
                let id = match live.processes.get(name) {
                    Some(id) => *id,
                    None => {
                        bank.last_process = bank
                            .last_process
                            .checked_add(1)
                            .context("process IDs exhausted, use rrdp restart")?;
                        bank.last_process
                    }
                };
                names.put(comm_key(next, name), [id])?;
                bank.processes.insert(name.clone(), id);
            }
        }
        let mut config = self.config;
        let filters = Map::open(&self.obj, c"rr_filters")?;
        let mut count = 0;
        for rule in r.all_rules() {
            let action = if (count as usize) < r.acl().len() {
                if rule.output == "allow" {
                    1
                } else {
                    2
                }
            } else {
                match rule.output.as_str() {
                    "block" => 63,
                    "direct" => 64,
                    name => r.outputs[name].id,
                }
            };
            let mut row = rule.encode(action)?;
            if rule.interface.is_some() {
                row[31] = count + 1;
            }
            if self.socket_prog.is_some() && count as usize >= r.acl().len() {
                if let Some(name) = &rule.process {
                    row[32] = bank.processes[name];
                }
            }
            if let Some(name) = &rule.service {
                row[33] = r
                    .all_rules()
                    .position(|x| x.service.as_ref() == Some(name))
                    .unwrap() as u32
                    + 1;
            }
            if let Some(set) = &rule.geoip {
                row[34] = geo
                    .keys()
                    .position(|x| x == set)
                    .context("unknown geo group")? as u32
                    + 1;
            }
            filters.put([next * 512 + count], row)?;
            count += 1;
        }
        config[0] = next;
        config[2] = r.outputs.get(&r.default_output).map_or(64, |out| out.id);
        config[3] = r.acl().len() as u32;
        config[4] = count;
        config[5] = u32::from(r.firewall.as_ref().is_none_or(|f| f.default == "allow"));
        config[21] = s.layers.len() as u32;
        let routes = Map::<6, 6>::open(&self.obj, c"rr_routes")?;
        let groups = Map::<3, 1>::open(&self.obj, c"rr_cgroup")?;
        // Keep the unprocessed keys on error for the next retry.
        while let Some(&k) = bank.prefixes.last() {
            routes.remove(k)?;
            bank.prefixes.pop();
        }
        while let Some(&k) = bank.services.last() {
            groups.remove(k)?;
            bank.services.pop();
        }
        for (id, v) in &s.ports {
            Map::open(&self.obj, c"rr_ports")?.put([next * 64 + id], *v)?;
        }
        for id in 0..=62 {
            if !s.ports.contains_key(&id) {
                Map::open(&self.obj, c"rr_ports")?.put([next * 64 + id], [0; 18])?;
            }
        }
        let iface = Map::open(&self.obj, c"rr_iface")?;
        for (k, rule) in r.all_rules().enumerate() {
            if let Some(name) = &rule.interface {
                let index = s.devices.get(name).map_or(0, |id| s.ports[id][0]);
                iface.put([next * 512 + k as u32], [index])?;
            }
        }
        let mut entries = std::collections::BTreeMap::new();
        for (index, layer) in s.layers.iter().enumerate() {
            let i = index as u32;
            Map::open(&self.obj, c"rr_tables")?.put([next * 16 + i], layer.selector)?;
            for (&(ip, bits), &(kind, id, gw)) in &layer.routes {
                let [a, b, c, d] = gw.map(words).unwrap_or_default();
                entries.insert((2048 + i, ip, bits), [kind, id, a, b, c, d]);
            }
        }
        for (&(ip, bits), &(kind, id, gw)) in &s.paths {
            let [a, b, c, d] = gw.map(words).unwrap_or_default();
            entries.insert((0, ip, bits), [kind, id, a, b, c, d]);
        }
        for &(id, ip) in &s.proxies {
            entries.insert(
                (1024 + id, ip, if ip.is_ipv4() { 32 } else { 128 }),
                [1, 0, 0, 0, 0, 0],
            );
        }
        for (index, set) in geo.values().enumerate() {
            let class = index as u32 + 1;
            let it = set.v4.iter().chain(&set.v6);
            for dest in it {
                let (ip, bits) = prefix(dest)?;
                entries.insert((class, ip, bits), [1, 0, 0, 0, 0, 0]);
            }
        }
        ensure!(
            entries.len() <= r.conntrack.prefixes as usize,
            "prefix limit exceeded"
        );
        for ((class, ip, bits), v) in entries {
            let [a, b, c, d] = words(ip);
            let k = [
                32 + bits as u32,
                next * 1048576 + class * 256 + if ip.is_ipv4() { 4 } else { 6 },
                a,
                b,
                c,
                d,
            ];
            routes.put(k, v)?;
            bank.prefixes.push(k);
        }
        for (name, cg) in &s.services {
            let k = [next, *cg as u32, (*cg >> 32) as u32];
            groups.put(
                k,
                [r.all_rules()
                    .position(|x| x.service.as_ref() == Some(name))
                    .unwrap() as u32
                    + 1],
            )?;
            bank.services.push(k);
        }
        Ok(Prepared(config))
    }

    pub(crate) fn publish(&mut self, prepared: Prepared, persisted: Result<()>) -> Result<()> {
        let mut config = prepared.0;
        let selected = rules::commit_bank(self.current, config[0], persisted.is_ok());
        persisted?;
        ensure!(selected != self.current, "inactive bank required");
        // The two banks are recycled. Invalidate per-CPU hits with a unique
        // revision published in the same atomic hash update as the selector.
        let _next = advance_revision(&mut config)?;
        // Attach before publication. A failed selector update drops the new
        // link and the old selector still controls every socket creation.
        let track = !self.banks[selected as usize].processes.is_empty();
        let new_link = if track && self.socket_link.is_none() {
            let root = fs::File::open("/sys/fs/cgroup")?;
            let prog = self.socket_prog.context("missing socket hook")?;
            let fd = rc(unsafe {
                b::bpf_link_create(
                    prog,
                    root.as_raw_fd(),
                    b::BPF_CGROUP_INET_SOCK_CREATE,
                    ptr::null(),
                )
            })
            .context("attach socket hook")?;
            Some(unsafe { OwnedFd::from_raw_fd(fd) })
        } else {
            None
        };
        #[cfg(feature = "dpdk")]
        let mut rev = self.revision.write().expect("publication lock");
        Map::open(&self.obj, c"rr_cfg")?.put([0], config)?;
        if !track || new_link.is_some() {
            self.socket_link = new_link;
        }
        #[cfg(feature = "dpdk")]
        {
            *rev = _next;
        }
        self.config = config;
        self.current = selected;
        Ok(())
    }

    pub fn refresh(&mut self, r: &Routing, s: &Snapshot, geo: &Database) -> Result<()> {
        for (name, id) in
            std::iter::once((&r.lan, 0)).chain(r.outputs.values().map(|o| (&o.interface, o.id)))
        {
            match s.ports.get(&id) {
                None => info!("TCX waiting for {name} port={id}"),
                Some(port) if port[8] & 16 != 0 => info!("TCX down {name} port={id}"),
                _ => {}
            }
        }
        let prepared = self.prepare(r, s, geo)?;
        self.publish(prepared, Ok(()))?;
        // GeoIP changes alone never add, detach or reconfigure live links.
        let inputs = Map::open(&self.obj, c"rr_in")?;
        let stale: Vec<_> = self
            .devices
            .keys()
            .copied()
            .filter(|dev| !s.ports.values().any(|port| port[0] == *dev))
            .collect();
        for dev in stale {
            self.devices.remove(&dev);
            inputs.remove([dev])?;
        }
        self.retry_links = false;
        if self.tc >= 0 {
            for (&id, port) in s.ports.iter().rev() {
                let dev = port[0];
                inputs.put([dev], [id])?;
                if self.devices.contains_key(&dev) {
                    continue;
                }
                let mut links = Vec::new();
                let mut attach = |program, kind| -> Result<()> {
                    let mut opts: b::bpf_link_create_opts = unsafe { std::mem::zeroed() };
                    opts.sz = size_of::<b::bpf_link_create_opts>() as _;
                    if kind == b::BPF_TCX_INGRESS {
                        opts.flags = b::BPF_F_BEFORE;
                    }
                    let fd = rc(unsafe { b::bpf_link_create(program, dev as i32, kind, &opts) })
                        .with_context(|| format!("attach TCX to ifindex {dev}"))?;
                    links.push(unsafe { OwnedFd::from_raw_fd(fd) });
                    Ok(())
                };
                let result = attach(self.tc, b::BPF_TCX_INGRESS).and_then(|()| {
                    if let Some(fd) = self.local {
                        attach(fd, b::BPF_TCX_EGRESS)?;
                    }
                    Ok(())
                });
                if let Err(e) = result {
                    if matches!(
                        e.downcast_ref::<std::io::Error>()
                            .and_then(|e| e.raw_os_error()),
                        Some(libc::ENODEV | libc::ENXIO | libc::ENETDOWN)
                    ) {
                        // Any link may vanish between RTM_GETLINK and TCX attach.
                        inputs.remove([dev])?;
                        self.retry_links = true;
                        continue;
                    }
                    return Err(e);
                }
                self.devices.insert(dev, links);
                info!("TCX attached ifindex={dev} port={id}");
            }
        }
        Ok(())
    }
    pub fn stats(&self) -> Result<()> {
        let mut rows = vec![[0u64; 11]; rc(unsafe { b::libbpf_num_possible_cpus() })? as usize];
        rc(unsafe {
            b::bpf_map_lookup_elem(
                self.obj.fd(c"rr_stats", 88)?,
                (&0u32 as *const u32).cast(),
                rows.as_mut_ptr().cast(),
            )
        })?;
        let mut total = [0u64; 11];
        for row in rows {
            for (i, n) in row.into_iter().enumerate() {
                total[i] = total[i].wrapping_add(n);
            }
        }
        let [tx, nat, deny, invalid, miss, mtu, error, related, clamp4, clamp6, ptb] = total;
        info!("TCX tx={tx} nat={nat} deny={deny} invalid={invalid} miss={miss} mtu={mtu} error={error} related={related}");
        info!("PMTU clamp4={clamp4} clamp6={clamp6} ptb={ptb}");
        Ok(())
    }
}

// Pins live independently of the routing daemon and its GeoIP/TUN dependencies.
fn pins(iface: &str) -> Result<[String; 2]> {
    ensure!(crate::route::iface(iface), "invalid WAN name");
    use std::fmt::Write;
    let mut base = String::from("/sys/fs/bpf/rrdp-");
    for byte in iface.bytes() {
        write!(base, "{byte:02x}")?;
    }
    Ok([format!("{base}-in"), format!("{base}-out")])
}
pub fn unguard(iface: &str) -> Result<()> {
    for path in pins(iface)?.iter().rev() {
        if std::path::Path::new(path).try_exists()? {
            let name = std::ffi::CString::new(path.as_str())?;
            let fd = unsafe { OwnedFd::from_raw_fd(rc(b::bpf_obj_get(name.as_ptr()))?) };
            let result = unsafe { b::bpf_link_detach(fd.as_raw_fd()) };
            if !matches!(-result, libc::ENOLINK | libc::ENOENT | libc::ENODEV) {
                rc(result)?;
            }
            fs::remove_file(path)?;
        }
    }
    Ok(())
}
pub fn guard(iface: &str, r: &Routing) -> Result<()> {
    install_guard(iface, r, false)
}

fn early_required(r: &Routing) -> bool {
    r.enabled
        && r.firewall
            .as_ref()
            .is_some_and(|f| f.rules.iter().any(|a| a.early))
}

// A physical WAN can be named by udev after the service starts. Only
// absence is transient. A failed verifier, attach or pin must never signal READY.
pub fn kernel_guard(r: &Routing) -> Result<Option<u32>> {
    if !early_required(r) {
        return Ok(None);
    }
    let path = std::path::Path::new("/sys/class/net").join(&r.wan);
    let mut next = std::time::Instant::now();
    while !path.try_exists()? {
        if std::time::Instant::now() >= next {
            info!("Waiting for WAN {} before network configuration", r.wan);
            crate::notify_service(
                b"EXTEND_TIMEOUT_USEC=30000000\nSTATUS=Waiting for WAN firewall interface",
            )?;
            next = std::time::Instant::now() + std::time::Duration::from_secs(10);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    protect(r)
}

// Do not restart the LAN routing service while a hot-unplugged WAN is absent.
// Refresh its pinned links before publishing the replacement device.
pub fn reconcile_guard(r: &Routing, guard: &mut Option<u32>) -> Result<()> {
    if let Some(index) = *guard {
        // A sysfs directory may still exist while reads of ifindex
        // already fail with EINVAL during unregister. Query by name once.
        let name = std::ffi::CString::new(r.wan.as_str())?;
        let current = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if current == 0 {
            let err = std::io::Error::last_os_error();
            if !matches!(err.raw_os_error(), Some(libc::ENODEV | libc::ENXIO)) {
                return Err(err).context("query managed WAN");
            }
            *guard = Some(0);
        } else if current != index {
            *guard = protect(r)?;
        }
    }
    Ok(())
}

// Attach both new links before replacing any pins from a previous process.
// A crash leaves the ingress path protected by an old or a new reference.
pub fn protect(r: &Routing) -> Result<Option<u32>> {
    if !early_required(r) {
        return Ok(None);
    }
    let index = r.index(&r.wan)?;
    install_guard(&r.wan, r, true)?;
    ensure!(
        r.index(&r.wan)? == index,
        "WAN changed during guard attachment"
    );
    Ok(Some(index))
}

fn install_guard(iface: &str, r: &Routing, replace: bool) -> Result<()> {
    ensure!(r.enabled && r.wan == iface, "guard must match managed WAN");
    let paths = pins(iface)?;
    for path in &paths {
        ensure!(
            replace || !std::path::Path::new(path).try_exists()?,
            "guard already pinned"
        );
    }
    let mut early = r.clone();
    early.rules.clear();
    early.local_output = false;
    let firewall = early
        .firewall
        .as_mut()
        .context("an explicit firewall is required for the early guard")?;
    ensure!(
        firewall.rules.iter().any(|a| a.early),
        "no early rules configured"
    );
    firewall.rules.retain(|a| a.early);
    let mut s = Snapshot::default();
    let mut link = [0; 18];
    link[0] = r.index(iface)?;
    link[1] = match fs::read_to_string(format!("/sys/class/net/{iface}/type"))?.trim() {
        "1" => 0,
        "65534" => 1,
        _ => anyhow::bail!("unsupported WAN link type"),
    };
    s.devices.insert(iface.to_string(), r.wan_out().id);
    s.ports.insert(r.wan_out().id, link);
    let boot = Fast::attach(&early, &s, &Database::default(), true)?;
    ensure!(boot._links.len() == 2, "expected guard links");
    for (pos, (fd, path)) in boot._links.iter().zip(paths.iter()).enumerate() {
        let target = if replace {
            format!("{path}-next")
        } else {
            path.clone()
        };
        if replace && std::path::Path::new(&target).try_exists()? {
            fs::remove_file(&target)?;
        }
        let c = std::ffi::CString::new(target.as_str())?;
        if let Err(e) = rc(unsafe { b::bpf_obj_pin(fd.as_raw_fd(), c.as_ptr()) }) {
            if pos == 1 && !replace {
                fs::remove_file(&paths[0])?;
            }
            return Err(e.context("pin guard on bpffs"));
        }
        if replace {
            if let Err(e) = fs::rename(&target, path) {
                let _ = fs::remove_file(&target);
                return Err(e).context("publish WAN guard");
            }
        }
    }
    info!("WAN guard attached on {iface}");
    Ok(())
}

#[cfg(test)]
mod revision_tests {
    use super::*;

    #[test]
    fn route_revision_never_reuses_a_live_value() {
        let mut cfg = [0; 34];
        cfg[0] = 1;
        assert_eq!(advance_revision(&mut cfg).unwrap(), 1);
        cfg[32] = u32::MAX;
        assert_eq!(advance_revision(&mut cfg).unwrap(), 1u64 << 32);
        assert_eq!((cfg[0], cfg[32], cfg[33]), (1, 0, 1));
        cfg[32..].fill(u32::MAX);
        let before = cfg;
        assert!(advance_revision(&mut cfg).is_err());
        assert_eq!(before, cfg);
    }
}

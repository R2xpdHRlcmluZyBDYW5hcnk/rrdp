use crate::{
    fast,
    geo::{self, Networks},
};
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::MetadataExt,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Routing {
    pub enabled: bool,
    #[serde(default)]
    pub managed_interfaces: Vec<String>,
    pub local_output: bool,
    pub auto_interfaces: bool,
    // Packet PMD capture interfaces are not L3 forwarding ports.
    #[cfg(feature = "dpdk")]
    #[serde(skip)]
    pub capture: Vec<String>,
    pub import_policy: bool,
    pub masquerade4_from: Vec<String>,
    pub masquerade6_from: Vec<String>,
    pub reverse_path: String,
    pub forward_ipv4: bool,
    pub forward_ipv6: bool,
    pub firewall: Option<Firewall>,
    #[serde(default = "template_pmtu")]
    pub pmtu: Pmtu,
    pub conntrack: Conntrack,
    pub relay_io: crate::relay_io::Settings,
    pub geoip_file: String,
    pub update: bool,
    pub interval_seconds: u64,
    pub retry_seconds: u64,
    pub timeout_seconds: u64,
    pub max_bytes: u64,
    pub url: String,
    pub checksum_url: String,
    pub default_output: String,
    pub rules: Vec<crate::endpoint::Rule>,

    #[serde(default)]
    pub outputs: BTreeMap<String, Output>,
}
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Output {
    pub interface: String,

    pub id: u32,
    pub gateway4: String,
    pub gateway6: String,
    pub masquerade4: bool,
    pub masquerade6: bool,
}
fn atom(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(['.', '-'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-@".contains(&b))
}
pub fn iface(s: &str) -> bool {
    atom(s) && s.len() < libc::IFNAMSIZ
}
impl Routing {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.update
                || (self.url.starts_with("https://")
                    && self.checksum_url.starts_with("https://")
                    && self.timeout_seconds > 0
                    && self.interval_seconds > 0
                    && self.retry_seconds > 0
                    && self.max_bytes > 0),
            "bad GeoIP update configuration"
        );
        ensure!(
            self.managed_interfaces.iter().all(|n| iface(n))
                && self
                    .managed_interfaces
                    .iter()
                    .collect::<BTreeSet<_>>()
                    .len()
                    == self.managed_interfaces.len(),
            "invalid or repeated managed interface"
        );
        ensure!(
            matches!(self.reverse_path.as_str(), "off" | "loose" | "strict"),
            "invalid reverse_path"
        );
        self.pmtu.validate()?;
        self.conntrack.validate()?;
        if let Some(f) = &self.firewall {
            f.validate()?;
        };
        self.relay_io.validate()?;
        ensure!(self.rules.len() <= 256, "too many steering rules");
        for pat in self.masquerade4_from.iter().chain(&self.masquerade6_from) {
            ensure!(
                iface(pat.trim_end_matches('*')) && pat.matches('*').count() <= 1,
                "invalid interface pattern"
            );
        }
        ensure!(
            self.default_output == "direct" || self.outputs.contains_key(&self.default_output),
            "undefined output"
        );
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();

        for out in self.outputs.values() {
            ensure!(
                iface(&out.interface) && names.insert(&out.interface),
                "invalid or repeated output interface"
            );
            ensure!(
                crate::rules::path_id(out.id) && ids.insert(out.id),
                "id must be distinct in 1..62"
            );
            if !out.gateway4.is_empty() {
                out.gateway4.parse::<Ipv4Addr>()?;
            }
            if !out.gateway6.is_empty() {
                out.gateway6.parse::<Ipv6Addr>()?;
            }
        }
        let ports = self.port_ids()?;
        ensure!(
            !self.enabled || self.auto_interfaces || !ports.is_empty(),
            "routing requires at least one interface when discovery is disabled"
        );
        ensure!(
            !self.outputs.contains_key("block") && !self.outputs.contains_key("direct"),
            "reserved output name"
        );
        for rule in self.all_rules() {
            if rule.early {
                ensure!(
                    rule.interface.is_some()
                        && rule.host_input == Some(true)
                        && rule.geoip.is_none()
                        && rule.service.is_none()
                        && rule.process.is_none()
                        && rule.onlink.is_none(),
                    "early rules must specify an interface and match host input without dynamic dependencies"
                );
            }
            if let Some(n) = &rule.interface {
                ensure!(
                    iface(n) && (self.auto_interfaces || ports.contains_key(n)),
                    "unknown input interface"
                );
            }
            if let Some(n) = &rule.process {
                ensure!(atom(n) && n.len() < 16, "invalid process name");
            }
            if let Some(n) = &rule.service {
                ensure!(atom(n) && n.ends_with(".service"), "invalid service name");
            }
            if let Some(n) = &rule.geoip {
                ensure!(
                    n.starts_with("geoip:") && atom(&n[6..]),
                    "invalid GeoIP group"
                );
            }
            rule.encode(1)?;
        }
        for rule in &self.rules {
            ensure!(!rule.early, "early only belongs to firewall rules");
            ensure!(
                rule.action.is_none(),
                "routing rules require output and reject action"
            );
            let name = rule
                .output
                .as_ref()
                .context("routing rule requires output")?;
            ensure!(
                matches!(name.as_str(), "block" | "direct") || self.outputs.contains_key(name),
                "undefined route output"
            );
        }
        Ok(())
    }
    pub fn acl(&self) -> &[crate::endpoint::Rule] {
        self.firewall
            .as_ref()
            .map(|f| f.rules.as_slice())
            .unwrap_or_default()
    }
    pub fn rpf(&self) -> u32 {
        match self.reverse_path.as_str() {
            "strict" => 2,
            "loose" => 1,
            _ => 0,
        }
    }
    pub fn all_rules(&self) -> impl Iterator<Item = &crate::endpoint::Rule> {
        self.acl().iter().chain(&self.rules)
    }
    fn categories(&self) -> BTreeSet<String> {
        self.all_rules().filter_map(|r| r.geoip.clone()).collect()
    }
    pub fn index(&self, name: &str) -> Result<u32> {
        Ok(fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
            .with_context(|| format!("missing interface {name}"))?
            .trim()
            .parse()?)
    }
    // Assign named exits first. Reserve all static slots, even while their
    // links are absent. Rule order and hotplug never renumber these ports.
    pub fn port_ids(&self) -> Result<BTreeMap<String, u32>> {
        let mut ids: BTreeMap<_, _> = self
            .outputs
            .values()
            .map(|o| (o.interface.clone(), o.id))
            .collect();
        let used: BTreeSet<_> = ids.values().copied().collect();
        let mut names: BTreeSet<_> = self.managed_interfaces.iter().collect();
        if let Some(pair) = self.relay_io.active_ports()? {
            names.extend(pair);
        }
        let mut free = (0..=62).filter(|i| !used.contains(i));
        for name in names {
            if !ids.contains_key(name) {
                let id = free.next().context("too many L3 interfaces")?;
                ids.insert(name.clone(), id);
            }
        }
        Ok(ids)
    }
    fn decode(&self, bytes: &[u8]) -> Result<Database> {
        let mut db = Database::new();
        let mut remaining = self.conntrack.prefixes as usize;
        for k in self.categories() {
            let n = geo::read(bytes, std::slice::from_ref(&k), remaining)?;
            remaining -= n.v4.len() + n.v6.len();
            db.insert(k, n);
        }
        Ok(db)
    }
}
pub type Database = BTreeMap<String, Networks>;
fn call(bin: &str, args: &[&str], input: Option<&str>) -> Result<String> {
    let mut p = Command::new(bin)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("run {bin}"))?;
    let mut stream = p.stdin.take().unwrap();
    let r = input.map(|s| stream.write_all(s.as_bytes()));
    drop(stream);
    let out = p.wait_with_output()?;
    ensure!(
        out.status.success(),
        "{bin} {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
            .chars()
            .take(650)
            .collect::<String>()
    );
    if let Some(r) = r {
        r?
    }
    Ok(String::from_utf8(out.stdout)?)
}
fn ip(args: &str) -> Result<String> {
    call("ip", &args.split_whitespace().collect::<Vec<_>>(), None)
}
pub fn service_ids(r: &Routing) -> Result<Vec<(String, u64)>> {
    let mut out = vec![];
    for unit in r
        .all_rules()
        .filter_map(|rule| rule.service.as_ref())
        .collect::<BTreeSet<_>>()
    {
        let relative = format!("system.slice/{unit}");
        match fs::metadata(format!("/sys/fs/cgroup/{relative}")) {
            Ok(m) => out.push((unit.clone(), m.ino())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(out)
}
mod notify;
mod updates;
pub use updates::fetch;

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Firewall {
    pub default: String,
    pub strict: bool,
    pub rules: Vec<crate::endpoint::Rule>,
}
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Conntrack {
    pub sessions: u32,
    pub prefixes: u32,
    pub fragments: u32,
    pub fragment_seconds: u32,
    pub handshake_seconds: u32,
    pub established_seconds: u32,
    pub closing_seconds: u32,
    pub udp_stream_seconds: u32,
    pub udp_stream_after_seconds: u32,
    pub icmp_seconds: u32,
    pub icmpv6_seconds: u32,
    pub udp_seconds: u32,
    pub other_seconds: u32,
    pub nat_port_min: u16,
    pub nat_port_max: u16,
    pub nat_attempts: u32,
}
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MssLimits {
    pub ipv4: u16,
    pub ipv6: u16,
}
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Pmtu {
    pub adjust_mss: BTreeMap<String, MssLimits>,
    pub local_max_mss: MssLimits,
    pub enabled: bool,
    pub discover: bool,
    pub minimum_ipv4: u32,
    pub minimum_ipv6: u32,
    pub maximum_ipv4: u32,
    pub maximum_ipv6: u32,
    pub cache_seconds: u32,
    pub paths: u32,
}

// Upgrade older configurations without duplicating defaults in the binary.
fn template_pmtu() -> Pmtu {
    let t: toml::Value = toml::from_str(crate::policy::TEMPLATE).expect("embedded template");
    t["routing"]["pmtu"]
        .clone()
        .try_into()
        .expect("embedded PMTU settings")
}
impl Pmtu {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.adjust_mss.keys().all(|dev| iface(dev)),
            "invalid MSS interface"
        );
        for limits in self.adjust_mss.values().chain([&self.local_max_mss]) {
            ensure!(
                (limits.ipv4 == 0 || (32..=65535 - 40).contains(&limits.ipv4))
                    && (limits.ipv6 == 0 || (32..=65535 - 60).contains(&limits.ipv6)),
                "invalid TCP MSS limit"
            );
        }
        for (family, minimum, maximum, floor) in [
            (4, self.minimum_ipv4, self.maximum_ipv4, 68),
            (6, self.minimum_ipv6, self.maximum_ipv6, 1280),
        ] {
            ensure!(
                minimum >= floor && minimum <= maximum && maximum <= u16::MAX as u32,
                "invalid IPv{family} PMTU range"
            );
        }
        ensure!(
            self.cache_seconds > 0 && self.paths > 0,
            "invalid PMTU cache settings"
        );
        Ok(())
    }
}
impl Firewall {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.rules.len() <= 256 && matches!(self.default.as_str(), "allow" | "drop"),
            "invalid firewall"
        );
        for rule in &self.rules {
            ensure!(
                rule.output.is_none() && matches!(rule.action.as_deref(), Some("allow" | "drop")),
                "firewall rules require action = allow or drop and do not accept output"
            );
            rule.encode(1)?;
        }
        Ok(())
    }
}
impl Conntrack {
    fn validate(&self) -> Result<()> {
        ensure!(
            [
                self.sessions,
                self.prefixes,
                self.fragments,
                self.fragment_seconds,
                self.handshake_seconds,
                self.established_seconds,
                self.closing_seconds,
                self.udp_seconds,
                self.udp_stream_seconds,
                self.udp_stream_after_seconds,
                self.icmp_seconds,
                self.icmpv6_seconds,
                self.other_seconds
            ]
            .into_iter()
            .all(|n| n > 0)
                && self.prefixes <= u32::MAX / 2
                && self.nat_port_min > 0
                && self.nat_port_min <= self.nat_port_max
                && (1..=64).contains(&self.nat_attempts),
            "invalid firewall limits"
        );
        Ok(())
    }
}

#[derive(PartialEq, Eq, Default)]
pub struct Snapshot {
    // Route type, egress ID and next hop. Local addresses have exact precedence.
    pub paths: BTreeMap<(IpAddr, u8), (u32, u32, Option<IpAddr>)>,
    pub services: Vec<(String, u64)>,
    pub layers: Vec<Layer>,
    pub devices: BTreeMap<String, u32>,
    pub ports: BTreeMap<u32, [u32; 18]>,
    pub proxies: BTreeSet<(u32, IpAddr)>,
}
pub fn prefix(dest: &str) -> Result<(IpAddr, u8)> {
    if let Some((a, n)) = dest.split_once('/') {
        return Ok((a.parse()?, n.parse()?));
    }
    let a = dest.parse::<IpAddr>()?;
    Ok((a, if a.is_ipv4() { 32 } else { 128 }))
}
type Paths = BTreeMap<(IpAddr, u8), (u32, u32, Option<IpAddr>)>;
#[derive(PartialEq, Eq, Default)]
pub struct Layer {
    pub selector: [u32; 4],
    pub routes: Paths,
}
fn import_routes(
    fam: &str,
    table: &str,
    ids: &BTreeMap<String, u32>,
    routes: &mut Paths,
) -> Result<()> {
    let mut rows = serde_json::from_str::<Vec<serde_json::Value>>(&ip(&format!(
        "-j {fam} route show table {table}"
    ))?)?;
    rows.sort_by_key(|r| r["metric"].as_u64().unwrap_or(0));
    for a in rows {
        let dst = match a["dst"].as_str() {
            Some("default") => {
                if fam == "-4" {
                    "0.0.0.0/0"
                } else {
                    "::/0"
                }
            }
            Some(d) => d,
            None => continue,
        };
        let key = prefix(dst)?;
        let gw = a["gateway"].as_str().map(str::parse).transpose()?;
        let id = ids.get(a["dev"].as_str().unwrap_or_default()).copied();
        let kind = match id {
            None => 4,
            Some(_) if gw.is_none() && key.1 != 0 => 1,
            Some(_) => 3,
        };
        routes.entry(key).or_insert((kind, id.unwrap_or(0), gw));
    }
    Ok(())
}
fn import_rules(fam: &str, ids: &BTreeMap<String, u32>, layers: &mut Vec<Layer>) -> Result<()> {
    let number = |v: &serde_json::Value| -> Result<u32> {
        if let Some(n) = v.as_u64() {
            return Ok(n.try_into()?);
        }
        let s = v.as_str().context("invalid rule number")?;
        Ok(if let Some(s) = s.strip_prefix("0x") {
            u32::from_str_radix(s, 16)?
        } else {
            s.parse()?
        })
    };
    for rule in
        serde_json::from_str::<Vec<serde_json::Value>>(&ip(&format!("-j {fam} rule show"))?)?
    {
        if rule["src"] != "all"
            || rule.as_object().context("ip rule")?.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "priority" | "table" | "src" | "fwmark" | "fwmask" | "protocol"
                )
            })
        {
            continue;
        }
        let main = rule["table"] == "main" || rule["table"] == 254;
        if main && rule["fwmark"].is_null() {
            break;
        }
        let (mask, mark) = if rule["fwmark"].is_null() {
            (0, 0)
        } else {
            (
                if rule["fwmask"].is_null() {
                    u32::MAX
                } else {
                    number(&rule["fwmask"])?
                },
                number(&rule["fwmark"])?,
            )
        };
        let mut routes = Paths::new();
        if !main {
            let Ok(table) = number(&rule["table"]) else {
                continue;
            };
            if table == 0 || table >= 253 {
                continue;
            }
            if let Err(e) = import_routes(fam, &table.to_string(), ids, &mut routes) {
                if e.to_string().contains("FIB table does not exist") {
                    continue;
                }
                return Err(e);
            }
            if routes.is_empty() {
                continue;
            }
        }
        layers.push(Layer {
            selector: [
                if fam == "-4" { 4 } else { 6 },
                mask,
                mark,
                u32::from(!main),
            ],
            routes,
        });
    }
    ensure!(layers.len() <= 16, "too many policy routing lookups");
    Ok(())
}
fn source_nat(patterns: &[String], name: &str) -> bool {
    patterns.iter().any(|p| {
        p.strip_suffix('*')
            .map_or(p == name, |head| name.starts_with(head))
    })
}
fn proxies(r: &Routing, ids: &BTreeMap<String, u32>) -> Result<BTreeSet<(u32, IpAddr)>> {
    let mut proxies = BTreeSet::new();
    if r.relay_io.enabled {
        for fam in ["-4", "-6"] {
            let neighbors = ip(&format!("-j {fam} neigh show proxy"))?;
            for entry in serde_json::from_str::<Vec<serde_json::Value>>(&neighbors)? {
                if let Some(&id) = ids.get(entry["dev"].as_str().unwrap_or_default()) {
                    proxies.insert((id, entry["dst"].as_str().context("proxy address")?.parse()?));
                }
            }
        }
    }
    Ok(proxies)
}
fn snapshot(r: &Routing, previous: Option<&Snapshot>) -> Result<Snapshot> {
    let mut s = Snapshot {
        services: service_ids(r)?,
        ..Default::default()
    };
    let mut ids = r.port_ids()?;
    let devices = serde_json::from_str::<Vec<serde_json::Value>>(&ip("-j -d address show")?)?;
    if r.auto_interfaces {
        // A bridge is a single L3 port. Attaching its enslaved veths as
        // well would route frames twice and break ordinary L2 switching.
        let mut pending = vec![];
        for dev in &devices {
            let name = dev["ifname"].as_str().context("device name")?;
            #[cfg(feature = "dpdk")]
            if r.capture.iter().any(|n| n == name) {
                continue;
            }
            if ids.contains_key(name)
                || !iface(name)
                || !dev["master"].is_null()
                || !matches!(dev["link_type"].as_str(), Some("ether" | "none"))
                || !dev["flags"]
                    .as_array()
                    .is_some_and(|f| f.iter().any(|flag| flag == "UP"))
            {
                continue;
            }
            if let Some(id) = previous.and_then(|s| s.devices.get(name)) {
                ids.insert(name.to_string(), *id);
            } else {
                pending.push(name.to_string());
            }
        }
        for name in pending {
            let id = (0..=62)
                .rev()
                .find(|id| !ids.values().any(|v| v == id))
                .context("too many L3 interfaces")?;
            ids.insert(name, id);
        }
    }
    for dev in devices {
        let name = dev["ifname"].as_str().unwrap_or_default();
        let mut port = [0; 18];
        if let Some(limits) = r.pmtu.adjust_mss.get(name) {
            port[16] = limits.ipv4.into();
            port[17] = limits.ipv6.into();
        }
        for a in dev["addr_info"].as_array().into_iter().flatten() {
            for field in ["local", "broadcast"] {
                let Some(addr) = a[field].as_str() else {
                    continue;
                };
                s.paths.insert(prefix(addr)?, (2, 0, None));
                if field != "local" || a["scope"] != "global" || a["tentative"] == true {
                    continue;
                }
                let ip = addr.parse::<IpAddr>()?;
                let w = crate::endpoint::words(ip);
                if ip.is_ipv4() && port[3] == 0 {
                    port[3] = w[0];
                }
                if ip.is_ipv6() && port[4..8] == [0; 4] {
                    port[4..8].copy_from_slice(&w);
                }
            }
        }
        let Some(&id) = ids.get(name) else { continue };
        port[0] = u32::try_from(dev["ifindex"].as_u64().context("missing interface index")?)?;
        port[1] = match dev["link_type"].as_str() {
            Some("ether") => 0,
            Some("none") => 1,
            _ => anyhow::bail!("unsupported interface type {name}"),
        };
        if port[1] == 0 {
            let mut mac = [0; 8];
            for (i, b) in dev["address"]
                .as_str()
                .context("missing MAC")?
                .split(':')
                .enumerate()
            {
                ensure!(i < 6, "non-Ethernet address");
                mac[i] = u8::from_str_radix(b, 16)?;
            }
            port[14] = u32::from_ne_bytes(mac[..4].try_into()?);
            port[15] = u32::from_ne_bytes(mac[4..].try_into()?);
        }
        port[2] = u32::try_from(dev["mtu"].as_u64().context("missing MTU")?)?;
        if let Some(out) = r.outputs.values().find(|o| o.id == id) {
            port[8] = u32::from(out.masquerade4) + 2 * u32::from(out.masquerade6);
            // Keep the requested NAT flags while DHCP/SLAAC is pending.
            // The data plane rejects that family until an address exists.
            if !out.gateway4.is_empty() {
                port[9] = crate::endpoint::words(out.gateway4.parse()?)[0];
            }
            if !out.gateway6.is_empty() {
                port[10..14].copy_from_slice(&crate::endpoint::words(out.gateway6.parse()?));
            }
        }
        port[8] |= 4 * u32::from(source_nat(&r.masquerade4_from, name))
            + 8 * u32::from(source_nat(&r.masquerade6_from, name));
        // Stay attached across administrative down/up.
        // Leave the low four bits to address translation.
        if !dev["flags"]
            .as_array()
            .is_some_and(|flags| flags.iter().any(|f| f == "UP"))
        {
            port[8] |= 16;
        }
        s.ports.insert(id, port);
    }
    // Reserve configured IDs while allocating dynamic ports, but publish
    // only real ifindices. An absent egress has a zeroed slot in rr_ports.
    ids.retain(|_, id| s.ports.contains_key(id));
    s.proxies = proxies(r, &ids)?;
    for fam in ["-4", "-6"] {
        import_routes(fam, "main", &ids, &mut s.paths)?;
        if r.import_policy {
            import_rules(fam, &ids, &mut s.layers)?
        }
    }
    s.devices = ids;
    Ok(s)
}
pub fn plan(r: &Routing) -> Result<String> {
    let snap = snapshot(r, None)?;
    let db = updates::load(r)?.db;
    fast::capacity(&snap, &db, r.conntrack.prefixes)?;
    Ok(format!(
        "TCX ports={} routes={} GeoIP={} ACL={} sessions={}\n",
        snap.ports.len(),
        snap.paths.len(),
        db.values().map(|n| n.v4.len() + n.v6.len()).sum::<usize>(),
        r.acl().len(),
        r.conntrack.sessions
    ))
}
pub fn check_cache(r: &Routing) -> Result<()> {
    updates::load(r).context("prepare GeoIP cache with rrdp fetch before restarting")?;
    Ok(())
}

pub struct Runtime {
    guard: fast::Guards,
    events: Option<std::os::fd::OwnedFd>,
    scanned: Instant,
    // An oversized pending snapshot must still count against the GeoIP
    // budget. A smaller GeoIP update can then unblock it.
    pending_base: Option<u64>,
    pub(crate) fast: fast::Fast,
    snapshot: Snapshot,
    geo: updates::State,
}
impl Runtime {
    pub fn start(
        r: &Routing,
        interval: std::time::Duration,
        mut guard: fast::Guards,
    ) -> Result<Self> {
        // Optional administrator settings for other host services. TCX is independent.
        for (key, manage) in [
            ("ipv4/ip_forward", r.forward_ipv4),
            ("ipv6/conf/all/forwarding", r.forward_ipv6),
        ] {
            let p = format!("/proc/sys/net/{key}");
            if manage && fs::read_to_string(&p)?.trim() != "1" {
                fs::write(p, "1")?;
            }
        }
        if r.update && !r.categories().is_empty() && !Path::new(&r.geoip_file).try_exists()? {
            fetch(r)?;
        }
        let geo = updates::State::new(r)?;
        // Subscribe before dumping, so a change during the dump stays queued.
        let events = match notify::subscribe() {
            Ok(fd) => Some(fd),
            Err(e) => {
                eprintln!("Route notifications unavailable, polling: {e}");
                None
            }
        };
        fast::reconcile_guard(r, &mut guard)?;
        let snapshot = snapshot(r, None)?;
        let fast = fast::Fast::open(r, &snapshot, geo.database())?;
        crate::relay_io::start(r, interval)?;
        Ok(Self {
            guard,
            events,
            scanned: Instant::now(),
            pending_base: None,
            fast,
            snapshot,
            geo,
        })
    }
    pub fn reload(&mut self, live: &Routing, next: &Routing) -> Result<()> {
        // Avoid replacing links, renumbering ports or resetting sessions. A
        // topology event is reconciled by the normal network event loop.
        let snap = snapshot(next, Some(&self.snapshot))?;
        ensure!(
            !self.fast.retry_links
                && snap.devices == self.snapshot.devices
                && snap.ports == self.snapshot.ports,
            "network interfaces changed, retry reload"
        );
        let geo = (live.categories() != next.categories())
            .then(|| updates::State::new(next))
            .transpose()?;
        let db = geo.as_ref().unwrap_or(&self.geo).database();
        let staged = self.fast.prepare(next, &snap, db)?;
        self.fast.publish(staged, Ok(()))?;
        if let Some(geo) = geo {
            self.geo = geo;
        }
        self.snapshot = snap;
        self.scanned = Instant::now();
        self.pending_base = None;
        Ok(())
    }
    fn refresh(&mut self, r: &Routing) -> Result<()> {
        fast::reconcile_guard(r, &mut self.guard)?;
        let now = snapshot(r, Some(&self.snapshot))?;
        self.scanned = Instant::now();
        self.pending_base = None;
        if self.snapshot != now || self.fast.retry_links {
            if let Err(e) = fast::capacity(&now, self.geo.database(), r.conntrack.prefixes) {
                self.pending_base = Some(fast::routing_prefixes(&now));
                eprintln!("Routing snapshot retained: {e:#}");
            } else {
                self.fast.refresh(r, &now, self.geo.database())?;
                self.snapshot = now;
                info!("Routing snapshot refreshed");
            }
        }
        Ok(())
    }
    pub fn poll(&mut self, r: &Routing, report: bool) -> Result<()> {
        fast::reconcile_guard(r, &mut self.guard)?;
        // Service inodes and proxy neighbours may change without a route event.
        let age = self
            .scanned
            .elapsed()
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX);
        if crate::rules::rescan(
            self.events.is_some(),
            self.pending_base.is_some() || self.fast.retry_links,
            age,
        ) || service_ids(r)? != self.snapshot.services
            || proxies(r, &self.snapshot.devices)? != self.snapshot.proxies
        {
            self.refresh(r)?;
        }
        let base = self
            .pending_base
            .unwrap_or_else(|| fast::routing_prefixes(&self.snapshot));
        self.geo.poll(r, &self.snapshot, &mut self.fast, base);
        if report {
            self.fast.stats()?;
        }
        Ok(())
    }

    pub fn wait(
        &mut self,
        r: &Routing,
        interval: Duration,
        reload: Option<&crate::reload::Server>,
    ) -> Result<()> {
        let start = Instant::now();
        loop {
            let left = interval.saturating_sub(start.elapsed());
            if left.is_zero() {
                return Ok(());
            }
            let Some(fd) = &self.events else {
                if let Some(server) = reload {
                    server.wait(left);
                } else {
                    std::thread::sleep(left);
                }
                return Ok(());
            };
            let event = match notify::ready(fd, left, reload) {
                Ok(false) => return Ok(()),
                Err(nix::errno::Errno::EINTR) => continue,
                Err(e) => Err(e),
                Ok(true) => {
                    std::thread::sleep(
                        Duration::from_millis(40).min(interval.saturating_sub(start.elapsed())),
                    );
                    notify::drain(fd)
                }
            };
            if let Err(e) = event {
                eprintln!("Route notifications failed, polling: {e}");
                self.events = None;
            }
            self.refresh(r)?;
        }
    }
}

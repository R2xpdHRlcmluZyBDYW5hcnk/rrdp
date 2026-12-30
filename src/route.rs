//! Own a separate nftables table and private routing rules. Never flush the host ruleset.
use crate::{
    fast,
    geo::{self, Networks},
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    io::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::MetadataExt,
    path::Path,
    process::{Command, Stdio},
};

const TABLE: &str = "router_route";
const STATE: &str = "/run/router-route/routes.json";
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Routing {
    pub enabled: bool,
    pub lan: String,
    pub wan: String,
    pub local_output: bool,
    pub forward_ipv4: bool,
    pub forward_ipv6: bool,
    pub fast_path: bool,
    pub geoip_file: String,
    pub direct: Vec<String>,
    pub direct_cidrs: Vec<String>,
    pub update: bool,
    pub interval_seconds: u64,
    pub retry_seconds: u64,
    pub timeout_seconds: u64,
    pub max_bytes: u64,
    pub url: String,
    pub checksum_url: String,
    pub exclude_interfaces: Vec<String>,
    pub exclude_services: Vec<String>,
    pub exclude_processes: Vec<String>,
    pub exclude_uids: Vec<u32>,
    pub exclude_marks: Vec<u32>,
    pub exclude_ports: Vec<Port>,
    pub mark_shift: u32,
    pub rule_priority: u32,
    pub classification_priority: i32,
    pub admission_priority: i32,
    pub nat_priority: i32,
    pub default_output: String,
    pub rules: Vec<crate::endpoint::Rule>,
    pub dscp: Vec<Code>,
    pub outputs: BTreeMap<String, Output>,
}
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Port {
    protocol: String,
    direction: String,
    ports: String,
}
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Code {
    value: u8,
    output: String,
}
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Output {
    pub interface: String,
    pub table: u32,
    pub id: u32,
    gateway4: String,
    gateway6: String,
    masquerade4: bool,
    masquerade6: bool,
}
fn atom(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(['.', '-'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-@".contains(&b))
}
fn iface(s: &str) -> bool {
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
            iface(&self.lan) && iface(&self.wan) && self.lan != self.wan,
            "distinct LAN and WAN required"
        );
        ensure!(
            self.mark_shift <= 24 && self.rule_priority > 0 && self.rule_priority < 32766,
            "invalid mask or priority"
        );
        ensure!(
            (-199..0).contains(&self.classification_priority)
                && self.nat_priority > 0
                && self.admission_priority > self.nat_priority
                && self.admission_priority < i32::MAX,
            "invalid nft priorities"
        );
        ensure!(
            self.outputs.contains_key(&self.default_output),
            "undefined output"
        );
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut tabs = BTreeSet::new();
        for out in self.outputs.values() {
            ensure!(
                iface(&out.interface) && out.interface != self.lan && names.insert(&out.interface),
                "invalid or repeated output interface"
            );
            ensure!(
                crate::rules::path_id(out.id) && ids.insert(out.id),
                "id must be distinct in 1..62"
            );
            ensure!(
                tabs.insert(out.table)
                    && !matches!(out.table, 253..=255)
                    && ((out.table == 0) == (out.interface == self.wan)),
                "dedicated tables required, WAN takes 0"
            );
            if !out.gateway4.is_empty() {
                out.gateway4.parse::<Ipv4Addr>()?;
            }
            if !out.gateway6.is_empty() {
                out.gateway6.parse::<Ipv6Addr>()?;
            }
        }
        ensure!(tabs.contains(&0), "WAN output required");
        let mut seen = BTreeSet::new();
        for c in &self.dscp {
            ensure!(
                c.value < 64 && seen.insert(c.value) && self.outputs.contains_key(&c.output),
                "invalid or duplicate DSCP"
            );
        }
        for p in &self.exclude_ports {
            ensure!(
                matches!(
                    p.protocol.as_str(),
                    "tcp" | "udp" | "sctp" | "dccp" | "udplite"
                ) && matches!(p.direction.as_str(), "src" | "dst" | "either"),
                "invalid port rule"
            );
            crate::endpoint::ports(&p.ports)?;
        }
        for rule in &self.rules {
            ensure!(
                self.outputs.contains_key(&rule.output),
                "undefined endpoint output"
            );
            rule.expression()?;
        }
        for n in &self.exclude_interfaces {
            ensure!(iface(n), "invalid excluded interface");
        }
        for n in &self.exclude_processes {
            ensure!(
                atom(n) && n.len() < 16,
                "use a Linux comm name of up to 15 bytes"
            );
        }
        for n in &self.exclude_services {
            ensure!(atom(n) && n.ends_with(".service"), "service name required");
        }
        for m in &self.exclude_marks {
            ensure!(*m != 0 && m & self.mask() == 0, "mark collision");
        }
        for n in &self.direct_cidrs {
            Networks::default().cidr(n)?;
        }
        for n in &self.direct {
            ensure!(
                n.to_ascii_lowercase().starts_with("geoip:") && n.len() > 6,
                "use geoip:<category>"
            );
        }
        Ok(())
    }
    pub fn mask(&self) -> u32 {
        255 << self.mark_shift
    }
    pub fn tag(&self, id: u32) -> u32 {
        id << self.mark_shift
    }
    pub fn index(&self, name: &str) -> Result<u32> {
        Ok(fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
            .with_context(|| format!("missing interface {name}"))?
            .trim()
            .parse()?)
    }
    fn wan_out(&self) -> &Output {
        self.outputs.values().find(|o| o.table == 0).unwrap()
    }
    fn database(&self) -> Result<Networks> {
        if self.direct.is_empty() {
            return Ok(Networks::default());
        }
        geo::read(
            &fs::read(&self.geoip_file).context("read GeoIPList")?,
            &self.direct,
        )
    }
}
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
fn nft(check: bool, script: &str) -> Result<()> {
    call(
        "nft",
        if check {
            &["-c", "-f", "-"]
        } else {
            &["-f", "-"]
        },
        Some(script),
    )?;
    Ok(())
}
fn tables() -> Result<bool> {
    Ok(call("nft", &["list", "tables"], None)?
        .lines()
        .any(|l| l == format!("table inet {TABLE}")))
}
pub fn service_ids(r: &Routing) -> Result<Vec<(String, u64)>> {
    let mut out = vec![];
    for unit in &r.exclude_services {
        let relative = format!("system.slice/{unit}");
        match fs::metadata(format!("/sys/fs/cgroup/{relative}")) {
            Ok(m) => out.push((relative, m.ino())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(out)
}
#[derive(PartialEq, Eq)]
struct Snapshot {
    onlink: Networks,
    services: Vec<(String, u64)>,
    links: Vec<u32>,
}
fn snapshot(r: &Routing) -> Result<Snapshot> {
    let mut onlink = Networks::default();
    for cidr in &r.direct_cidrs {
        onlink.cidr(cidr)?;
    }
    let mut links = vec![r.index(&r.lan)?];
    for o in r.outputs.values() {
        links.push(r.index(&o.interface)?);
    }
    let raw = ip("-j address show")?;
    let devs: Vec<serde_json::Value> = serde_json::from_str(&raw)?;
    for dev in devs {
        let name = dev["ifname"].as_str().unwrap_or_default();
        if name == r.lan || r.outputs.values().any(|o| o.interface == name) {
            links.push(u32::try_from(dev["mtu"].as_u64().context("missing MTU")?)?);
        }
        for a in dev["addr_info"].as_array().into_iter().flatten() {
            let Some(addr) = a["local"].as_str() else {
                continue;
            };
            let n = u8::try_from(a["prefixlen"].as_u64().context("address prefix")?)?;
            if name == r.lan || name == r.wan {
                ensure!(n > 0, "unexpected /0 address");
                onlink.add(addr.parse()?, n)?;
            }
        }
    }
    for fam in ["-4", "-6"] {
        let raw = ip(&format!("-j {fam} route show table main"))?;
        for a in serde_json::from_str::<Vec<serde_json::Value>>(&raw)? {
            if a["dev"] != r.lan && a["dev"] != r.wan {
                continue;
            }
            if !a["gateway"].is_null() {
                continue;
            }
            let Some(dest) = a["dst"].as_str() else {
                continue;
            };
            if dest == "default" || dest.ends_with("/0") {
                continue;
            }
            if let Ok(ip) = dest.parse::<IpAddr>() {
                onlink.add(ip, if ip.is_ipv4() { 32 } else { 128 })?;
            } else {
                onlink.cidr(dest)?;
            }
        }
    }
    Ok(Snapshot {
        onlink,
        services: service_ids(r)?,
        links,
    })
}

fn netset(s: &mut String, name: &str, net: &Networks) {
    for (v, items) in [(4, &net.v4), (6, &net.v6)] {
        writeln!(
            s,
            "set {name}{v} {{ type ipv{v}_addr; flags interval; auto-merge;"
        )
        .unwrap();
        if !items.is_empty() {
            writeln!(
                s,
                "elements = {{ {} }}",
                items.iter().cloned().collect::<Vec<_>>().join(", ")
            )
            .unwrap();
        }
        s.push_str("}\n");
    }
}
fn ruleset(r: &Routing, snap: &Snapshot, geo: &Networks) -> Result<String> {
    let mut s = format!("table inet {TABLE} {{\n");
    let mask = r.mask();
    let path = r.tag(63);
    let wan = r.wan_out();
    netset(&mut s, "link", &snap.onlink);
    netset(&mut s, "geo", geo);
    // A mark is a decision, not permission to skip the firewall.
    writeln!(s, "chain choose {{")?;
    writeln!(s, "fib daddr type {{ local, broadcast, multicast }} return")?;
    for p in &r.exclude_ports {
        for (side, short) in [("src", "sport"), ("dst", "dport")] {
            if p.direction == "either" || p.direction == side {
                writeln!(
                    s,
                    "meta l4proto {} th {short} {} counter return",
                    p.protocol, p.ports
                )?;
            }
        }
    }
    // Never reclassify a live flow on a different DSCP value.
    // Linux 6.12 supports bitwise operations with constants only.
    for out in r.outputs.values() {
        let tag = r.tag(out.id);
        writeln!(
            s,
            "ct mark & {path:#x} == {tag:#x} meta mark set meta mark | {tag:#x} return"
        )?;
    }
    writeln!(s, "ct state established,related return")?;
    let assign = |id| format!("counter meta mark set meta mark | {:#x} return", r.tag(id));
    for rule in &r.rules {
        writeln!(
            s,
            "{}{}",
            rule.expression()?,
            assign(r.outputs[&rule.output].id)
        )?;
    }
    for f in ["ip", "ip6"] {
        let v = if f == "ip" { 4 } else { 6 };
        writeln!(s, "{f} daddr @link{v} counter return")?;
    }
    for d in &r.dscp {
        for f in ["ip", "ip6"] {
            writeln!(
                s,
                "{f} dscp {} {}",
                d.value,
                assign(r.outputs[&d.output].id)
            )?;
        }
    }
    writeln!(s, "ip daddr @geo4 {}", assign(wan.id))?;
    writeln!(s, "ip6 daddr @geo6 {}", assign(wan.id))?;
    writeln!(s, "{}\n}}", assign(r.outputs[&r.default_output].id))?;
    for local in [false, true] {
        if local && !r.local_output {
            continue;
        }
        let (chain, kind) = if local {
            ("output", "route")
        } else {
            ("prerouting", "filter")
        };
        writeln!(
            s,
            "chain {chain}_policy {{ type {kind} hook {chain} priority {}; policy accept;",
            r.classification_priority
        )?;
        if !local {
            writeln!(s, "iifname != \"{}\" return", r.lan)?;
            for iface in &r.exclude_interfaces {
                writeln!(s, "iifname \"{iface}\" return")?;
            }
        } else {
            for iface in &r.exclude_interfaces {
                writeln!(s, "oifname \"{iface}\" return")?;
            }
            for uid in &r.exclude_uids {
                writeln!(s, "meta skuid {uid} counter return")?;
            }
            for (unit, _) in &snap.services {
                writeln!(s, "socket cgroupv2 level 2 \"{unit}\" counter return")?;
            }
        }
        for m in &r.exclude_marks {
            writeln!(s, "meta mark & {m:#x} == {m:#x} return")?;
        }
        writeln!(
            s,
            "meta mark & {mask:#x} != 0 return\nct direction reply return\njump choose"
        )?;
        // Save only a path. Authorization bits can only be granted in postrouting.
        for out in r.outputs.values() {
            let tag = r.tag(out.id);
            writeln!(s,"meta mark & {path:#x} == {tag:#x} ct mark & {mask:#x} == 0 ct mark set ct mark | {tag:#x} return")?;
        }
        s.push_str("}\n");
    }
    if r.outputs.values().any(|o| o.masquerade4 || o.masquerade6) {
        writeln!(
            s,
            "chain source_nat {{ type nat hook postrouting priority {}; policy accept;",
            r.nat_priority
        )?;
        for o in r.outputs.values() {
            for (f, on) in [("ipv4", o.masquerade4), ("ipv6", o.masquerade6)] {
                if on {
                    writeln!(
                        s,
                        "iifname \"{}\" oifname \"{}\" meta nfproto {f} counter masquerade",
                        r.lan, o.interface
                    )?;
                }
            }
        }
        s.push_str("}\n");
    }
    if r.fast_path {
        writeln!(
            s,
            "chain admitted {{ type filter hook postrouting priority {}; policy accept;",
            r.admission_priority
        )?;
        for o in r.outputs.values() {
            for (iif, oif, dir, flag) in [
                (&r.lan, &o.interface, "original", crate::rules::stamp(false)),
                (&o.interface, &r.lan, "reply", crate::rules::stamp(true)),
            ] {
                writeln!(s,"iifname \"{iif}\" oifname \"{oif}\" ct direction {dir} ct state {{ new, established }} ct mark & {path:#x} == {:#x} counter ct mark set ct mark | {:#x}",r.tag(o.id),r.tag(flag))?;
            }
        }
        s.push_str("}\n");
    }
    s.push_str("}\n");
    Ok(s)
}

pub fn fetch(r: &Routing) -> Result<()> {
    ensure!(
        r.timeout_seconds > 0 && r.max_bytes > 0,
        "missing download limits"
    );
    let lock = fs::File::open(
        Path::new(&r.geoip_file)
            .parent()
            .context("database directory")?,
    )?;
    ensure!(
        unsafe {
            libc::flock(
                std::os::fd::AsRawFd::as_raw_fd(&lock),
                libc::LOCK_EX | libc::LOCK_NB,
            )
        } == 0,
        "GeoIP update already in progress"
    );
    let dest = Path::new(&r.geoip_file);
    let temp = dest.with_extension("next");
    let checksum = dest.with_extension("sum.next");
    let download = |url: &str, target: &Path, limit: u64| -> Result<()> {
        ensure!(url.starts_with("https://"), "GeoIP needs HTTPS");
        let args = [
            "-q",
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-time",
            &r.timeout_seconds.to_string(),
            "--max-filesize",
            &limit.to_string(),
            "--output",
            target.to_str().context("GeoIP path")?,
            "--",
            url,
        ];
        call("curl", &args, None)?;
        ensure!(target.metadata()?.len() <= limit, "oversized GeoIP");
        Ok(())
    };
    ensure!(
        temp != dest && checksum != dest,
        "invalid database extension"
    );
    let result = (|| {
        download(&r.url, &temp, r.max_bytes)?;
        download(&r.checksum_url, &checksum, 4096)?;
        let sum = fs::read_to_string(&checksum)?;
        let expect = sum.split_whitespace().next().context("empty checksum")?;
        let hash = call("sha256sum", &["--", temp.to_str().unwrap()], None)?;
        ensure!(
            expect.len() == 64 && hash[..64].eq_ignore_ascii_case(expect),
            "SHA256 mismatch"
        );
        let n = geo::read(&fs::read(&temp)?, &r.direct)?;
        ensure!(
            !n.v4.is_empty() || !n.v6.is_empty(),
            "GeoIP returned no prefixes"
        );
        fs::File::open(&temp)?.sync_all()?;
        fs::rename(&temp, dest)?;
        eprintln!("GeoIP updated: {} IPv4, {} IPv6", n.v4.len(), n.v6.len());
        Ok(())
    })();
    let _ = fs::remove_file(temp);
    let _ = fs::remove_file(checksum);
    result
}
fn updates(r: &Routing) {
    if !r.update || r.direct.is_empty() {
        return;
    }
    let r = r.clone();
    std::thread::spawn(move || loop {
        let age = fs::metadata(&r.geoip_file)
            .and_then(|a| a.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_secs())
            .unwrap_or(r.interval_seconds);
        let wait = if age < r.interval_seconds {
            r.interval_seconds - age
        } else {
            match fetch(&r) {
                Ok(()) => r.interval_seconds,
                Err(e) => {
                    eprintln!("GeoIP retained: {e:#}");
                    r.retry_seconds
                }
            }
        };
        std::thread::sleep(std::time::Duration::from_secs(wait))
    });
}
pub fn plan(r: &Routing) -> Result<String> {
    ruleset(r, &snapshot(r)?, &r.database()?)
}
#[derive(Serialize, Deserialize, Default)]
struct Owner {
    remove: Vec<String>,
    table: bool,
}
impl Owner {
    fn write(&self) -> Result<()> {
        let tmp = format!("{STATE}.tmp");
        fs::write(&tmp, serde_json::to_vec(self)?)?;
        fs::rename(tmp, STATE)?;
        Ok(())
    }
    fn install(&mut self, add: String) -> Result<()> {
        self.remove.push(add.replacen(" add ", " del ", 1));
        self.write()?;
        if let Err(e) = ip(&add) {
            self.remove.pop();
            self.write()?;
            return Err(e.context(add));
        }
        Ok(())
    }
}
pub fn restore() -> Result<()> {
    if !Path::new(STATE).try_exists()? {
        return Ok(());
    }
    let mut state: Owner = serde_json::from_slice(&fs::read(STATE)?)?;
    if state.table && tables()? {
        nft(false, &format!("delete table inet {TABLE}\n"))?;
    }
    state.table = false;
    state.write()?;
    while let Some(cmd) = state.remove.last() {
        if let Err(e) = ip(cmd) {
            let s = e.to_string();
            if ![
                "No such",
                "Cannot find device",
                "does not exist",
                "not found",
                "No such process",
            ]
            .iter()
            .any(|t| s.contains(t))
            {
                return Err(e.context(cmd.clone()));
            }
        }
        state.remove.pop();
        state.write()?;
    }
    fs::remove_file(STATE)?;
    Ok(())
}
fn enable(r: &Routing) -> Result<()> {
    // Leave administrator forwarding settings enabled on exit. Do not rewrite sysctl.d.
    for (key, manage) in [
        ("ipv4/ip_forward", r.forward_ipv4),
        ("ipv6/conf/all/forwarding", r.forward_ipv6),
    ] {
        let p = format!("/proc/sys/net/{key}");
        if manage && fs::read_to_string(&p)?.trim() != "1" {
            fs::write(&p, "1")?;
        }
        ensure!(fs::read_to_string(&p)?.trim() == "1", "{key} disabled");
    }
    Ok(())
}
pub struct Runtime {
    fast: Option<fast::Fast>,
    snapshot: Snapshot,
    geo: Networks,
    mtime: Option<std::time::SystemTime>,
}
impl Runtime {
    pub fn start(r: &Routing) -> Result<Self> {
        enable(r)?;
        ensure!(!tables()?, "routing table name already owned");
        if r.update && !r.direct.is_empty() && !Path::new(&r.geoip_file).try_exists()? {
            fetch(r)?;
        }
        let geo = r.database()?;
        let snap = snapshot(r)?;
        let script = ruleset(r, &snap, &geo)?;
        nft(true, &script)?;
        let mut own = Owner::default();
        let fast = fast::Fast::open(r)?;
        for fam in ["-4", "-6"] {
            let rules = ip(&format!("-j {fam} rule show"))?;
            let rules = serde_json::from_str::<Vec<serde_json::Value>>(&rules)?;
            let routes = serde_json::from_str::<Vec<serde_json::Value>>(&ip(&format!(
                "-j {fam} route show table all"
            ))?)?;
            for out in r.outputs.values().filter(|o| o.table != 0) {
                let priority = r.rule_priority;
                let tab = out.table;
                ensure!(
                    !routes.iter().chain(&rules).any(|row| row["table"] == tab
                        || row["table"].as_str().and_then(|s| s.parse::<u32>().ok()) == Some(tab)
                        || row["priority"] == priority),
                    "routing table or rule priority occupied"
                );
                let gw = if fam == "-4" {
                    &out.gateway4
                } else {
                    &out.gateway6
                };
                let via = if gw.is_empty() {
                    String::new()
                } else {
                    format!("via {gw}")
                };
                own.install(format!(
                    "{fam} route add table {tab} unreachable default metric {}",
                    u32::MAX - 1
                ))?;
                own.install(format!(
                    "{fam} route add table {tab} default {via} dev {}",
                    out.interface
                ))?;
                own.install(format!(
                    "{fam} rule add pref {priority} fwmark {:#x}/{:#x} lookup {tab}",
                    r.tag(out.id),
                    r.tag(63)
                ))?;
            }
        }
        own.table = true;
        own.write()?;
        nft(false, &script)?;
        let mtime = fs::metadata(&r.geoip_file).and_then(|f| f.modified()).ok();
        updates(r);
        Ok(Self {
            snapshot: snap,
            fast,
            geo,
            mtime,
        })
    }
    pub fn poll(&mut self, r: &Routing, report: bool) -> Result<()> {
        let now = snapshot(r)?;
        ensure!(
            now.links == self.snapshot.links,
            "link replaced, reinitializing"
        );
        let modified = fs::metadata(&r.geoip_file).and_then(|f| f.modified()).ok();
        if self.snapshot != now || modified != self.mtime || !tables()? {
            let new = if self.mtime != modified {
                Some(r.database()?)
            } else {
                None
            };
            let mut script = if tables()? {
                format!("delete table inet {TABLE}\n")
            } else {
                String::new()
            };
            script.push_str(&ruleset(r, &now, new.as_ref().unwrap_or(&self.geo))?);
            nft(false, &script)?;
            if let Some(db) = new {
                self.geo = db;
            }
            self.snapshot = now;
            self.mtime = modified;
            eprintln!("Routing snapshot refreshed");
        }
        if report {
            if let Some(f) = &self.fast {
                f.stats()?;
            }
        }
        Ok(())
    }
}

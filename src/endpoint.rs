//! Match both endpoints of a packet. Render only parsed, canonical values.
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use std::{fmt::Write as _, net::IpAddr};

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    source: Option<String>,
    destination: Option<String>,
    protocol: Option<String>,
    pub output: String,
}

#[derive(Default)]
struct Endpoint {
    addr: Option<(IpAddr, u8)>,
    port: Option<(u16, u16)>,
}
pub fn ports(p: &str) -> Result<(u16, u16)> {
    let (a, b) = p.split_once('-').unwrap_or((p, p));
    ensure!(
        [a, b]
            .iter()
            .all(|s| !s.is_empty() && s.bytes().all(|x| x.is_ascii_digit())),
        "invalid port"
    );
    let range = (a.parse()?, b.parse()?);
    ensure!(range.0 <= range.1, "reversed port range");
    Ok(range)
}
fn endpoint(value: Option<&str>) -> Result<Endpoint> {
    let Some(value) = value else {
        return Ok(Endpoint::default());
    };
    let (ip, p) = if let Some(s) = value.strip_prefix('[') {
        let (a, b) = s.split_once(']').context("missing closing bracket")?;
        ensure!(a.contains(':'), "brackets require IPv6");
        (
            a,
            if b.is_empty() {
                None
            } else {
                Some(b.strip_prefix(':').context("invalid endpoint suffix")?)
            },
        )
    } else if value.matches(':').count() == 1 {
        let (a, b) = value.split_once(':').unwrap();
        (a, Some(b))
    } else {
        (value, None)
    };
    let addr = if ip == "*" {
        None
    } else {
        let (a, width) = ip.split_once('/').map_or((ip, None), |(a, b)| (a, Some(b)));
        let ip = a.parse::<IpAddr>()?;
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = width.map(str::parse::<u8>).transpose()?.unwrap_or(bits);
        ensure!(prefix <= bits, "invalid network prefix");
        Some((ip, prefix))
    };
    let port = p.filter(|v| *v != "*").map(ports).transpose()?;
    Ok(Endpoint { addr, port })
}

impl Rule {
    pub fn expression(&self) -> Result<String> {
        let a = endpoint(self.source.as_deref())?;
        let b = endpoint(self.destination.as_deref())?;
        let mut s = String::new();
        let mut family = None;
        for (side, e) in [("s", &a), ("d", &b)] {
            if let Some((ip, prefix)) = e.addr {
                let f = if ip.is_ipv4() { "ip" } else { "ip6" };
                ensure!(
                    family.is_none_or(|old| old == f),
                    "mixed endpoint address families"
                );
                family = Some(f);
                write!(s, "{f} {side}addr {ip}/{prefix} ")?;
            }
        }
        let has_ports = a.port.is_some() || b.port.is_some();
        match self.protocol.as_deref() {
            Some("any") | None if has_ports => s.push_str("meta l4proto { 6, 17, 33, 132, 136 } "),
            Some("any") | None => (),
            Some(proto) => {
                let n = match proto {
                    "tcp" => 6,
                    "udp" => 17,
                    "dccp" => 33,
                    "sctp" => 132,
                    "udplite" => 136,
                    "icmp" => 1,
                    "icmpv6" => 58,
                    "gre" => 47,
                    "esp" => 50,
                    "ah" => 51,
                    p => p.parse::<u8>().context("invalid IP protocol")?,
                };
                ensure!(
                    !has_ports || matches!(n, 6 | 17 | 33 | 132 | 136),
                    "protocol without ports"
                );
                write!(s, "meta l4proto {n} ")?;
            }
        }
        for (side, e) in [("s", &a), ("d", &b)] {
            if let Some((lo, hi)) = e.port {
                write!(s, "th {side}port {lo}")?;
                if hi != lo {
                    write!(s, "-{hi}")?;
                }
                s.push(' ');
            }
        }
        ensure!(!s.is_empty(), "empty endpoint rule, use default_output");
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn make(a: &str, b: &str, proto: Option<&str>) -> Rule {
        Rule {
            source: Some(a.into()),
            destination: Some(b.into()),
            protocol: proto.map(String::from),
            output: "out".into(),
        }
    }
    #[test]
    fn both_families() {
        assert_eq!(make("192.0.2.1:3000","198.51.100.0/24:80-90",Some("tcp")).expression().unwrap(),"ip saddr 192.0.2.1/32 ip daddr 198.51.100.0/24 meta l4proto 6 th sport 3000 th dport 80-90 ");
        assert_eq!(
            make("[2001:db8::/64]:*", "[2001:db8:1::1]:443", Some("udp"))
                .expression()
                .unwrap(),
            "ip6 saddr 2001:db8::/64 ip6 daddr 2001:db8:1::1/128 meta l4proto 17 th dport 443 "
        );
        assert!(make("*", "*:123", None)
            .expression()
            .unwrap()
            .contains("th dport 123"));
    }
    #[test]
    fn reject_bad_rules() {
        for (a, b) in [
            ("::1", "192.0.2.1"),
            ("*:20-10", "*"),
            ("::/129", "*"),
            ("*", "*:65536"),
            ("*", "*:1;drop"),
            ("*", "*"),
            ("[::1]bad", "*"),
        ] {
            assert!(make(a, b, None).expression().is_err());
        }
        assert!(make("*", "*:443", Some("icmp")).expression().is_err());
    }
}

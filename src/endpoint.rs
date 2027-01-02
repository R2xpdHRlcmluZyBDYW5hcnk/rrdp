//! Match both endpoints of a packet. Render only parsed, canonical values.
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use std::net::IpAddr;

#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default)]
    pub early: bool,
    pub source: Option<String>,
    pub destination: Option<String>,
    #[serde(alias = "source_mac")]
    pub mac: Option<String>,
    pub destination_mac: Option<String>,
    pub protocol: Option<String>,
    pub output: Option<String>,
    pub action: Option<String>,
    pub dscp: Option<u8>,
    pub interface: Option<String>,
    pub process: Option<String>,
    pub service: Option<String>,
    pub mark: Option<u32>,
    pub uid: Option<u32>,
    pub geoip: Option<String>,
    pub onlink: Option<bool>,
    pub local: Option<bool>,
    pub not_destination_port: Option<String>,
    pub icmp_type: Option<u8>,
    pub hop_limit: Option<u8>,
    pub host_input: Option<bool>,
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

pub fn mac_bytes(value: &str) -> Option<[u8; 6]> {
    let mut bytes = [0; 6];
    let mut parts = value.split(':');
    for byte in &mut bytes {
        let part = parts.next()?;
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(bytes)
}

pub fn words(ip: IpAddr) -> [u32; 4] {
    match ip {
        IpAddr::V4(a) => [u32::from_ne_bytes(a.octets()), 0, 0, 0],
        IpAddr::V6(a) => a
            .segments()
            .chunks_exact(2)
            .map(|p| ((u32::from(p[0]) << 16) | u32::from(p[1])).to_be())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
    }
}

impl Rule {
    // Native ABI shared with struct filter in the BPF object.
    pub fn encode(&self, action: u32) -> Result<[u32; 42]> {
        let a = endpoint(self.source.as_deref())?;
        let b = endpoint(self.destination.as_deref())?;
        let mut w = [0u32; 42];
        let has_ports = a.port.is_some() || b.port.is_some() || self.not_destination_port.is_some();
        for (i, e) in [a, b].into_iter().enumerate() {
            let offset = i * 8;
            if let Some((ip, prefix)) = e.addr {
                let f = if ip.is_ipv4() { 4 } else { 6 };
                ensure!(w[20] == 0 || w[20] == f, "mixed endpoint address families");
                w[20] = f;
                for (j, x) in words(ip).iter().enumerate() {
                    let n = (prefix as u32).saturating_sub(j as u32 * 32).min(32);
                    let mask = u32::MAX.checked_shl(32 - n).unwrap_or(0).to_be();
                    w[offset + j] = x & mask;
                    w[offset + 4 + j] = mask;
                }
            }
            if let Some((lo, hi)) = e.port {
                w[16 + i * 2] = lo as u32;
                w[17 + i * 2] = hi as u32 + 1;
            }
        }
        w[21] = match self.protocol.as_deref() {
            None | Some("any") => 0,
            Some(s) => {
                let n = match s {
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
                    n => n.parse::<u8>().context("invalid IP protocol")?,
                };
                ensure!(
                    !has_ports || matches!(n, 6 | 17 | 33 | 132 | 136),
                    "protocol without ports"
                );
                u32::from(n) + 1
            }
        };
        if let Some(d) = self.dscp {
            ensure!(d < 64, "DSCP out of range");
            w[23] = u32::from(d) + 1;
        }
        if let Some(m) = self.mark {
            ensure!(m != 0, "empty mark");
            w[24] = m;
        }
        if let Some(uid) = self.uid {
            w[25] = uid;
            w[26] = 1;
        }
        if let Some(v) = self.local {
            w[27] = if v { 2 } else { 1 };
        }
        if let Some(v) = self.onlink {
            w[28] = if v { 2 } else { 1 };
        }
        if let Some(v) = &self.not_destination_port {
            let (lo, hi) = ports(v)?;
            w[29] = u32::from(lo);
            w[30] = u32::from(hi) + 1;
        }
        w[31] = self.interface.is_some() as u32;
        w[32] = self.process.is_some() as u32;
        w[33] = self.service.is_some() as u32;
        w[34] = self.geoip.is_some() as u32;
        if let Some(t) = self.icmp_type {
            ensure!(matches!(w[21], 2 | 59), "ICMP protocol required");
            w[35] = t as u32 + 1;
        }
        if let Some(t) = self.hop_limit {
            w[36] = t as u32 + 1;
        }
        if let Some(v) = self.host_input {
            w[37] = if v { 2 } else { 1 };
        }
        // Match the first 12 Ethernet bytes as seen before egress rewriting.
        let mut ethernet = [0u8; 12];
        if let Some(value) = &self.mac {
            ethernet[6..].copy_from_slice(&mac_bytes(value).context("invalid source MAC")?);
            w[38] |= 1;
        }
        if let Some(value) = &self.destination_mac {
            ethernet[..6].copy_from_slice(&mac_bytes(value).context("invalid destination MAC")?);
            w[38] |= 2;
        }
        for (word, part) in w[39..].iter_mut().zip(ethernet.chunks_exact(4)) {
            *word = u32::from_ne_bytes(part.try_into().unwrap());
        }
        ensure!(
            w[20] != 0 || w[21] != 0 || has_ports || w[23..].iter().any(|&i| i != 0),
            "empty rule"
        );
        w[22] = action;
        Ok(w)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mac_filters_use_wire_order_and_explicit_presence() {
        let mut r = Rule {
            mac: Some("02:aB:CD:00:00:01".into()),
            destination_mac: Some("ff:ff:ff:ff:ff:ff".into()),
            ..Default::default()
        };
        let encoded = r.encode(1).unwrap();
        assert_eq!(encoded[38], 3);
        let bytes: Vec<_> = encoded[39..].iter().flat_map(|w| w.to_ne_bytes()).collect();
        assert_eq!(bytes, [255, 255, 255, 255, 255, 255, 2, 171, 205, 0, 0, 1]);
        r.mac = None;
        r.destination_mac = Some("00:00:00:00:00:00".into());
        assert_eq!(r.encode(1).unwrap()[38], 2);
        for bad in [
            "",
            "0:00:00:00:00:00",
            "+0:00:00:00:00:00",
            "ff:ff:ff:ff:ff:gg",
            "00:00:00:00:00:00:00",
            "de:ad:be:ef:00:01/32",
        ] {
            r.destination_mac = Some(bad.into());
            assert!(r.encode(1).is_err());
        }
        let alias: Rule =
            toml::from_str("source_mac='02:00:00:00:00:01'\noutput='direct'").unwrap();
        assert_eq!(alias.encode(1).unwrap()[38], 1);
    }
    fn make(a: &str, b: &str, proto: Option<&str>) -> Rule {
        Rule {
            source: Some(a.into()),
            destination: Some(b.into()),
            protocol: proto.map(String::from),
            output: Some("out".into()),
            ..Default::default()
        }
    }
    #[test]
    fn both_families() {
        let v = make("192.0.2.1:3000", "198.51.100.0/24:80-90", Some("tcp"))
            .encode(3)
            .unwrap();
        assert_eq!(&v[16..23], &[3000, 3001, 80, 91, 4, 7, 3]);
        assert_eq!(v[12], 0xffffff00u32.to_be());
        let v = make("[2001:db8::/64]:*", "[2001:db8:1::1]:443", Some("udp"))
            .encode(1)
            .unwrap();
        assert_eq!(&v[16..23], &[0, 0, 443, 444, 6, 18, 1]);
        assert_eq!(make("*", "*:65535", None).encode(0).unwrap()[19], 65536);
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
            assert!(make(a, b, None).encode(0).is_err());
        }
        assert!(make("*", "*:443", Some("icmp")).encode(0).is_err());
    }
}

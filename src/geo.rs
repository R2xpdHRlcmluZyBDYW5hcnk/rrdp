//! Bounded, read-only decoder for the GeoIPList / GeoIP / CIDR protobuf schema.
//! Unknown fields are skipped according to wire type. Never approximate a missing category.
use anyhow::{bail, ensure, Context, Result};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Networks {
    pub v4: BTreeSet<String>,
    pub v6: BTreeSet<String>,
}
impl Networks {
    pub fn add(&mut self, ip: IpAddr, prefix: u8) -> Result<()> {
        match ip {
            IpAddr::V4(a) => {
                ensure!(prefix <= 32, "bad IPv4 prefix");
                let base = Ipv4Addr::from(
                    u32::from(a) & u32::MAX.checked_shl((32 - prefix) as u32).unwrap_or(0),
                );
                self.v4.insert(format!("{base}/{prefix}"));
            }
            IpAddr::V6(a) => {
                ensure!(prefix <= 128, "bad IPv6 prefix");
                let base = Ipv6Addr::from(
                    u128::from(a) & u128::MAX.checked_shl((128 - prefix) as u32).unwrap_or(0),
                );
                self.v6.insert(format!("{base}/{prefix}"));
            }
        }
        Ok(())
    }
}

fn varint(s: &mut &[u8]) -> Result<u64> {
    let mut n = 0;
    for shift in (0..=63).step_by(7) {
        let (&b, rest) = s.split_first().context("short varint")?;
        *s = rest;
        ensure!(shift < 63 || b <= 1, "varint overflow");
        n |= u64::from(b & 127) << shift;
        if b < 128 {
            return Ok(n);
        }
    }
    bail!("bad varint")
}
fn field<'a>(s: &mut &'a [u8]) -> Result<(u64, u64, &'a [u8])> {
    let tag = varint(s)?;
    ensure!(tag >= 8, "bad tag");
    let size = match tag & 7 {
        0 => return Ok((tag, varint(s)?, &[])),
        1 => 8,
        2 => usize::try_from(varint(s)?)?,
        5 => 4,
        _ => bail!("bad wire type"),
    };
    let (val, rest) = s.split_at_checked(size).context("truncated protobuf")?;
    *s = rest;
    Ok((tag, 0, val))
}
fn parse_prefix(mut buf: &[u8], out: &mut Networks) -> Result<()> {
    let (mut ip, mut prefix) = (None, 0);
    while !buf.is_empty() {
        match field(&mut buf)? {
            (10, _, b) => {
                ip = Some(match b.len() {
                    4 => IpAddr::from(<[u8; 4]>::try_from(b)?),
                    16 => IpAddr::from(<[u8; 16]>::try_from(b)?),
                    _ => bail!("invalid IP size"),
                })
            }
            (16, n, _) => prefix = u8::try_from(n)?,
            _ => (),
        }
    }
    out.add(ip.context("empty IP")?, prefix)
}
pub fn read(mut buf: &[u8], labels: &[String], limit: usize) -> Result<Networks> {
    let wanted = labels
        .iter()
        .map(|k| k.to_ascii_uppercase())
        .collect::<BTreeSet<_>>();
    let mut found = BTreeSet::new();
    let mut out = Networks::default();
    while !buf.is_empty() {
        let (tag, _, entry) = field(&mut buf)?;
        if tag != 10 {
            continue;
        }
        let mut item = entry;
        let mut name = String::new();
        let mut reversed = false;
        while !item.is_empty() {
            match field(&mut item)? {
                (10, _, v) => {
                    name = format!("GEOIP:{}", std::str::from_utf8(v)?.to_ascii_uppercase())
                }
                (24, f, _) => reversed = f != 0,
                _ => (),
            }
        }
        if !wanted.contains(&name) {
            continue;
        }
        ensure!(!reversed, "reverse matches unsupported: {name}");
        let mut item = entry;
        while !item.is_empty() {
            if let (18, _, c) = field(&mut item)? {
                parse_prefix(c, &mut out)?;
                ensure!(
                    out.v4.len() + out.v6.len() <= limit,
                    "GeoIP prefix limit exceeded"
                );
                found.insert(name.clone());
            }
        }
    }
    ensure!(
        found == wanted,
        "unavailable GeoIP categories: {:?}",
        wanted.difference(&found)
    );
    Ok(out)
}

#[test]
fn protobuf_geoip() {
    let db = b"\x0a\x13\x0a\x07PRIVATE\x12\x08\x0a\x04\x0a\x01\x02\x03\x10\x08";
    let ks = ["geoip:private".to_owned()];
    let n = read(db, &ks, 1).unwrap();
    assert!(read(db, &ks, 0).is_err());
    assert!(n.v4.contains("10.0.0.0/8"));
    assert!(read(db, &["geoip:xx".to_owned()], 1).is_err());
    for end in 0..db.len() {
        assert!(read(&db[..end], &ks, 1).is_err());
    }
    assert!(read(&[255; 12], &ks, 1).is_err());
}

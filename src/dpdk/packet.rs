use super::{decision, Packet, Port, Tuple};

fn read(bytes: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([bytes[off], bytes[off + 1]])
}

// Only contiguous Ethernet IP frames. Extension chains and fragments need
// the full fragment/quoted-packet state machine on the logical interface.
pub(super) fn parse(frame: &[u8]) -> Option<Packet> {
    let ip = frame.get(14..)?;
    let mut p = Packet::default();
    let mut t = Tuple::default();
    let offset = match frame[12..14] {
        [8, 0] if ip.len() >= 20 && ip[0] == 0x45 && read(ip, 6) & 0x3fff == 0 => {
            t.af = 4;
            t.proto = ip[9];
            p.ttl = ip[8].into();
            p.dscp = (ip[1] >> 2).into();
            p.length = read(ip, 2).into();
            t.src[0] = u32::from_ne_bytes(ip[12..16].try_into().ok()?);
            t.dst[0] = u32::from_ne_bytes(ip[16..20].try_into().ok()?);
            20
        }
        [0x86, 0xdd] if ip.len() >= 40 && ip[0] >> 4 == 6 => {
            t.af = 6;
            t.proto = ip[6];
            p.ttl = ip[7].into();
            p.dscp = (((ip[0] & 15) << 2) | (ip[1] >> 6)).into();
            p.length = 40 + u32::from(read(ip, 4));
            for i in 0..4 {
                t.src[i] = u32::from_ne_bytes(ip[8 + i * 4..12 + i * 4].try_into().ok()?);
                t.dst[i] = u32::from_ne_bytes(ip[24 + i * 4..28 + i * 4].try_into().ok()?);
            }
            40
        }
        _ => return None,
    };
    let addr = t.dst[0].to_be();
    if p.ttl <= 1
        || (t.af == 4 && (addr >= 0xe0000000 || addr == 0 || addr >> 24 == 127))
        || (t.af == 6 && (addr >> 24 == 255 || addr >> 22 == 1018))
    {
        return None;
    }
    let l4 = ip.get(offset..p.length as usize)?;
    match t.proto {
        6 if l4.len() >= 20 => {
            p.port_len = u32::from(l4[12] >> 4) * 4;
            if p.port_len < 20 || p.port_len as usize > l4.len() {
                return None;
            }
            p.flags = u32::from(l4[13] & 23);
        }
        17 if l4.len() >= 8
            && (8..=l4.len()).contains(&usize::from(read(l4, 4)))
            && (t.af == 4 || read(l4, 6) != 0) =>
        {
            p.port_len = 8
        }
        1 | 58 if l4.len() >= 8 && l4[1] == 0 => {
            p.kind = l4[0].into();
            match (t.af, l4[0]) {
                (4, 8) | (6, 128) => {
                    p.echo = 1;
                    t.sport = read(l4, 4);
                }
                (4, 0) | (6, 129) => {
                    p.echo = 2;
                    t.dport = read(l4, 4);
                }
                _ => return None,
            }
        }
        33 | 136 | 132 if l4.len() >= 8 => p.port_len = 8,
        47 | 50 | 51 => {}
        _ => return None,
    }
    if super::ports(t.proto) {
        t.sport = read(l4, 0);
        t.dport = read(l4, 2);
    }
    p.l2 = 14;
    p.l4 = (14 + offset) as u32;
    p.key = t;
    Some(p)
}

// A DHCP server may unicast an offer to yiaddr before Linux owns that
// address. Recognize only BOOTREPLY to this Ethernet client. The DHCP
// client still validates its transaction ID and the rest of the message.
pub(super) fn lease_reply(p: &Packet, frame: &[u8]) -> bool {
    let t = p.key;
    if (t.af, t.proto, t.sport, t.dport) != (4, 17, 67, 68) {
        return false;
    }
    let Some(udp) = frame.get(p.l4 as usize..) else {
        return false;
    };
    if udp.len() < 248 || read(udp, 4) < 248 || frame.len() < 6 {
        return false;
    }
    let b = &udp[8..];
    b[..3] == [2, 1, 6]
        && b[16..20] == t.dst[0].to_ne_bytes()
        && b[28..34] == frame[..6]
        && b[236..240] == [99, 130, 83, 99]
}

// RFC 1624, including unaligned TCP options and IPv4 UDP's disabled checksum.
fn change(b: &mut [u8], off: usize, value: u16, check: usize, udp: bool) {
    let old = read(b, off);
    if old == value {
        return;
    }
    let sum = read(b, check);
    if !udp || sum != 0 {
        let (a, v) = if (off ^ check) & 1 == 1 {
            (old.swap_bytes(), value.swap_bytes())
        } else {
            (old, value)
        };
        let mut acc = u32::from(!sum) + u32::from(!a) + u32::from(v);
        while acc > 65535 {
            acc = (acc & 65535) + (acc >> 16);
        }
        let mut new = !(acc as u16);
        if udp && new == 0 {
            new = 65535
        }
        b[check..check + 2].copy_from_slice(&new.to_be_bytes());
    }
    b[off..off + 2].copy_from_slice(&value.to_be_bytes());
}
pub(super) fn rewrite(b: &mut [u8], p: &Packet, input: &Port, out: &Port, mac: [u8; 6]) {
    b[..6].copy_from_slice(&mac);
    b[6..12].copy_from_slice(&out.mac[..6]);
    let v6 = p.key.af == 6;
    let udp = p.key.proto == 17;
    let l = p.l4 as usize;
    let checksum = match p.key.proto {
        6 => Some(16),
        17 | 33 | 136 => Some(6),
        1 | 58 => Some(2),
        _ => None,
    };
    let check = l + checksum.unwrap_or_default();
    if v6 {
        b[21] -= 1
    } else {
        change(b, 22, read(b, 22) - 256, 24, false);
    }
    if p.flow.nat != 0 {
        let reverse = p.reply != 0;
        let n = if v6 { 16 } else { 4 };
        let base = 14 + if v6 { 8 } else { 12 } + if reverse { n } else { 0 };
        for i in (0..n).step_by(2) {
            let off = base + i;
            let bytes = p.flow.xip[i / 4].to_ne_bytes();
            let target = read(&bytes, i % 4);
            let orig = read(b, off);
            if checksum.is_some() && (v6 || p.echo == 0) {
                change(b, off, target, check, udp);
            } else {
                b[off..off + 2].copy_from_slice(&target.to_be_bytes());
            }
            if !v6 {
                b[off..off + 2].copy_from_slice(&orig.to_be_bytes());
                change(b, off, target, 24, false);
            }
        }
        if checksum.is_some() {
            change(
                b,
                l + if p.echo != 0 {
                    4
                } else if reverse {
                    2
                } else {
                    0
                },
                p.flow.xport as u16,
                check,
                udp,
            );
        }
    }
    if p.flags & 2 == 0 || p.cfg.clamp == 0 {
        return;
    }
    let max = if v6 { p.cfg.max6 } else { p.cfg.max4 };
    let limit = if v6 {
        decision::combine_limits(input.adjust6, out.adjust6)
    } else {
        decision::combine_limits(input.adjust4, out.adjust4)
    };
    let cap = input.mtu.min(out.mtu).min(max);
    let mut i = l + 20;
    let end = l + p.port_len as usize;
    while i + 1 < end {
        if b[i] == 0 {
            break;
        }
        if b[i] == 1 {
            i += 1;
            continue;
        }
        let n = b[i + 1] as usize;
        if n < 2 || i + n > end {
            break;
        }
        if b[i] == 2 {
            if n == 4 {
                let val =
                    decision::limit_mss(decision::clamp_mss(read(b, i + 2).into(), cap, v6), limit);
                change(b, i + 2, val as u16, check, false);
            }
            break;
        }
        i += n;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lease_before_address_assignment() {
        let mut f = [0; 282];
        f[0] = 2;
        f[12] = 8;
        f[14] = 0x45;
        f[16..18].copy_from_slice(&268u16.to_be_bytes());
        f[22] = 64;
        f[23] = 17;
        f[30] = 10;
        f[34..40].copy_from_slice(&[0, 67, 0, 68, 0, 248]);
        f[42..45].copy_from_slice(&[2, 1, 6]);
        f[58] = 10;
        f[70] = 2;
        f[278..].copy_from_slice(&[99, 130, 83, 99]);
        let p = parse(&f).unwrap();
        assert!(lease_reply(&p, &f));
        for index in [35, 37, 39, 42, 43, 44, 58, 70, 278] {
            let mut bad = f;
            bad[index] ^= 1;
            assert!(!parse(&bad).is_some_and(|p| lease_reply(&p, &bad)));
        }
        for n in 0..f.len() {
            assert!(!lease_reply(&p, &f[..n]));
        }
    }
    fn csum(b: &[u8]) -> u16 {
        let mut s = b
            .chunks(2)
            .map(|x| u32::from(u16::from_be_bytes([x[0], x.get(1).copied().unwrap_or(0)])))
            .sum::<u32>();
        while s > 65535 {
            s = (s & 65535) + (s >> 16)
        }
        !(s as u16)
    }
    #[test]
    fn checksum_replacements() {
        for i in [2, 3, 4] {
            let mut b = [0, 0, 0xfe, 0xfe, 1, 2, 3, 4];
            let old = csum(&b);
            b[..2].copy_from_slice(&old.to_be_bytes());
            change(&mut b, i, 4000, 0, false);
            assert_eq!(csum(&b), 0);
        }
        let mut b = [0; 8];
        change(&mut b, 2, 9000, 0, true);
        assert_eq!(read(&b, 0), 0);
    }
    #[test]
    fn invalid_input_is_never_forwarded() {
        let mut f = [0; 42];
        f[12] = 8;
        f[14] = 0x45;
        f[17] = 28;
        f[22] = 2;
        f[23] = 17;
        f[30] = 10;
        f[39] = 8;
        for i in 0..f.len() {
            assert!(parse(&f[..i]).is_none());
        }
        assert!(parse(&f).is_some());
        f[20] = 0x20;
        assert!(parse(&f).is_none());
        f[20] = 0;
        f[22] = 1;
        assert!(parse(&f).is_none());
    }
}

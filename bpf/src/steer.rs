use super::*;
use aya_ebpf_bindings::bindings::{bpf_spin_lock, xdp_md};
#[repr(C)]
struct Settings {
    idle: u64,
    slots: u32,
    choices: u32,
    endpoints: u32,
    active: u32,
}
#[repr(C)]
struct Bucket {
    lock: bpf_spin_lock,
    cpu: u32,
    last: u64,
}
#[repr(C)]
struct Stats {
    fresh: u64,
    kept: u64,
    passed: u64,
    failed: u64,
}
map!(rf_settings, u32, Settings, 2, 1);
map!(rf_counts, u32, Stats, 6, 1);
map!(rf_choices, u32, u32, 2, 1);
#[repr(C)]
struct Cursor {
    lock: bpf_spin_lock,
    next: u32,
}
// Shard tickets by ingress, so alternating SYN/SYN-ACK packets don't
// consume alternating halves of the same CPU schedule. Colliding ports
// share a cursor only. The slot still owns the assignment.
map!(rf_cursor, u32, Cursor, 2, 64);
map!(rf_slots, u32, Bucket, 2, 1);
map!(rf_cpus, u32, u32, 16, 1);
const PASS: u32 = 2;
#[inline(always)]
fn mix(h: u32, x: u32) -> u32 {
    (h ^ x
        .wrapping_add(0x9e3779b9)
        .wrapping_add(h << 6)
        .wrapping_add(h >> 2))
    .wrapping_mul(0x85ebca6b)
}
#[inline(always)]
unsafe fn be(p: *const u8) -> u32 {
    ((*p as u32) << 8) | (*p.add(1) as u32)
}
#[inline(always)]
unsafe fn word(p: *const u8) -> u32 {
    be(p) << 16 | be(p.add(2))
}
#[inline(always)]
unsafe fn identify(ctx: *mut xdp_md, endpoints: bool) -> Option<u32> {
    let mut p = (*ctx).data as *const u8;
    let end = (*ctx).data_end as *const u8;
    if p.add(14) > end {
        return None;
    }
    let mut h = (*ctx).ingress_ifindex;
    let mut kind = be(p.add(12));
    p = p.add(14);
    for _ in 0..2 {
        if matches!(kind, 0x8100 | 0x88a8) {
            if p.add(4) > end {
                return None;
            }
            h = mix(h, be(p) & 4095);
            kind = be(p.add(2));
            p = p.add(4);
        }
    }
    h = mix(h, kind);
    let proto;
    match kind {
        0x0800 => {
            if p.add(20) > end || *p >> 4 != 4 || (*p & 15) < 5 {
                return None;
            }
            h = mix(mix(h, word(p.add(12))), word(p.add(16)));
            proto = *p.add(9);
            if !endpoints && (be(p.add(6)) & 0x3fff) != 0 {
                return None;
            }
            p = p.add(((*p & 15) * 4) as usize);
        }
        0x86dd => {
            if p.add(40) > end || *p >> 4 != 6 {
                return None;
            }
            for i in 0..8 {
                h = mix(h, word(p.add(8 + 4 * i)))
            }
            proto = *p.add(6);
            p = p.add(40);
        }
        _ => return None,
    }
    if !endpoints {
        if !matches!(proto, 6 | 17) || p.add(4) > end {
            return None;
        }
        h = mix(mix(h, proto as u32), word(p))
    }
    h = (h ^ (h >> 16)).wrapping_mul(0x7feb352d);
    Some(h ^ (h >> 15))
}

#[no_mangle]
#[link_section = "xdp"]
pub unsafe extern "C" fn router_route(ctx: *mut xdp_md) -> u32 {
    let Some(c) = rf_settings.get(&0).as_ref() else {
        return PASS;
    };
    let Some(s) = rf_counts.get(&0).as_mut() else {
        return PASS;
    };
    if c.active == 0 || c.slots == 0 || c.choices == 0 {
        return PASS;
    }
    let Some(id) = identify(ctx, c.endpoints != 0) else {
        s.passed += 1;
        return PASS;
    };
    let bucket = rf_slots.get(&(id % c.slots));
    if bucket.is_null() {
        s.passed += 1;
        return PASS;
    }
    let idle = c.idle;
    let now = if idle == 0 { 1 } else { bpf_ktime_get_ns() };
    let choices = c.choices;
    let lock = &raw mut (*bucket).lock;
    bpf_spin_lock(lock);
    let mut last = (*bucket).last;
    let mut fresh = false;
    if decision::reassign(last, now, idle) {
        // Helpers are forbidden under a BPF spin lock. Another CPU may
        // have refreshed the bucket before we reacquire it.
        bpf_spin_unlock(lock);
        let cursor = rf_cursor.get(&((*ctx).ingress_ifindex & 63));
        if cursor.is_null() {
            s.passed += 1;
            return PASS;
        }
        // Never nest locks. A racing first packet may consume an extra
        // ticket, but only the winner can publish the slot's destination.
        let gate = &raw mut (*cursor).lock;
        bpf_spin_lock(gate);
        let ticket = (*cursor).next;
        (*cursor).next = if ticket + 1 < choices { ticket + 1 } else { 0 };
        bpf_spin_unlock(gate);
        let selected = rf_choices.get(&ticket);
        if selected.is_null() {
            s.passed += 1;
            return PASS;
        }
        let choice = *selected;
        bpf_spin_lock(lock);
        last = (*bucket).last;
        fresh = decision::reassign(last, now, idle);
        if fresh {
            (*bucket).cpu = choice
        }
    }
    // With expiry disabled the first timestamp is the occupancy marker.
    // Do not dirty the bucket again for every packet of the same flow.
    if now > last && (last == 0 || idle != 0) {
        (*bucket).last = now
    }
    let dst = (*bucket).cpu;
    bpf_spin_unlock(lock);
    if fresh {
        s.fresh += 1
    } else {
        s.kept += 1
    }
    let action = bpf_redirect_map(
        (&raw const rf_cpus).cast_mut().cast(),
        dst as u64,
        PASS as u64,
    ) as u32;
    if action != 4 {
        s.failed += 1
    }
    action
}

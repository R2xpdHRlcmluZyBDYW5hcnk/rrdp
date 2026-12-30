//! Both builds use the exact same executable function bodies. The stable
//! Rust macro drops only the contracts and the result binding.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(not(verus_keep_ghost))]
macro_rules! verus {
    ($(pub fn $name:ident($($x:ident: $t:ty),*) -> ($result:ident: $ty:ty)
       ensures $condition:expr, $body:block)*) => {
        $(pub fn $name($($x:$t),*) -> $ty $body)*
    };
}

verus! {
    pub fn path_id(id: u32) -> (ok: bool)
        ensures ok == (1 <= id && id <= 62),
    {
        id > 0 && id < 63
    }

    pub fn stamp(reply: bool) -> (flag: u32)
        ensures (reply && flag == 128) || (!reply && flag == 64),
    {
        if reply { 128 } else { 64 }
    }

    pub fn allowed(online: bool, effective: bool, auto: bool, requested: bool) -> (out: bool)
        ensures out == (online && effective && (auto || requested)),
    {
        online && effective && (auto || requested)
    }

    pub fn eligible(load: u32, floor: u32, slack: u32) -> (out: bool)
        ensures out == (load as int <= floor as int + 100 * slack as int),
    {
        (load as u64) <= (floor as u64) + 100 * (slack as u64)
    }

    pub fn free(cpu: u32, src: u32, occupied: bool, member: bool) -> (out: bool)
        ensures out == (cpu != src && !occupied && member),
    {
        member && cpu != src && !occupied
    }

    pub fn improves(source: u32, target: u32, busy: u32, gap: u32) -> (out: bool)
        ensures out == (gap > 0 && source as int >= 100 * busy as int
            && source as int >= target as int + 100 * gap as int && source > target),
    {
        gap > 0 && (source as u64) >= 100 * (busy as u64)
            && (source as u64) >= (target as u64) + 100 * (gap as u64)
    }

    pub fn ready(up: bool, active: bool, cooling: bool, count: u32, need: u32) -> (out: bool)
        ensures out == (up && active && !cooling && count >= need),
    {
        up && active && !cooling && count >= need
    }
}

// Model of the C critical section under a single slot lock. This is not a
// proof about NIC ordering, a compiler, or the Linux CPUMAP implementation.
#[cfg(verus_keep_ghost)]
verus! {
    pub fn slot(old: u32, last: u64, candidate: u32, now: u64, idle: u64)
        -> (s: (u32,u64))
        requires now > 0,
        ensures
            s.1 >= last && s.1 >= now && s.1 > 0,
            s.0 == old || s.0 == candidate,
            last == 0 ==> s.0 == candidate,
            last != 0 && (idle == 0 || now < last + idle) ==> s.0 == old,
            last != 0 && idle != 0 && now >= last + idle ==> s.0 == candidate,
    {
        let change = last == 0 || (idle != 0 && now > last && now - last >= idle);
        (if change { candidate } else { old }, if now > last { now } else { last })
    }

    pub fn two_writers(first: u32, second: u32, t1: u64, t2: u64) -> (cpu: u32)
        requires t1 > 0, t2 > 0,
        ensures cpu == first,
    {
        let a = slot(0, 0, first, t1, 0);
        let b = slot(a.0, a.1, second, t2, 0);
        b.0
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    // The reserved byte starts clean. Only a successful hook may stamp its direction.
    pub fn admission(id: u32, original: bool, reply: bool) -> (byte: u32)
        requires 1 <= id <= 62,
        ensures
            byte <= 254,
            byte >= 192 <==> original && reply,
            byte % 64 == id,
    {
        let a = if original { stamp(false) } else { 0 };
        let b = if reply { stamp(true) } else { 0 };
        id + a + b
    }
}

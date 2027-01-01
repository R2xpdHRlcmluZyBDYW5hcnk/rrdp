//! Both builds use the exact same executable function bodies. The stable
//! Rust macro drops only the contracts and the result binding.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(not(verus_keep_ghost))]
macro_rules! verus {
    ($($(#[verifier::nonlinear])? pub fn $name:ident($($x:ident: $t:ty),*) -> ($result:ident: $ty:ty)
       ensures $condition:expr, $body:block)*) => {
        $(pub fn $name($($x:$t),*) -> $ty $body)*
    };
}

#[cfg(any(feature = "dpdk", verus_keep_ghost))]
verus! {
    pub fn peer(side:usize) -> (out:usize)
        ensures out <= 1 && (side > 1 || (out != side && out as int + side as int == 1)),
    {
        if side == 0 {1} else {0}
    }

    pub fn idle_rounds(previous:u32,work:bool) -> (out:u32)
        ensures out <= 32 && (out == 0) == work
            && (out == 32) == (!work && previous >= 31)
            && (work || previous >= 32 || out as int == previous as int + 1),
    {
        if work {0} else if previous >= 31 {32} else {previous + 1}
    }

    // Each productive round adds 250 us, elapsed time drains the balance.
    // Sustained activity above 4,000 productive rounds/s earns extra polls.
    pub fn poll_credit(previous:u64,gap:u64) -> (out:u64)
        ensures out >= 250_000 && out <= 2_000_000
            && (gap < previous || out == 250_000)
            && ((out >= 1_000_000) == (previous as int >= gap as int + 750_000))
            && (previous <= gap || previous as int >= gap as int + 1_750_000
                || out as int == previous as int - gap as int + 250_000)
            && ((out == 2_000_000) == (previous as int >= gap as int + 1_750_000)),
    {
        if gap >= previous {250_000}
        else if previous - gap >= 1_750_000 {2_000_000}
        else {previous - gap + 250_000}
    }
}

verus! {
    #[verifier::nonlinear]
    pub fn rps_spare(capacity:u32,busy:u32) -> (score:u64)
        ensures score == (capacity as int) * (10000 - (if busy > 10000 {10000int} else {busy as int})),
    {
        let idle = 10000u32.saturating_sub(busy);
        (capacity as u64) * (idle as u64)
    }

    // Only leaves of mq may receive a flow scheduler.
    pub fn queue_target(mq:bool,root:bool,child:bool,plain:bool,changed:bool) -> (ok:bool)
        ensures ok == (plain && changed && ((!mq && root && !child) || (mq && !root && child))),
    {
        plain && changed && root != child && child == mq
    }

    pub fn restore_queue(same_device:bool,same_slot:bool,owned:bool) -> (ok:bool)
        ensures ok == (same_device && same_slot && owned),
    {
        same_device && same_slot && owned
    }

    pub fn rps_ready(repeated:bool,changed:bool,cooling:bool,subset:bool,nonempty:bool,quiet:bool) -> (ok:bool)
        ensures ok == (repeated && changed && !cooling && subset && nonempty && quiet),
    {
        repeated && changed && !cooling && subset && nonempty && quiet
    }

    pub fn rps_owned(matches_live:bool,staged:bool,matches_next:bool) -> (ok:bool)
        ensures ok == (matches_live || (staged && matches_next)),
    {
        matches_live || (staged && matches_next)
    }

    pub fn rps_add(word:u32,cpu:u32) -> (out:u32)
        ensures out == (word | (1u32 << (cpu % 32))),
    {
        word | (1u32 << (cpu % 32))
    }

    pub fn restore_rps(same_device:bool,owned:bool,changed:bool) -> (ok:bool)
        ensures ok == (same_device && owned && changed),
    {
        same_device && owned && changed
    }

    pub fn rescan(listening:bool,retry:bool,age_ms:u64) -> (due:bool)
        ensures due == (!listening || retry || age_ms >= 30000),
    {
        !listening || retry || age_ms >= 30000
    }

    // The two banks each have an independent budget. Avoid a wrapping sum.
    pub fn fits_bank(base:u64,geo:u64,limit:u64) -> (ok:bool)
        ensures ok == (base as int + geo as int <= limit as int),
    {
        base <= limit && geo <= limit - base
    }

    pub fn inactive_bank(live:u32) -> (other:u32)
        ensures other <= 1 && other != live &&
            (live > 1 || other as int + live as int == 1),
    {
        if live == 0 {1} else {0}
    }

    pub fn commit_bank(live:u32,prepared:u32,persisted:bool) -> (selected:u32)
        ensures (selected == live || (persisted && selected == prepared && prepared <= 1))
            && (persisted || selected == live)
            && ((selected != live) == (persisted && prepared != live && prepared <= 1)),
    {
        if persisted && prepared <= 1 {prepared} else {live}
    }

    pub fn path_id(id: u32) -> (ok: bool)
        ensures ok == (1 <= id && id <= 62),
    {
        id > 0 && id < 63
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

// Model of the XDP critical section under a single slot lock. This is not a
// proof about NIC ordering, a compiler, or the Linux CPUMAP implementation.
#[cfg(verus_keep_ghost)]
verus! {
    // External I/O is modeled by its success results. A failed map update
    // preserves the previous selector. Prepare writes only the other bank.
    pub fn geo_transaction(live:u32,base:u64,geo:u64,limit:u64,
        valid:bool,staged:bool,stored:bool,selector_ok:bool) -> (out:u32)
        requires live <= 1,
        ensures out <= 1,
            (out != live) == (valid && staged && stored && selector_ok
                && base as int + geo as int <= limit as int),
            out == live || out as int + live as int == 1,
    {
        if !valid || !fits_bank(base,geo,limit) || !staged { return live; }
        let next=inactive_bank(live);
        let selected=commit_bank(live,next,stored);
        if selector_ok {selected} else {live}
    }

    // Model a single in-flight probe on a fresh ordered channel. The
    // sender produces a status only after sendmsg. A cancelled channel
    // is discarded before another request. External I/O is assumed to
    // preserve records, and route cleanup itself is assumed to succeed.
    pub fn probe_lifetime(finished:bool, sent:bool, errno:i32,
                          delivered:bool, cancelled:bool) -> (s:(bool,bool,bool))
        ensures
            s.0 == (!cancelled && !(finished && delivered)),
            s.1 == (!cancelled && finished && delivered && sent),
            s.2 == !cancelled,
            !finished && !cancelled ==> s.0 && !s.1,
            cancelled ==> !s.0 && !s.1 && !s.2,
            s.1 ==> !s.0,
    {
        // (route retained, success reported, socket reusable)
        if cancelled { return (false,false,false); }
        if !finished || !delivered { return (true,false,true); }
        let status=send_status(sent,errno);
        (false,status == 0,true)
    }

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

// TCP low flag bits as encoded in the wire header. 0 rejects an event.
// States 1..5 mean SYN sent, SYN acknowledged, open, closing, reset.
verus! {
    pub fn transition(state:u32, reply:bool, syn:bool, ack:bool, fin:bool, rst:bool) -> (next:u32)
        ensures next <= 5
          && ((state != 0 || next == 0) || (!reply && syn && !ack && !fin && !rst && next == 1))
          && (state != 0 || !reply || next == 0)
          && (state != 1 || next != 2 || (reply && syn && ack && !fin && !rst))
          && (next != 3 || state == 3 || (state == 2 && !reply && ack && !syn && !fin && !rst))
          && (!(syn && (fin || rst)) || next == 0)
          && (state != 3 || !ack || syn || fin || rst || next == 3)
          && (state < 5 || next == 0)
          && (state != 4 || next == 0 || next >= 4),
    {
        if state >= 5 || (syn && (fin || rst)) || (fin && rst) { 0 }
        else if state == 0 { if !reply && syn && !ack { 1 } else { 0 } }
        else if rst { if state >= 3 || ack { 5 } else { 0 } }
        else if syn {
            if state <= 2 && reply && ack { 2 }
            else if state <= 2 && !reply && !ack { state }
            else if state == 3 && reply && ack { 3 }
            else { 0 }
        }
        else if !ack || state == 1 || (state == 2 && reply) { 0 }
        else if fin || state == 4 { 4 }
        else { 3 }
    }

    pub fn permit(reverse:bool, live:bool, matched:bool, allow:bool) -> (ok:bool)
        ensures (ok == (if reverse { live } else { matched && allow }))
            && (!reverse || !ok || live),
    {
        if reverse { live } else { matched && allow }
    }
}

verus! {
    // v1 is the original asynchronous protocol. Only v2 probe sockets
    // may receive a completion record after the underlying sendmsg.
    pub fn relay_version(version:u8,role:u8) -> (valid:bool)
        ensures valid == (version == 1 || (version == 2 && role == 6)),
    {
        version == 1 || (version == 2 && role == 6)
    }
    pub fn send_status(sent:bool,errno:i32) -> (status:i32)
        ensures (status == 0) == sent && status >= 0 &&
                (sent || errno <= 0 || status == errno),
    {
        if sent { 0 } else if errno > 0 { errno } else { 5 } // EIO
    }
    pub fn control_role(kind:u32, v4:bool, v6:bool, upstream:bool) -> (ok:bool)
        ensures ok == ((v4 && (kind == 1 || (kind == 2 && upstream)))
                     || (v6 && 3 <= kind && kind <= 6)),
    {
        if kind <= 2 { v4 && (kind == 1 || (kind == 2 && upstream)) }
        else { v6 && kind <= 6 }
    }
}

// Values used in the eBPF decision tables. The packet parser supplies
// address family, validated wire identity, direction and monotonic time.
verus! {
    pub fn stream_timeout(replied:bool, past_threshold:bool, short:u32, long:u32) -> (seconds:u32)
        ensures seconds == (if replied && past_threshold {long} else {short}),
    {
        if !replied || !past_threshold {short} else {long}
    }

    pub fn echo_valid(strict:bool, response:bool, reverse:bool, live:bool) -> (ok:bool)
        ensures ok == (!strict || (response == reverse && (!response || live))),
    {
        !strict || (if response {reverse && live} else {!reverse})
    }

    pub fn rpf(mode:u32, route:bool, symmetric:bool) -> (ok:bool)
        ensures ok == (mode == 0 || (route && (mode == 1 || (mode == 2 && symmetric)))),
    {
        mode == 0 || (mode == 1 && route) || (mode == 2 && route && symmetric)
    }
}

//! Shared executable decisions. Contracts are erased for BPF compilation.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(not(verus_keep_ghost))]
macro_rules! verus {
    ($(pub fn $name:ident($($x:ident: $t:ty),*) -> ($result:ident: $ty:ty)
       ensures $condition:expr, $body:block)*) => {
        $(#[inline(always)] pub fn $name($($x:$t),*) -> $ty $body)*
    };
}

#[cfg(any(not(target_arch = "bpf"), feature = "fast", verus_keep_ghost))]
verus! {
    pub fn reply_live(same_generation:bool,same_port:bool,same_address:bool,same_zone:bool,expired:bool) -> (live:bool)
        ensures live == (same_generation && same_port && same_address && same_zone && !expired),
    {
        if expired {false} else {same_generation && same_zone && same_port && same_address}
    }

    pub fn established_ack(state:u32,flags:u32) -> (hit:bool)
        ensures hit == (state == 3 && flags == 16),
    {
        state == 3 && flags == 16
    }

    pub fn check_source(local:bool,mode:u32) -> (check:bool)
        ensures check == (!local && mode != 0),
    {
        !local && mode != 0
    }
    pub fn needs_policy(resolved:bool,reply:bool,tun:bool,fixed:bool,layers:u32) -> (need:bool)
        ensures need == (!resolved && !reply && !tun && !fixed && layers != 0),
    {
        !resolved && !reply && !tun && !fixed && layers != 0
    }
    pub fn reuse_main(reply:bool,same_destination:bool) -> (reuse:bool)
        ensures reuse == (reply && same_destination),
    {
        reply && same_destination
    }

    pub fn output(action:u32,local:bool,original:u32,known:bool,route:u32) -> (id:u32)
        ensures (action == 64 || id == action)
            && (action != 64 || !local || id == original)
            && (action != 64 || local || !known || id == route)
            && (action != 64 || local || known || id > 62),
    {
        if action != 64 {action}
        else if local {original}
        else if known {route}
        else {65}
    }

    pub fn access(matched:bool,allow:bool,default_allow:bool) -> (ok:bool)
        ensures ok == (if matched {allow} else {default_allow})
            && (matched || !default_allow || ok),
    {
        if matched {allow} else {default_allow}
    }

    pub fn egress(selected:u32,index:u32,down:bool) -> (out:u32)
        ensures ((out <= 62) == (selected <= 62 && index != 0 && !down))
            && (out == selected || out == 65)
            && ((index != 0 && !down && selected <= 62) || out == 65),
    {
        if index == 0 || down || selected > 62 {65} else {selected}
    }

    pub fn identities(origin:u32,expected_origin:u32,exit:u32,expected_exit:u32) -> (ok:bool)
        ensures ok == (origin == expected_origin && origin != 0 && exit == expected_exit && exit != 0),
    {
        origin != 0 && exit != 0 && origin == expected_origin && exit == expected_exit
    }
    pub fn learn_pmtu(host_match:bool,local:bool) -> (ok:bool)
        ensures ok == (host_match && local),
    {
        host_match && local
    }

    pub fn path_cap(link:u32,learned:u32,fresh:bool,transit:bool) -> (n:u32)
        ensures n <= link && ((fresh && !transit) || n == link)
            && (!fresh || transit || (n <= learned && (n == learned || n == link))),
    {
        if fresh && !transit && learned < link {learned} else {link}
    }

    pub fn combine_limits(a:u32,b:u32) -> (n:u32)
        ensures (n == a || n == b) && (a == 0 || n <= a)
            && (b == 0 || n <= b) && ((n == 0) == (a == 0 && b == 0)),
    {
        if a == 0 || (b != 0 && b < a) {b} else {a}
    }

    pub fn limit_mss(current:u32,limit:u32) -> (n:u32)
        ensures n <= current && (limit == 0 || n <= limit)
            && (limit != 0 || n == current)
            && (limit == 0 || n == limit || n == current),
    {
        if limit != 0 && limit < current {limit} else {current}
    }

    pub fn host_mss(local_limit:u32,transit:bool,ingress:bool) -> (n:u32)
        ensures n == (if transit || ingress {0u32} else {local_limit}),
    {
        if transit || ingress {0} else {local_limit}
    }

    pub fn clamp_mss(peer:u32,mtu:u32,v6:bool) -> (n:u32)
        ensures n <= peer && (mtu <= (if v6 {60u32} else {40u32}) || (
            n as int + (if v6 {60u32} else {40u32}) <= mtu as int
            && (n == peer || n as int + (if v6 {60u32} else {40u32}) == mtu as int)
            && (peer == 0 || n > 0))),
    {
        let headers:u32 = if v6 {60u32} else {40u32};
        if mtu <= headers || peer <= mtu - headers {peer} else {mtu - headers}
    }

    pub fn ptb_valid(reported:u32,quoted:u32,ceiling:u32,v6:bool) -> (ok:bool)
        ensures ok == (reported >= (if v6 {1280u32} else {68u32})
            && reported < quoted && reported < ceiling),
    {
        reported >= (if v6 {1280u32} else {68u32}) && reported < quoted && reported < ceiling
    }

}

#[cfg(any(feature = "router", verus_keep_ghost))]
verus! {
    pub fn reassign(last:u64,now:u64,idle:u64) -> (fresh:bool)
        ensures fresh == (last == 0 || (idle != 0 && now as int >= last as int + idle as int)),
    {
        last == 0 || (idle != 0 && now > last && now - last >= idle)
    }
}

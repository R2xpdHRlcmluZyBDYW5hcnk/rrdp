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

#[cfg(any(feature = "fast", verus_keep_ghost))]
verus! {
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

    pub fn identities(origin:u32,expected_origin:u32,exit:u32,expected_exit:u32) -> (ok:bool)
        ensures ok == (origin == expected_origin && origin != 0 && exit == expected_exit && exit != 0),
    {
        origin != 0 && exit != 0 && origin == expected_origin && exit == expected_exit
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

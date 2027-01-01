// SPDX-License-Identifier: MIT OR GPL-2.0-only
#![no_std]
#![cfg_attr(any(feature = "fast", feature = "observe"), feature(core_intrinsics))]
#![allow(internal_features)]
use aya_ebpf_bindings::helpers::*;
use core::ptr::null;

#[no_mangle]
#[link_section = "license"]
pub static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

// libbpf's BTF map schema encodes integer metadata in array lengths.
// Only the kernel owns the map contents. No Rust allocation or raw slice
// ever outlives the current BPF invocation.
#[repr(C)]
struct Map<K, V, const T: usize, const N: usize, const FLAGS: usize> {
    r#type: *const [u32; T],
    max_entries: *const [u32; N],
    map_flags: *const [u32; FLAGS],
    key: *const K,
    value: *const V,
}
unsafe impl<K, V, const T: usize, const N: usize, const F: usize> Sync for Map<K, V, T, N, F> {}
impl<K, V, const T: usize, const N: usize, const F: usize> Map<K, V, T, N, F> {
    const fn new() -> Self {
        Self {
            r#type: null(),
            max_entries: null(),
            map_flags: null(),
            key: null(),
            value: null(),
        }
    }
    #[inline(always)]
    unsafe fn get(&self, key: &K) -> *mut V {
        bpf_map_lookup_elem(
            core::ptr::from_ref(self).cast_mut().cast(),
            core::ptr::from_ref(key).cast(),
        )
        .cast()
    }
    #[cfg(feature = "fast")]
    #[inline(always)]
    unsafe fn put(&self, key: &K, v: &V, mode: u64) -> bool {
        bpf_map_update_elem(
            core::ptr::from_ref(self).cast_mut().cast(),
            core::ptr::from_ref(key).cast(),
            core::ptr::from_ref(v).cast(),
            mode,
        ) == 0
    }
    #[cfg(feature = "fast")]
    #[inline(always)]
    unsafe fn delete(&self, key: &K) {
        bpf_map_delete_elem(
            core::ptr::from_ref(self).cast_mut().cast(),
            core::ptr::from_ref(key).cast(),
        );
    }
}
macro_rules! map {
    ($name:ident,$k:ty,$v:ty,$t:literal,$n:literal,$f:literal) => {
        #[no_mangle]
        #[link_section = ".maps"]
        static $name: Map<$k, $v, $t, $n, $f> = Map::new();
    };
    ($name:ident,$k:ty,$v:ty,$t:literal,$n:literal) => {
        map!($name, $k, $v, $t, $n, 0);
    };
}
#[cfg(any(feature = "router", feature = "fast"))]
mod decision;
#[cfg(feature = "observe")]
mod observe;
#[cfg(feature = "fast")]
mod route;
#[cfg(feature = "router")]
mod steer;
#[cfg(feature = "tcp")]
mod tcp;
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop()
    }
}

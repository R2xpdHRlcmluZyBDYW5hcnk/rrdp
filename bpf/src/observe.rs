//! Test-only TCX counter for the CPU affinity integration test.
use super::*;
use aya_ebpf_bindings::bindings::__sk_buff;

map!(seen, u32, u64, 2, 1024);

#[no_mangle]
#[link_section = "tcx/ingress"]
pub unsafe extern "C" fn observe(s: *mut __sk_buff) -> i32 {
    let p = (*s).data as usize as *const u8;
    let end = (*s).data_end as usize as *const u8;
    if p.add(42) <= end
        && *p.add(12) == 8
        && *p.add(13) == 0
        && *p.add(23) == 17
        && u16::from_be_bytes([*p.add(36), *p.add(37)]) == 5678
    {
        let slot = seen.get(&bpf_get_smp_processor_id());
        if !slot.is_null() {
            core::intrinsics::atomic_xadd::<u64, u64, { core::intrinsics::AtomicOrdering::SeqCst }>(
                slot, 1,
            );
        }
    }
    -1
}

//! Apply the policy once to each newly established local TCP socket.
use super::*;
use aya_ebpf_bindings::bindings::{
    bpf_sock_ops, BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB, BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB,
};

map!(rr_netns, u32, u64, 2, 1);
map!(rr_cc_errors, u32, u64, 6, 1);

#[no_mangle]
#[link_section = "sockops"]
pub unsafe extern "C" fn rr_congestion(ctx: *mut bpf_sock_ops) -> u32 {
    if !matches!(
        (*ctx).op,
        BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB | BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB
    ) {
        return 1;
    }
    let Some(cookie) = rr_netns.get(&0).as_ref() else {
        return 1;
    };
    if *cookie != 0 && *cookie == bpf_get_netns_cookie(ctx.cast()) {
        let mut name = *b"bbr\0";
        // SOL_TCP, TCP_CONGESTION. Never reject a connection on error.
        if bpf_setsockopt(ctx.cast(), 6, 13, name.as_mut_ptr().cast(), 4) != 0 {
            if let Some(errors) = rr_cc_errors.get(&0).as_mut() {
                *errors += 1;
            }
        }
    }
    1
}

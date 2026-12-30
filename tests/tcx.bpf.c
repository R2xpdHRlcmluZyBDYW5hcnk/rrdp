// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
struct { __uint(type,BPF_MAP_TYPE_ARRAY); __uint(max_entries,1024);
         __type(key,__u32); __type(value,__u64); } seen SEC(".maps");

SEC("tcx/ingress")
int observe(struct __sk_buff *skb)
{
    const unsigned char *p = (void *)(long)skb->data;
    const unsigned char *end = (void *)(long)skb->data_end;
    if (p + 42 <= end && p[12] == 8 && p[13] == 0 && p[23] == 17 &&
        p[36] == (5678 >> 8) && p[37] == (5678 & 255)) {
        __u32 key = 0;
        key = bpf_get_smp_processor_id();
        __u64 *v = bpf_map_lookup_elem(&seen, &key);
        if (v)
            __sync_fetch_and_add(v, 1);
    }
    return -1;
}
char LICENSE[] SEC("license") = "GPL";

// SPDX-License-Identifier: MIT OR GPL-2.0-only
// No packet edits, TC hooks, pins or device redirects. All CPUMAP entries
// live for the entire attachment. The only writer of a slot is this program.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct settings {
    __u64 idle_ns;
    __u32 slots, choices, endpoints, active;
};
struct bucket {
    struct bpf_spin_lock lock;
    __u32 cpu;
    __u64 last;
};
struct counts { __u64 fresh, kept, passed, redirect_failed; };

#define ARRAY_MAP(name, val, kind)                         \
struct { __uint(type, kind); __type(key, __u32);           \
         __type(value, val); __uint(max_entries, 1);        \
} name SEC(".maps")

// Initial singleton dimensions for variable arrays are replaced before load.
ARRAY_MAP(rf_settings, struct settings, BPF_MAP_TYPE_ARRAY);
ARRAY_MAP(rf_counts, struct counts, BPF_MAP_TYPE_PERCPU_ARRAY);
ARRAY_MAP(rf_choices, __u32, BPF_MAP_TYPE_ARRAY);
ARRAY_MAP(rf_slots, struct bucket, BPF_MAP_TYPE_ARRAY);
ARRAY_MAP(rf_cpus, __u32, BPF_MAP_TYPE_CPUMAP);

static __always_inline __u32 mix(__u32 h, __u32 x)
{
    // Non-cryptographic hash combiner for distributing flows over fixed slots.
    h ^= x + 0x9e3779b9U + (h << 6) + (h >> 2);
    return h * 0x85ebca6bU;
}

static __always_inline __u32 be16(const __u8 *p)
{
    return ((__u32)p[0] << 8) | p[1];
}

static __always_inline __u32 word(const __u8 *p)
{
    return (be16(p) << 16) | be16(p + 2);
}

static __always_inline int classify(struct xdp_md *ctx, __u32 endpoints, __u32 *hash)
{
    const __u8 *p = (void *)(long)ctx->data;
    const __u8 *end = (void *)(long)ctx->data_end;
    if (p + ETH_HLEN > end)
        return 0;
    __u32 type = be16(p + 12);
    __u32 h = ctx->ingress_ifindex;
    p += ETH_HLEN;
#pragma unroll
    for (int i = 0; i < 2; i++) {
        if (type == ETH_P_8021Q || type == ETH_P_8021AD) {
            if (p + 4 > end)
                return 0;
            h = mix(h, be16(p) & 0xfff);
            type = be16(p + 2);
            p += 4;
        }
    }
    h = mix(h, type);
    __u32 proto;
    if (type == ETH_P_IP) {
        if (p + 20 > end || (p[0] >> 4) != 4 || (p[0] & 15) < 5)
            return 0;
        h = mix(mix(h, word(p + 12)), word(p + 16));
        proto = p[9];
        if (!endpoints && (be16(p + 6) & 0x3fff))
            return 0;
        p += (p[0] & 15) * 4;
    } else if (type == ETH_P_IPV6) {
        if (p + 40 > end || (p[0] >> 4) != 6)
            return 0;
#pragma unroll
        for (int i = 8; i < 40; i += 4)
            h = mix(h, word(p + i));
        proto = p[6];
        p += 40;
    } else {
        return 0;
    }
    if (!endpoints) {
        if ((proto != IPPROTO_TCP && proto != IPPROTO_UDP) || p + 4 > end)
            return 0;
        h = mix(mix(h, proto), word(p));
    }
    h ^= h >> 16;
    h *= 0x7feb352dU;
    *hash = h ^ (h >> 15);
    return 1;
}

SEC("xdp")
int router_route(struct xdp_md *ctx)
{
    __u32 zero = 0, hash = 0;
    struct settings *cfg = bpf_map_lookup_elem(&rf_settings, &zero);
    struct counts *c = bpf_map_lookup_elem(&rf_counts, &zero);
    if (!cfg || !c || !cfg->active)
        return XDP_PASS;
    if (!classify(ctx, cfg->endpoints, &hash))
        goto pass;
    __u32 id = hash % cfg->slots;
    struct bucket *b = bpf_map_lookup_elem(&rf_slots, &id);
    if (!b)
        goto pass;
    __u32 index = bpf_get_prandom_u32() % cfg->choices;
    __u32 *choice = bpf_map_lookup_elem(&rf_choices, &index);
    if (!choice)
        goto pass;
    __u32 candidate = *choice, dest;
    __u64 now = bpf_ktime_get_ns(), idle = cfg->idle_ns;
    // Serialize even concurrent first packets. An older sample may acquire
    // the lock later; never move the timestamp backwards or wrap age.
    bpf_spin_lock(&b->lock);
    int fresh = !b->last || (idle && now > b->last && now - b->last >= idle);
    if (fresh)
        b->cpu = candidate;
    if (now > b->last)
        b->last = now;
    dest = b->cpu;
    bpf_spin_unlock(&b->lock);
    if (fresh)
        c->fresh++;
    else
        c->kept++;
    // Never short-circuit on dest == current CPU, including after IRQ moves.
    int action = bpf_redirect_map(&rf_cpus, dest, XDP_PASS);
    if (action != XDP_REDIRECT)
        c->redirect_failed++;
    return action;
pass:
    c->passed++;
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";

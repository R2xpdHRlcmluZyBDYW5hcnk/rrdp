// SPDX-License-Identifier: MIT OR GPL-2.0-only
// TC ingress shortcuts only after both directions have survived host filtering.
#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/if_ether.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define CORE __attribute__((preserve_access_index))
union nf_inet_addr { __u32 all[4]; } CORE;
union nf_conntrack_man_proto { __u16 all; } CORE;
struct nf_conntrack_man { union nf_inet_addr u3; union nf_conntrack_man_proto u; } CORE;
struct nf_conntrack_tuple {
    struct nf_conntrack_man src;
    struct { union nf_inet_addr u3; union { __u16 all; } u; } dst;
} CORE;
struct nf_conntrack_tuple_hash { struct nf_conntrack_tuple tuple; } CORE;
struct ip_ct_tcp { __u8 state; } CORE;
union nf_conntrack_proto { struct ip_ct_tcp tcp; } CORE;
struct nf_conn {
    unsigned long status;
    __u32 mark;
    struct nf_conntrack_tuple_hash tuplehash[2];
    union nf_conntrack_proto proto;
} CORE;
struct bpf_ct_opts { __s32 netns, error; __u8 proto, dir; __u16 zone; };
extern struct nf_conn *bpf_skb_ct_lookup(struct __sk_buff *,struct bpf_sock_tuple *,__u32,struct bpf_ct_opts *,__u32) __ksym;
extern void bpf_ct_release(struct nf_conn *) __ksym;
extern int bpf_ct_change_timeout(struct nf_conn *,__u32) __ksym;

struct config { __u32 lan, shift, tcp_ms, udp_ms; };
struct port { __u32 index, l3, mtu, table; };
struct stats { __u64 hits, translated, misses, errors; };
struct comm { char bytes[16]; };
#define ARR(n,t,v,c) struct { __uint(type,t); __type(key,__u32); __type(value,v); __uint(max_entries,c); } n SEC(".maps")
ARR(rr_cfg,BPF_MAP_TYPE_ARRAY,struct config,1);
ARR(rr_out,BPF_MAP_TYPE_ARRAY,struct port,64);
ARR(rr_in,BPF_MAP_TYPE_HASH,struct port,64);
ARR(rr_stats,BPF_MAP_TYPE_PERCPU_ARRAY,struct stats,1);
struct { __uint(type,BPF_MAP_TYPE_HASH); __type(key,struct comm); __type(value,__u32); __uint(max_entries,1); } rr_comm SEC(".maps");

SEC("cgroup/sock_create")
int exclude_comm(struct bpf_sock *sk) {
    struct comm c={};
    __u32 zero=0;
    struct config *cfg=bpf_map_lookup_elem(&rr_cfg,&zero);
    if (cfg && !bpf_get_current_comm(&c,sizeof(c)) && bpf_map_lookup_elem(&rr_comm,&c))
        sk->mark |= 63U << cfg->shift;
    return 1;
}

#define READ(p,off,T) ({ T v; __builtin_memcpy(&v,(p)+(off),sizeof(v)); v; })
#define PUT(s,p,v) bpf_skb_store_bytes(s,p,&(v),sizeof(v),0)
static __always_inline int forward(struct __sk_buff *skb, struct stats *stats,struct config *cfg,struct port *in,int v6) {
    __u32 l2=in->l3 ? 0 : ETH_HLEN;
    __u32 h=l2+(v6?40:20);
    if (skb->pkt_type || skb->vlan_present || skb->len<h+8) return TCX_NEXT;
    unsigned char ip[60];
    if(bpf_skb_load_bytes(skb,l2,ip,v6?48:28)) return TCX_NEXT;
    __u8 proto=ip[v6?6:9], ttl=ip[v6?7:8];
    if(ttl<=1 || (proto!=IPPROTO_TCP && proto!=IPPROTO_UDP))return TCX_NEXT;
    if(v6 ? (ip[0]>>4)!=6 : ip[0]!=0x45 || (READ(ip,6,__be16)&bpf_htons(0x3fff))) return TCX_NEXT;
    __u32 len=bpf_ntohs(READ(ip,v6?4:2,__be16))+(v6?40:0);
    if(len+h-(v6?40:20)!=skb->len)return TCX_NEXT;
    __u32 csum=h+(proto==IPPROTO_TCP?16:6);
    if(proto==IPPROTO_TCP) {
        __u8 tcp[20];
        if(bpf_skb_load_bytes(skb,h,tcp,20) || (tcp[13]&0x17)!=0x10 ||
            (tcp[12]>>4)<5 || h+(tcp[12]>>4)*4>skb->len) return TCX_NEXT;
    } else if (bpf_ntohs(READ(ip,v6?44:24,__be16))+h!=skb->len ||
               (v6 && !READ(ip,46,__be16)))return TCX_NEXT;
    struct bpf_sock_tuple tuple={};
    if(v6) __builtin_memcpy(&tuple.ipv6,ip+8,sizeof(tuple.ipv6));
    else __builtin_memcpy(&tuple.ipv4,ip+12,sizeof(tuple.ipv4));
    struct bpf_ct_opts opts={.netns=-1,.proto=proto};
    struct nf_conn *ct=bpf_skb_ct_lookup(skb,&tuple,v6?sizeof(tuple.ipv6):sizeof(tuple.ipv4),&opts,sizeof(opts));
    if(!ct)return TCX_NEXT;
    int ret=TCX_NEXT;
    __u32 st=ct->status;
    // confirmed, seen reply; no helper, sequence adjustment, offload, DNAT or dying flow.
    if((st&10)!=10 || st&((1<<5)|(1<<6)|(1<<9)|(1<<12)|(1<<13)|(1<<14)|(1<<15)))goto done;
    if(proto==IPPROTO_TCP && (!(st&4) || ct->proto.tcp.state!=3))goto done;
    __u32 tag=(ct->mark>>cfg->shift)&255;
    if((tag&192)!=192)goto done;
    __u32 key=tag&63;
    struct port *path=bpf_map_lookup_elem(&rr_out,&key);
    if(!path || !path->index)goto done;
    int reply=opts.dir==1;
    if(skb->ifindex!=(reply?path->index:cfg->lan))goto done;
    __u32 dest=reply?cfg->lan:path->index;
    struct port *to=bpf_map_lookup_elem(&rr_in,&dest);
    if(!to||len>to->mtu)goto done;
    __u32 old[4]={},updated[4]={};
    __u16 sport=v6?tuple.ipv6.sport:tuple.ipv4.sport, dport=v6?tuple.ipv6.dport:tuple.ipv4.dport;
    __u16 oldport=reply?dport:sport,newport=oldport;
    int nat=!!(st&16);
    if(nat){
        newport=reply?ct->tuplehash[0].tuple.src.u.all:ct->tuplehash[1].tuple.dst.u.all;
#pragma unroll
        for(int i=0;i<4;i++){
            if(!v6 && i)break;
            old[i]=v6?(reply?tuple.ipv6.daddr[i]:tuple.ipv6.saddr[i]):(reply?tuple.ipv4.daddr:tuple.ipv4.saddr);
            updated[i]=reply?ct->tuplehash[0].tuple.src.u3.all[i]:ct->tuplehash[1].tuple.dst.u3.all[i];
        }
    }
    struct bpf_fib_lookup f={.family=v6?10:2,.l4_protocol=proto,.tot_len=len,.ifindex=skb->ifindex,
                              .sport=sport,.dport=reply?newport:dport};
    if(!to->l3){
        if(v6){
            __builtin_memcpy(f.ipv6_src,tuple.ipv6.saddr,16);
            if(nat && reply)__builtin_memcpy(f.ipv6_dst,updated,16);
            else __builtin_memcpy(f.ipv6_dst,tuple.ipv6.daddr,16);
        }else{
            f.ipv4_src=tuple.ipv4.saddr;
            f.ipv4_dst=nat&&reply?updated[0]:tuple.ipv4.daddr;
            f.tos=ip[1];
        }
        int lookup;
        if(to->table) {
            f.tbid=to->table;
            lookup=bpf_fib_lookup(skb,&f,sizeof(f),BPF_FIB_LOOKUP_DIRECT|BPF_FIB_LOOKUP_TBID);
        }else lookup=bpf_fib_lookup(skb,&f,sizeof(f),0);
        if(lookup || f.ifindex!=dest)goto done;
    }
    if(bpf_ct_change_timeout(ct,proto==IPPROTO_TCP?cfg->tcp_ms:cfg->udp_ms))goto done;
    // All exception decisions precede any packet modification.
    bpf_ct_release(ct);
    if(nat){
        __u32 at=l2+(v6?(reply?24:8):(reply?16:12));
        __u32 flag=proto==IPPROTO_UDP?BPF_F_MARK_MANGLED_0:0;
#pragma unroll
        for(int i=0;i<4;i++){
            if(!v6 && i)break;
            if(old[i]==updated[i])continue;
            if(!v6 && bpf_l3_csum_replace(skb,l2+10,old[i],updated[i],4))goto fail;
            if(bpf_l4_csum_replace(skb,csum,old[i],updated[i],flag|BPF_F_PSEUDO_HDR|4) ||
               PUT(skb,at+i*4,updated[i]))goto fail;
        }
        if(newport!=oldport && (bpf_l4_csum_replace(skb,csum,oldport,newport,flag|2) ||
             PUT(skb,h+(reply?2:0),newport)))goto fail;
        stats->translated++;
    }
    __u8 less=ttl-1;
    if(!v6 && bpf_l3_csum_replace(skb,l2+10,bpf_htons((__u16)ttl<<8),bpf_htons((__u16)less<<8),2))goto fail;
    if(PUT(skb,l2+(v6?7:8),less))goto fail;
    if(!to->l3) {
        if(!l2){
            __be16 type=bpf_htons(v6?ETH_P_IPV6:ETH_P_IP);
            if(bpf_skb_change_head(skb,ETH_HLEN,0)||PUT(skb,12,type))goto fail;
        }
        if(PUT(skb,0,f.dmac)||PUT(skb,6,f.smac))goto fail;
    }
    stats->hits++;
    return bpf_redirect(dest,0);
fail:
    stats->errors++;
    return TCX_DROP;
done:
    bpf_ct_release(ct);
    return ret;
}

SEC("tcx/ingress")
int rr_forward(struct __sk_buff *skb){
    __u32 zero=0, i=skb->ifindex;
    struct stats *s=bpf_map_lookup_elem(&rr_stats,&zero);
    struct config *cfg=bpf_map_lookup_elem(&rr_cfg,&zero);
    struct port *in=bpf_map_lookup_elem(&rr_in,&i);
    if(!s||!cfg||!in) return TCX_NEXT;
    int ret=TCX_NEXT;
    if(skb->protocol==bpf_htons(ETH_P_IP))ret=forward(skb,s,cfg,in,0);
    if(skb->protocol==bpf_htons(ETH_P_IPV6))ret=forward(skb,s,cfg,in,1);
    if(ret==TCX_NEXT)s->misses++;
    return ret;
}
char LICENSE[] SEC("license") = "Dual MIT/GPL";

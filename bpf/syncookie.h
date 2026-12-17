/* SPDX-License-Identifier: GPL-2.0 */
/* XDP SYN cookies (kernel 6.0+ helpers).
 *
 * A SYN to a protected port is answered in XDP with a SYN-ACK whose sequence
 * number is a kernel SYN cookie (XDP_TX). The client's ACK is checked with
 * bpf_tcp_raw_check_syncookie_*; valid ones go on to the netfilter SYNPROXY
 * rule that the daemon installs, which validates the cookie again and opens
 * the connection to the local socket. Packets of connections conntrack
 * already knows skip the check.
 *
 * The SYN-ACK carries only an MSS option: window scaling, SACK and timestamps
 * are not offered while XDP cookies are active.
 *
 * The code lives in a global (non-inlined) function so the verifier checks
 * it once, independently of the many paths through the main program. It
 * re-parses the few headers it needs.
 *
 * Built out with -DSHIELD_NO_SYNCOOKIE for kernels without the helpers. */
#pragma once
#include "parse.h"

#ifndef BPF_F_CURRENT_NETNS
#define BPF_F_CURRENT_NETNS (-1L)
#endif

#define SYNACK_TCP_LEN 24 /* 20 + MSS option */

/* A body, not a forward declaration: the loader checks the kfunc prototype
 * against kernel BTF, where nf_conn is a struct. Only pointers are used. */
struct nf_conn {
	int _opaque;
};
/* Old 12-byte layout; current kernels accept both 12 and 16 bytes. */
struct bpf_ct_opts {
	__s32 netns_id;
	__s32 error;
	__u8 l4proto;
	__u8 dir;
	__u8 reserved[2];
};
#define CT_OPTS_SZ 12

extern struct nf_conn *bpf_xdp_ct_lookup(struct xdp_md *ctx, struct bpf_sock_tuple *tuple,
					 __u32 tuple_sz, struct bpf_ct_opts *opts,
					 __u32 opts_sz) __ksym;
extern void bpf_ct_release(struct nf_conn *ct) __ksym;

static __always_inline __u16 csum_fold(__u64 s)
{
	s = (s & 0xffffffff) + (s >> 32);
	s = (s & 0xffff) + (s >> 16);
	s = (s & 0xffff) + (s >> 16);
	s = (s & 0xffff) + (s >> 16);
	return ~s;
}

enum sc_result {
	SC_CONTINUE = 0, /* not handled / valid ACK: normal path */
	SC_TX,           /* SYN-ACK written, send with XDP_TX */
	SC_MONITOR,      /* monitor mode: would have sent a SYN-ACK */
	SC_BAD,          /* forged ACK, or packet broken while rewriting: drop */
};

#define TCP_MAXLEN 60

/* Returns 1 if conntrack knows the flow. The kfuncs are required, not weak:
 * without them every ACK of an established flow would fail the cookie check
 * and be dropped, so the program must not load at all (the loader then falls
 * back to the program without XDP cookies). */
static __always_inline int ct_known(struct xdp_md *ctx, struct bpf_sock_tuple *t, __u32 tsz)
{
	struct bpf_ct_opts o = { .netns_id = BPF_F_CURRENT_NETNS, .l4proto = IPPROTO_TCP };
	struct nf_conn *ct = bpf_xdp_ct_lookup(ctx, t, tsz, &o, CT_OPTS_SZ);
	if (!ct)
		return 0;
	bpf_ct_release(ct);
	return 1;
}

static __always_inline void swap_mac(struct ethhdr *eth)
{
	__u8 mac[ETH_ALEN];
	__builtin_memcpy(mac, eth->h_source, ETH_ALEN);
	__builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
	__builtin_memcpy(eth->h_dest, mac, ETH_ALEN);
}

/* Fills the TCP part of the SYN-ACK; sum is the pseudo-header checksum. */
static __always_inline void fill_synack_tcp(struct tcphdr *th, __s64 c, __u64 sum)
{
	__be16 port = th->source;
	th->source = th->dest;
	th->dest = port;
	th->ack_seq = bpf_htonl(bpf_ntohl(th->seq) + 1);
	th->seq = bpf_htonl((__u32)c); /* the helper returns the cookie in host order */
	((__u8 *)th)[12] = (SYNACK_TCP_LEN / 4) << 4;
	((__u8 *)th)[13] = TCPF_SYN | TCPF_ACK;
	th->window = bpf_htons(65535);
	th->check = 0;
	th->urg_ptr = 0;
	__u16 mss = c >> 32;
	__u8 *opt = (__u8 *)(th + 1);
	opt[0] = 2; /* MSS */
	opt[1] = 4;
	opt[2] = mss >> 8;
	opt[3] = mss & 0xff;
	th->check = csum_fold(bpf_csum_diff(0, 0, (void *)th, SYNACK_TCP_LEN, sum));
}

/* The cookie helpers read the whole TCP header, whose length varies. They
 * get a copy on the stack, so the verifier sees a bounded length in a fixed
 * buffer and the frame never has to grow to the maximum header size first:
 * many drivers (and generic XDP) leave almost no tailroom. */
static __always_inline int load_tcp(struct xdp_md *ctx, __u32 l4off, __u32 thlen, __u8 *buf)
{
	if (thlen < sizeof(struct tcphdr) || thlen > TCP_MAXLEN)
		return -1;
	return bpf_xdp_load_bytes(ctx, l4off, buf, thlen);
}

/* Resizes the frame to exactly the SYN-ACK: a shrink for SYNs with options,
 * +4 bytes for option-less SYNs without Ethernet padding. */
static __always_inline int fit(struct xdp_md *ctx, __u32 len)
{
	int delta = (int)len - (int)((long)ctx->data_end - (long)ctx->data);
	return delta ? bpf_xdp_adjust_tail(ctx, delta) : 0;
}

static __always_inline int sc_v4(struct xdp_md *ctx, __u64 l3off, __u32 enforce)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	struct iphdr *ip = data + l3off;
	struct tcphdr *th = (void *)(ip + 1);
	if ((void *)(th + 1) > end || ip->ihl != 5 || ip->protocol != IPPROTO_TCP)
		return SC_CONTINUE;
	__u8 f = ((__u8 *)th)[13] & (TCPF_SYN | TCPF_ACK | TCPF_RST);

	if (f == TCPF_ACK) {
		struct bpf_sock_tuple t = {};
		t.ipv4.saddr = ip->saddr;
		t.ipv4.daddr = ip->daddr;
		t.ipv4.sport = th->source;
		t.ipv4.dport = th->dest;
		if (ct_known(ctx, &t, sizeof(t.ipv4)))
			return SC_CONTINUE;
		return bpf_tcp_raw_check_syncookie_ipv4(ip, th) == 0 ? SC_CONTINUE : SC_BAD;
	}
	if (f != TCPF_SYN)
		return SC_CONTINUE;
	if (!enforce)
		return SC_MONITOR;

	__u8 buf[TCP_MAXLEN] = {};
	__u32 thlen = th->doff * 4;
	if (load_tcp(ctx, l3off + sizeof(*ip), thlen, buf))
		return SC_CONTINUE;
	__s64 c = bpf_tcp_raw_gen_syncookie_ipv4(ip, (struct tcphdr *)buf, thlen);
	if (c < 0)
		return SC_CONTINUE;
	/* No room for the SYN-ACK: the stack's SYNPROXY answers this one. */
	if (fit(ctx, l3off + sizeof(*ip) + SYNACK_TCP_LEN))
		return SC_CONTINUE;

	/* Packet pointers are invalid after adjust_tail: start over. */
	data = (void *)(long)ctx->data;
	end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	ip = data + l3off;
	th = (void *)(ip + 1);
	if ((void *)(eth + 1) > end || (void *)(ip + 1) > end || (void *)th + SYNACK_TCP_LEN > end)
		return SC_BAD;

	swap_mac(eth);
	__be32 a = ip->saddr;
	ip->saddr = ip->daddr;
	ip->daddr = a;
	ip->tos = 0;
	ip->tot_len = bpf_htons(sizeof(*ip) + SYNACK_TCP_LEN);
	ip->id = 0;
	ip->frag_off = bpf_htons(0x4000); /* DF */
	ip->ttl = 64;
	ip->check = 0;
	ip->check = csum_fold(bpf_csum_diff(0, 0, (void *)ip, sizeof(*ip), 0));

	struct { __be32 s; __be32 d; __u8 zero; __u8 proto; __be16 len; } ph = {
		.s = ip->saddr, .d = ip->daddr, .proto = IPPROTO_TCP, .len = bpf_htons(SYNACK_TCP_LEN) };
	fill_synack_tcp(th, c, bpf_csum_diff(0, 0, (void *)&ph, sizeof(ph), 0));
	return SC_TX;
}

static __always_inline int sc_v6(struct xdp_md *ctx, __u64 l3off, __u32 enforce)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	struct ipv6hdr *ip6 = data + l3off;
	struct tcphdr *th = (void *)(ip6 + 1);
	/* Only without extension headers; others take the normal path. */
	if ((void *)(th + 1) > end || ip6->nexthdr != IPPROTO_TCP)
		return SC_CONTINUE;
	__u8 f = ((__u8 *)th)[13] & (TCPF_SYN | TCPF_ACK | TCPF_RST);

	if (f == TCPF_ACK) {
		struct bpf_sock_tuple t = {};
		__builtin_memcpy(t.ipv6.saddr, &ip6->saddr, 16);
		__builtin_memcpy(t.ipv6.daddr, &ip6->daddr, 16);
		t.ipv6.sport = th->source;
		t.ipv6.dport = th->dest;
		if (ct_known(ctx, &t, sizeof(t.ipv6)))
			return SC_CONTINUE;
		return bpf_tcp_raw_check_syncookie_ipv6(ip6, th) == 0 ? SC_CONTINUE : SC_BAD;
	}
	if (f != TCPF_SYN)
		return SC_CONTINUE;
	if (!enforce)
		return SC_MONITOR;

	__u8 buf[TCP_MAXLEN] = {};
	__u32 thlen = th->doff * 4;
	if (load_tcp(ctx, l3off + sizeof(*ip6), thlen, buf))
		return SC_CONTINUE;
	__s64 c = bpf_tcp_raw_gen_syncookie_ipv6(ip6, (struct tcphdr *)buf, thlen);
	if (c < 0)
		return SC_CONTINUE;
	if (fit(ctx, l3off + sizeof(*ip6) + SYNACK_TCP_LEN))
		return SC_CONTINUE;

	data = (void *)(long)ctx->data;
	end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	ip6 = data + l3off;
	th = (void *)(ip6 + 1);
	if ((void *)(eth + 1) > end || (void *)(ip6 + 1) > end || (void *)th + SYNACK_TCP_LEN > end)
		return SC_BAD;

	swap_mac(eth);
	struct in6_addr a = ip6->saddr;
	ip6->saddr = ip6->daddr;
	ip6->daddr = a;
	*(__be32 *)ip6 = bpf_htonl(0x60000000); /* version 6, no class/flow label */
	ip6->payload_len = bpf_htons(SYNACK_TCP_LEN);
	ip6->hop_limit = 64;

	struct { struct in6_addr s; struct in6_addr d; __be32 len; __u8 zero[3]; __u8 nh; } ph = {
		.s = ip6->saddr, .d = ip6->daddr, .len = bpf_htonl(SYNACK_TCP_LEN), .nh = IPPROTO_TCP };
	fill_synack_tcp(th, c, bpf_csum_diff(0, 0, (void *)&ph, sizeof(ph), 0));
	return SC_TX;
}

/* Handles a TCP packet to a SYN-cookie port. Global, so it is verified on
 * its own. Returns enum sc_result. */
__noinline int shield_syncookie(struct xdp_md *ctx, __u32 enforce)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > end)
		return SC_CONTINUE;
	__u64 l3off = sizeof(*eth);
	__u16 type = eth->h_proto;
	if (type == bpf_htons(ETH_P_8021Q) || type == bpf_htons(ETH_P_8021AD)) {
		__be16 *inner = (void *)(eth + 1) + 2;
		if ((void *)(inner + 1) > end)
			return SC_CONTINUE;
		type = *inner;
		l3off += 4;
	}
	if (type == bpf_htons(ETH_P_IP))
		return sc_v4(ctx, l3off, enforce);
	if (type == bpf_htons(ETH_P_IPV6))
		return sc_v6(ctx, l3off, enforce);
	return SC_CONTINUE;
}

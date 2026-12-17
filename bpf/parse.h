/* SPDX-License-Identifier: GPL-2.0 */
/* Packet parser: Ethernet, one VLAN tag, IPv4, IPv6 (+ext headers), TCP/UDP/ICMP.
 * Every header access is bounds-checked against data_end. */
#pragma once
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "shield.h"

#ifndef ETH_P_8021AD
#define ETH_P_8021AD 0x88A8
#endif
#define IPV6_MAX_EXT 6

#define TCPF_FIN 0x01
#define TCPF_SYN 0x02
#define TCPF_RST 0x04
#define TCPF_PSH 0x08
#define TCPF_ACK 0x10
#define TCPF_URG 0x20

enum parse_result {
	PARSE_OK = 0,
	PARSE_NONIP,     /* not IPv4/IPv6 (ARP, LLDP, QinQ, ...): passed uninspected */
	PARSE_MALFORMED, /* truncated or inconsistent headers */
	PARSE_INVALID,   /* well-formed but never legitimate (bad flags, spoofed-looking source) */
};

struct pkt {
	void *l3;
	void *l4;           /* NULL for non-first fragments and unknown L4 */
	__u32 len;          /* whole frame length */
	__u8 family;        /* 4 or 6 */
	__u8 l4proto;       /* IPPROTO_* */
	__u8 proto_idx;     /* enum proto_idx */
	__u8 frag;          /* part of a fragmented datagram */
	__u8 tcp_flags;
	__u8 l4_hlen;       /* TCP header length incl. options */
	__u16 sport;        /* host byte order, 0 if unknown */
	__u16 dport;
	__u8 saddr[16];     /* IPv4 uses the first 4 bytes */
};

/* A 16-bit length from the wire, with bounds the verifier can see. Kernels
 * before ~6.4 forget all bounds after a byte swap, and clang drops a plain
 * mask as redundant: the barrier keeps it. */
static __always_inline __u32 len16(__be16 v)
{
	__u32 x = bpf_ntohs(v);
	barrier_var(x);
	return x & 0xffff;
}

static __always_inline __u8 proto_index(__u8 l4proto)
{
	switch (l4proto) {
	case IPPROTO_TCP:    return PROTO_TCP;
	case IPPROTO_UDP:    return PROTO_UDP;
	case IPPROTO_ICMP:
	case IPPROTO_ICMPV6: return PROTO_ICMP;
	default:             return PROTO_OTHER;
	}
}

static __always_inline int parse_l4(struct pkt *p, void *l4, void *end)
{
	p->l4 = l4;
	switch (p->l4proto) {
	case IPPROTO_TCP: {
		struct tcphdr *th = l4;
		if ((void *)(th + 1) > end)
			return PARSE_MALFORMED;
		__u32 hlen = th->doff * 4;
		if (hlen < sizeof(*th) || l4 + hlen > end)
			return PARSE_MALFORMED;
		p->l4_hlen = hlen;
		p->sport = bpf_ntohs(th->source);
		p->dport = bpf_ntohs(th->dest);
		__u8 f = ((__u8 *)th)[13];
		p->tcp_flags = f;
		f &= TCPF_FIN | TCPF_SYN | TCPF_RST | TCPF_ACK;
		if (f == 0 ||                                   /* NULL scan */
		    (f & (TCPF_SYN | TCPF_FIN)) == (TCPF_SYN | TCPF_FIN) ||
		    (f & (TCPF_SYN | TCPF_RST)) == (TCPF_SYN | TCPF_RST) ||
		    (f & (TCPF_FIN | TCPF_RST)) == (TCPF_FIN | TCPF_RST) ||
		    (f & (TCPF_FIN | TCPF_ACK)) == TCPF_FIN)    /* FIN without ACK, XMAS */
			return PARSE_INVALID;
		if (p->sport == 0 || p->dport == 0)
			return PARSE_INVALID;
		return PARSE_OK;
	}
	case IPPROTO_UDP: {
		struct udphdr *uh = l4;
		if ((void *)(uh + 1) > end)
			return PARSE_MALFORMED;
		if (bpf_ntohs(uh->len) < sizeof(*uh))
			return PARSE_MALFORMED;
		p->sport = bpf_ntohs(uh->source);
		p->dport = bpf_ntohs(uh->dest);
		if (p->dport == 0)
			return PARSE_INVALID;
		return PARSE_OK;
	}
	case IPPROTO_ICMP:
	case IPPROTO_ICMPV6:
		if (l4 + 8 > end)
			return PARSE_MALFORMED;
		return PARSE_OK;
	default:
		return PARSE_OK;
	}
}

static __always_inline int parse_ipv4(struct pkt *p, void *l3, void *end)
{
	struct iphdr *ip = l3;
	if ((void *)(ip + 1) > end)
		return PARSE_MALFORMED;
	__u32 hlen = ip->ihl * 4;
	if (ip->version != 4 || hlen < sizeof(*ip))
		return PARSE_MALFORMED;
	__u32 tot = len16(ip->tot_len);
	if (tot < hlen || l3 + tot > end)
		return PARSE_MALFORMED;
	if (l3 + hlen > end)
		return PARSE_MALFORMED;

	p->family = 4;
	p->l3 = l3;
	p->l4proto = ip->protocol;
	p->proto_idx = proto_index(ip->protocol);
	__builtin_memcpy(p->saddr, &ip->saddr, 4);

	__u8 first = p->saddr[0];
	if (first == 127 || first >= 224) /* loopback, multicast, reserved, broadcast */
		return PARSE_INVALID;

	__u16 frag = bpf_ntohs(ip->frag_off);
	if (frag & 0x3fff) {               /* MF set or offset != 0 */
		p->frag = 1;
		if (frag & 0x1fff)          /* non-first fragment: no L4 header */
			return PARSE_OK;
	}
	return parse_l4(p, l3 + hlen, end);
}

/* Common 8-byte prefix of IPv6 extension headers. b2/b3 are the routing type
 * (routing header) or the fragment offset + flags (fragment header). */
struct ipv6_ext {
	__u8 nexthdr;
	__u8 hdrlen;
	__u8 b2;
	__u8 b3;
	__u32 rest;
};

static __always_inline int parse_ipv6(struct pkt *p, void *l3, void *end)
{
	struct ipv6hdr *ip6 = l3;
	if ((void *)(ip6 + 1) > end)
		return PARSE_MALFORMED;
	if (ip6->version != 6)
		return PARSE_MALFORMED;
	if ((void *)(ip6 + 1) + len16(ip6->payload_len) > end)
		return PARSE_MALFORMED;

	p->family = 6;
	p->l3 = l3;
	__builtin_memcpy(p->saddr, &ip6->saddr, 16);
	if (p->saddr[0] == 0xff)                         /* multicast source */
		return PARSE_INVALID;
	if (ip6->saddr.in6_u.u6_addr32[0] == 0 && ip6->saddr.in6_u.u6_addr32[1] == 0 &&
	    ip6->saddr.in6_u.u6_addr32[2] == 0 && ip6->saddr.in6_u.u6_addr32[3] == bpf_htonl(1))
		return PARSE_INVALID;                    /* ::1 */

	void *cur = ip6 + 1;
	__u8 nh = ip6->nexthdr;

#pragma unroll
	for (int i = 0; i < IPV6_MAX_EXT; i++) {
		struct ipv6_ext *e = cur;
		switch (nh) {
		case IPPROTO_HOPOPTS:
		case IPPROTO_DSTOPTS:
		case IPPROTO_ROUTING:
			if ((void *)(e + 1) > end)
				return PARSE_MALFORMED;
			if (nh == IPPROTO_ROUTING && e->b2 == 0) /* RH0, RFC 5095 */
				return PARSE_INVALID;
			nh = e->nexthdr;
			cur += (e->hdrlen + 1) * 8;
			break;
		case IPPROTO_AH:
			if ((void *)(e + 1) > end)
				return PARSE_MALFORMED;
			nh = e->nexthdr;
			cur += (e->hdrlen + 2) * 4;
			break;
		case IPPROTO_FRAGMENT: {
			if ((void *)(e + 1) > end)
				return PARSE_MALFORMED;
			__u16 fo = ((__u16)e->b2 << 8) | e->b3;
			nh = e->nexthdr;
			cur += 8;
			if (fo & 0xfff9) {          /* offset != 0 or M set (not atomic) */
				p->frag = 1;
				if (fo & 0xfff8) {  /* non-first fragment */
					p->l4proto = nh;
					p->proto_idx = proto_index(nh);
					return PARSE_OK;
				}
			}
			break;
		}
		default:
			goto l4;
		}
	}
	/* Still an extension header after IPV6_MAX_EXT: too deep to inspect. */
	if (nh == IPPROTO_HOPOPTS || nh == IPPROTO_DSTOPTS || nh == IPPROTO_ROUTING ||
	    nh == IPPROTO_AH || nh == IPPROTO_FRAGMENT)
		return PARSE_INVALID;
l4:
	p->l4proto = nh;
	p->proto_idx = proto_index(nh);
	if (cur > end)
		return PARSE_MALFORMED;
	return parse_l4(p, cur, end);
}

/* Works for XDP (xdp_md) and TC (__sk_buff) data/data_end. */
static __always_inline int parse_frame(void *data, void *end, struct pkt *p)
{
	struct ethhdr *eth = data;

	p->len = end - data;
	p->proto_idx = PROTO_NONIP;
	if ((void *)(eth + 1) > end)
		return PARSE_MALFORMED;

	void *l3 = eth + 1;
	__u16 type = eth->h_proto;
	if (type == bpf_htons(ETH_P_8021Q) || type == bpf_htons(ETH_P_8021AD)) {
		struct { __u16 tci; __u16 proto; } *vlan = l3;
		if ((void *)(vlan + 1) > end)
			return PARSE_MALFORMED;
		type = vlan->proto;
		l3 = vlan + 1;
	}

	if (type == bpf_htons(ETH_P_IP))
		return parse_ipv4(p, l3, end);
	if (type == bpf_htons(ETH_P_IPV6))
		return parse_ipv6(p, l3, end);
	return PARSE_NONIP;
}

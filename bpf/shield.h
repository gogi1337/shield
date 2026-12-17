/* SPDX-License-Identifier: GPL-2.0 */
/* Types shared between the BPF programs and Go (via bpf2go -type). */
#pragma once
#include <linux/types.h>

/* Why a packet got its verdict. Index into the `stats` map. In monitor mode
 * the DROP_* reasons count packets that would have been dropped. */
enum reason {
	REASON_PASS = 0,
	REASON_PASS_NONIP,
	REASON_ALLOW,
	REASON_DROP_MALFORMED,
	REASON_DROP_INVALID,
	REASON_DROP_FRAGMENT,
	REASON_DROP_BLOCK,
	REASON_DROP_PORT,
	REASON_DROP_PROXY_ONLY,
	REASON_DROP_RATE_SRC,
	REASON_DROP_RATE_SYN,
	REASON_DROP_RATE_GLOBAL,
	REASON_SYNCOOKIE_SENT,
	REASON_DROP_SYNCOOKIE,
	REASON_MAX,
};

enum proto_idx {
	PROTO_OTHER = 0,
	PROTO_TCP,
	PROTO_UDP,
	PROTO_ICMP,
	PROTO_NONIP,
	PROTO_MAX,
};

enum mode {
	MODE_MONITOR = 0,
	MODE_ENFORCE = 1,
};

enum cfg_flag {
	CFG_DROP_FRAGMENTS = 1 << 0,
	CFG_DROP_UNLISTED  = 1 << 1,
	CFG_SYNCOOKIE      = 1 << 2,
};

enum list_kind {
	LIST_ALLOW = 1, /* bypass every check */
	LIST_PROXY = 2, /* trusted proxy: no per-source limits/auto-block, global limits still apply */
};

enum port_flag {
	PORT_SERVICE    = 1 << 0,
	PORT_PROXY_ONLY = 1 << 1,
	PORT_SYNCOOKIE  = 1 << 2, /* TCP port protected by SYN cookies when CFG_SYNCOOKIE is on */
};

struct lpm_v4 {
	__u32 prefixlen;
	__u8 addr[4];
};

struct lpm_v6 {
	__u32 prefixlen;
	__u8 addr[16];
};

struct block {
	__u64 expires_ns; /* CLOCK_MONOTONIC (bpf_ktime_get_ns); 0 = until removed */
};

struct port_key {
	__u32 slot;  /* config slot the entry belongs to (double buffering) */
	__u16 port;  /* host byte order */
	__u8 proto;  /* IPPROTO_TCP / IPPROTO_UDP */
	__u8 pad;
};

struct port_stat_key {
	__u16 port;  /* 0 = any port not listed in services */
	__u8 proto;
	__u8 pad;
};

/* Token bucket. Updated without locks: concurrent CPUs may over-refill
 * slightly. Accepted for this tool (see README). */
struct bucket {
	__s64 tokens;
	__u64 last_ns;
};

struct src_key {
	__u8 family;    /* 4 or 6 */
	__u8 pad[3];
	__u8 addr[16];  /* IPv4 /32 or IPv6 /64, rest zero */
};

struct src_state {
	struct bucket pkt;
	struct bucket syn;
	__u64 packets;
	__u64 bytes;
	__u64 drops;
	__u64 last_seen_ns;
	__u64 last_event_ns;
};

/* Sent on the ring buffer at most once per second per source while it is
 * being rate limited. */
struct event {
	__u64 ts_ns;
	__u64 drops;
	__u32 reason;
	__u8 family;
	__u8 pad[3];
	__u8 addr[16];
};

struct counter {
	__u64 packets;
	__u64 bytes;
};

struct config {
	__u32 mode;
	__u32 flags;
	__u32 ssh_port;
	__u32 state; /* mitigation state, informational for the dataplane */
	__u32 src_pps;
	__u32 src_burst;
	__u32 syn_pps;
	__u32 syn_burst;
	__u32 global_pps[PROTO_MAX]; /* 0 = unlimited */
	/* Local ephemeral port range (net.ipv4.ip_local_port_range). Replies to
	 * the server's own outgoing connections arrive there. */
	__u16 eph_lo;
	__u16 eph_hi;
};

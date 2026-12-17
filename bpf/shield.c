// SPDX-License-Identifier: GPL-2.0
/* shield ingress program.
 *
 * Replies to the server's own outgoing connections (TCP with ACK, or UDP, to
 * an unlisted port in the ephemeral range) skip the port filter and the
 * per-source limits.
 *
 * Order of checks for an IP packet:
 *   allowlist -> malformed/invalid -> blocklist -> fragments -> port filter
 *   -> per-source limits -> global per-protocol limits -> SYN cookies -> pass
 * The allowlist goes first so management addresses get through even if a
 * later check misjudges a packet. */
#include "parse.h"
#ifndef SHIELD_NO_SYNCOOKIE
#include "syncookie.h"
#endif

#define NSEC_PER_SEC 1000000000ULL
#define SRC_MAX 65536

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, REASON_MAX);
	__type(key, __u32);
	__type(value, struct counter);
} stats SEC(".maps");

/* Indexed by proto_idx; one extra slot counts TCP SYNs (SYN without ACK). */
#define SYN_STAT PROTO_MAX
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, PROTO_MAX + 1);
	__type(key, __u32);
	__type(value, struct counter);
} proto_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct port_stat_key);
	__type(value, struct counter);
} port_stats SEC(".maps");

/* Two config slots; cfg_active[0] says which one is live. The daemon writes
 * the inactive slot (and its ports) and then flips the index. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct config);
} cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} cfg_active SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32768); /* 2 slots x 16384 (Pterodactyl port ranges, tcp+udp) */
	__type(key, struct port_key);
	__type(value, __u32); /* enum port_flag */
} ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v4);
	__type(value, __u32); /* enum list_kind */
} allow_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v6);
	__type(value, __u32);
} allow_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v4);
	__type(value, struct block);
} block_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v6);
	__type(value, struct block);
} block_v6 SEC(".maps");

/* Bounded: under a spoofed flood old entries are evicted; the global limits
 * below still hold then. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, SRC_MAX);
	__type(key, struct src_key);
	__type(value, struct src_state);
} rate_src SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, PROTO_MAX);
	__type(key, __u32);
	__type(value, struct bucket);
} rate_global SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline void count(void *map, void *key, __u32 len)
{
	struct counter *c = bpf_map_lookup_elem(map, key);
	if (c) {
		c->packets++;
		c->bytes += len;
	}
}

static __always_inline struct config *get_config(__u32 *slot)
{
	__u32 zero = 0;
	__u32 *idx = bpf_map_lookup_elem(&cfg_active, &zero);
	if (!idx)
		return NULL;
	*slot = *idx & 1;
	return bpf_map_lookup_elem(&cfg, slot);
}

static __always_inline int verdict(struct config *c, struct pkt *p, __u32 r)
{
	count(&stats, &r, p->len);
	if (r >= REASON_DROP_MALFORMED && r != REASON_SYNCOOKIE_SENT && c->mode == MODE_ENFORCE)
		return XDP_DROP;
	return XDP_PASS;
}

/* Returns 1 if a token was taken (packet allowed). rate 0 = unlimited. */
static __always_inline int take(struct bucket *b, __u32 rate, __u32 burst, __u64 now)
{
	if (rate == 0)
		return 1;
	if (burst == 0)
		burst = rate;
	__u64 last = b->last_ns;
	if (now > last) {
		__u64 el = now - last;
		if (el > NSEC_PER_SEC) /* bounds the multiplication below */
			el = NSEC_PER_SEC;
		__u64 add = el * rate / NSEC_PER_SEC;
		if (add > 0) {
			__s64 t = b->tokens;
			if (t < 0)
				t = 0;
			t += add;
			if (t >= (__s64)burst) {
				t = burst;
				b->last_ns = now;
			} else {
				/* keep the remainder so slow refills are not lost */
				b->last_ns = last + add * NSEC_PER_SEC / rate;
			}
			b->tokens = t;
		}
	}
	if (b->tokens <= 0)
		return 0;
	__sync_fetch_and_add(&b->tokens, -1);
	return 1;
}

static __always_inline int lpm_lookup(struct pkt *p, void *m4, void *m6, void **val)
{
	if (p->family == 4) {
		struct lpm_v4 k = { .prefixlen = 32 };
		__builtin_memcpy(k.addr, p->saddr, 4);
		*val = bpf_map_lookup_elem(m4, &k);
	} else {
		struct lpm_v6 k = { .prefixlen = 128 };
		__builtin_memcpy(k.addr, p->saddr, 16);
		*val = bpf_map_lookup_elem(m6, &k);
	}
	return *val != NULL;
}

static __always_inline void emit_event(struct src_state *s, struct src_key *k, __u32 reason, __u64 now)
{
	if (now - s->last_event_ns < NSEC_PER_SEC)
		return;
	s->last_event_ns = now;
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return;
	e->ts_ns = now;
	e->drops = s->drops;
	e->reason = reason;
	e->family = k->family;
	__builtin_memcpy(e->addr, k->addr, 16);
	bpf_ringbuf_submit(e, 0);
}

/* Per-source accounting and limits. With limit == 0 the source is only
 * counted. Returns 0 to pass, otherwise the drop reason. */
static __always_inline __u32 limit_source(struct config *c, struct pkt *p, __u64 now, int limit)
{
	struct src_key k = { .family = p->family };
	if (p->family == 4)
		__builtin_memcpy(k.addr, p->saddr, 4);
	else
		__builtin_memcpy(k.addr, p->saddr, 8); /* /64 */

	struct src_state *s = bpf_map_lookup_elem(&rate_src, &k);
	if (!s) {
		struct src_state init = {
			.pkt = { .tokens = c->src_burst ? c->src_burst : c->src_pps, .last_ns = now },
			.syn = { .tokens = c->syn_burst ? c->syn_burst : c->syn_pps, .last_ns = now },
		};
		bpf_map_update_elem(&rate_src, &k, &init, BPF_NOEXIST);
		s = bpf_map_lookup_elem(&rate_src, &k);
		if (!s)
			return 0; /* map trouble: fail open, global limits still apply */
	}
	__sync_fetch_and_add(&s->packets, 1);
	__sync_fetch_and_add(&s->bytes, p->len);
	s->last_seen_ns = now;
	if (!limit)
		return 0;

	__u32 r = 0;
	if (!take(&s->pkt, c->src_pps, c->src_burst, now))
		r = REASON_DROP_RATE_SRC;
	else if (p->l4proto == IPPROTO_TCP && p->l4 &&
		 (p->tcp_flags & (TCPF_SYN | TCPF_ACK)) == TCPF_SYN &&
		 !take(&s->syn, c->syn_pps, c->syn_burst, now))
		r = REASON_DROP_RATE_SYN;

	if (r) {
		__sync_fetch_and_add(&s->drops, 1);
		emit_event(s, &k, r, now);
	}
	return r;
}

SEC("xdp")
int shield(struct xdp_md *ctx)
{
	__u32 slot;
	struct config *c = get_config(&slot);
	if (!c)
		return XDP_PASS; /* not configured yet: fail open */

	struct pkt p = {};
	int res = parse_frame((void *)(long)ctx->data, (void *)(long)ctx->data_end, &p);
	__u32 pidx = p.proto_idx;
	count(&proto_stats, &pidx, p.len);
	if (p.l4proto == IPPROTO_TCP && p.l4 && (p.tcp_flags & (TCPF_SYN | TCPF_ACK)) == TCPF_SYN) {
		__u32 k = SYN_STAT;
		count(&proto_stats, &k, p.len);
	}

	if (res == PARSE_NONIP)
		return verdict(c, &p, REASON_PASS_NONIP);

	int trusted = 0;
	if (p.family) {
		__u32 *kind;
		if (lpm_lookup(&p, &allow_v4, &allow_v6, (void **)&kind)) {
			if (*kind == LIST_ALLOW)
				return verdict(c, &p, REASON_ALLOW);
			trusted = *kind == LIST_PROXY;
		}
	}

	if (res == PARSE_MALFORMED)
		return verdict(c, &p, REASON_DROP_MALFORMED);
	if (res == PARSE_INVALID)
		return verdict(c, &p, REASON_DROP_INVALID);

	__u64 now = bpf_ktime_get_ns();

	struct block *b;
	if (lpm_lookup(&p, &block_v4, &block_v6, (void **)&b) &&
	    (b->expires_ns == 0 || now < b->expires_ns))
		return verdict(c, &p, REASON_DROP_BLOCK);

	if (p.frag && (c->flags & CFG_DROP_FRAGMENTS))
		return verdict(c, &p, REASON_DROP_FRAGMENT);

	__u32 pflags __attribute__((unused)) = 0; /* used by the SYN-cookie path */
	int reply = 0;
	if (p.l4 && (p.l4proto == IPPROTO_TCP || p.l4proto == IPPROTO_UDP)) {
		struct port_key pk = { .slot = slot, .port = p.dport, .proto = p.l4proto };
		__u32 *pf = bpf_map_lookup_elem(&ports, &pk);
		if (pf)
			pflags = *pf;
		struct port_stat_key sk = { .port = pf ? p.dport : 0, .proto = p.l4proto };
		struct counter *pc = bpf_map_lookup_elem(&port_stats, &sk);
		if (pc) {
			pc->packets++;
			pc->bytes += p.len;
		} else {
			struct counter init = { 1, p.len };
			bpf_map_update_elem(&port_stats, &sk, &init, BPF_NOEXIST);
		}

		int ssh = p.l4proto == IPPROTO_TCP && p.dport == c->ssh_port;
		/* Replies to the server's own connections (DNS answers, downloads)
		 * come to an unlisted ephemeral port: TCP with ACK, or UDP. */
		reply = !pf && p.dport >= c->eph_lo && p.dport <= c->eph_hi &&
			(p.l4proto == IPPROTO_UDP || (p.tcp_flags & TCPF_ACK));
		/* DHCP client ports: losing a lease renewal takes the server offline. */
		int dhcp = p.l4proto == IPPROTO_UDP && (p.dport == 68 || p.dport == 546);
		/* Only new connections (SYN without ACK) are refused on unlisted TCP
		 * ports; other TCP segments there are replies or get a RST anyway. */
		int newconn = p.l4proto == IPPROTO_UDP ||
			(p.tcp_flags & (TCPF_SYN | TCPF_ACK)) == TCPF_SYN;
		if (!pf && !ssh && !reply && !dhcp && newconn && (c->flags & CFG_DROP_UNLISTED))
			return verdict(c, &p, REASON_DROP_PORT);
		if (pf && (*pf & PORT_PROXY_ONLY) && !trusted)
			return verdict(c, &p, REASON_DROP_PROXY_ONLY);
	}

	if (!trusted) {
		/* Replies are counted per source but not limited per source: one
		 * busy download would otherwise be throttled and auto-blocked.
		 * Global limits and the blocklist still apply to them. */
		__u32 r = limit_source(c, &p, now, !reply);
		if (r)
			return verdict(c, &p, r);
	}

	/* idx is a separate, re-checked copy: older verifiers lose the bound of
	 * pidx, whose stack slot is passed to the map lookup. */
	__u64 idx = pidx; /* 64-bit: no zero-extension between check and use */
	barrier_var(idx);
	if (idx < PROTO_MAX) {
		struct bucket *gb = bpf_map_lookup_elem(&rate_global, &pidx);
		if (gb && !take(gb, c->global_pps[idx], 0, now))
			return verdict(c, &p, REASON_DROP_RATE_GLOBAL);
	}

#ifndef SHIELD_NO_SYNCOOKIE
	if ((pflags & PORT_SYNCOOKIE) && (c->flags & CFG_SYNCOOKIE) &&
	    p.l4proto == IPPROTO_TCP && p.l4) {
		__u32 len = p.len;
		switch (shield_syncookie(ctx, c->mode == MODE_ENFORCE)) {
		case SC_TX: {
			/* The packet is now a SYN-ACK; only scalars are used below. */
			__u32 k = REASON_SYNCOOKIE_SENT;
			count(&stats, &k, len);
			return XDP_TX;
		}
		case SC_MONITOR:
			return verdict(c, &p, REASON_SYNCOOKIE_SENT);
		case SC_BAD:
			return verdict(c, &p, REASON_DROP_SYNCOOKIE);
		}
	}
#endif

	return verdict(c, &p, REASON_PASS);
}

/* Make BTF carry types that only userspace uses, so bpf2go can generate them. */
const enum reason *unused_reason __attribute__((unused));
const enum proto_idx *unused_proto_idx __attribute__((unused));
const enum cfg_flag *unused_cfg_flag __attribute__((unused));
const enum mode *unused_mode __attribute__((unused));
const enum list_kind *unused_list_kind __attribute__((unused));
const enum port_flag *unused_port_flag __attribute__((unused));
const struct event *unused_event __attribute__((unused));

char LICENSE[] SEC("license") = "Dual MIT/GPL";

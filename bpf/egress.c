// SPDX-License-Identifier: GPL-2.0
/* shield egress program (TC/tcx): counts outgoing traffic per protocol.
 * It never changes or drops packets. */
#include "parse.h"

#define TC_ACT_UNSPEC (-1) /* = TCX_NEXT: continue with the next program */

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, PROTO_MAX);
	__type(key, __u32);
	__type(value, struct counter);
} egress_stats SEC(".maps");

SEC("tc")
int shield_egress(struct __sk_buff *skb)
{
	struct pkt p = {};
	parse_frame((void *)(long)skb->data, (void *)(long)skb->data_end, &p);
	__u32 k = p.proto_idx;
	struct counter *c = bpf_map_lookup_elem(&egress_stats, &k);
	if (c) {
		c->packets++;
		c->bytes += skb->len;
	}
	return TC_ACT_UNSPEC;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";

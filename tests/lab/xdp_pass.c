// XDP_PASS program for the client end of the lab veth. A veth peer only
// drains XDP_TX frames reliably under load when it runs XDP itself (as in
// the kernel selftests); GRO-only NAPI stalls once its 256-frame ring fills.
#include <linux/bpf.h>

__attribute__((section("xdp"), used)) int pass(struct xdp_md *ctx) { return XDP_PASS; }

char _license[] __attribute__((section("license"), used)) = "GPL";

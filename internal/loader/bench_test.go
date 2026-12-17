package loader

import (
	"testing"
	"time"
)

// BenchmarkPaths measures the XDP program per packet with BPF_PROG_TEST_RUN:
// in the kernel on one core, without NIC, driver or XDP_TX costs. Real
// throughput depends on the driver; this is the program's own cost.
// Run: make docker-bench.
func BenchmarkPaths(b *testing.B) {
	o, err := Load()
	if err != nil {
		b.Skipf("cannot load BPF: %v", err)
	}
	defer o.Close()
	if err := o.Block(pfx("198.51.100.0/24"), 0); err != nil {
		b.Fatal(err)
	}
	ports := []Port{{Proto: pTCP, Port: 25565, SynCookie: true}, {Proto: pUDP, Port: 27015}}
	open := Config{Mode: ModeEnforce}
	limited := Config{Mode: ModeEnforce, SrcPps: 1, SrcBurst: 1}
	cookies := Config{Mode: ModeEnforce, Flags: FlagSynCookie}
	mss := []byte{2, 4, 0x05, 0xb4}
	payload := make([]byte, 64)
	cases := []struct {
		name   string
		cfg    Config
		pkt    []byte
		want   uint32
		perRun bool // the program rewrites the packet, so one run per call
	}{
		{"pass_tcp_established", open, v4pkt("192.0.2.1", pTCP, tcp(40000, 25565, fACK)), xdpPass, false},
		{"pass_udp_service", open, v4pkt("192.0.2.1", pUDP, udp(40000, 27015, payload)), xdpPass, false},
		{"pass_ipv6_udp", open, v6pkt("2001:db8::1", pUDP, udp(40000, 27015, payload)), xdpPass, false},
		{"drop_blocklist", open, v4pkt("198.51.100.7", pUDP, udp(40000, 27015, payload)), xdpDrop, false},
		{"drop_rate_source", limited, v4pkt("192.0.2.2", pUDP, udp(40000, 27015, payload)), xdpDrop, false},
		{"drop_malformed", open, v4pkt("192.0.2.1", pTCP, tcp(1, 2, fACK))[:24], xdpDrop, false},
		{"syncookie_synack", cookies, v4pkt("192.0.2.3", pTCP, tcp(40000, 25565, fSYN, mss...)), xdpTX, true},
	}
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			if c.want == xdpTX && !o.SynCookies {
				b.Skip("no XDP SYN cookies on this kernel")
			}
			if _, err := o.Apply(c.cfg, ports); err != nil {
				b.Fatal(err)
			}
			if c.cfg.SrcPps != 0 {
				o.Program().Benchmark(c.pkt, 1, nil) // spend the burst
			}
			var per time.Duration
			if c.perRun {
				var total time.Duration
				for i := 0; i < b.N; i++ {
					ret, d, err := o.Program().Benchmark(c.pkt, 1, nil)
					if err != nil || ret != c.want {
						b.Fatalf("ret %d err %v", ret, err)
					}
					total += d
				}
				per = total / time.Duration(b.N)
			} else {
				ret, d, err := o.Program().Benchmark(c.pkt, b.N, nil)
				if err != nil || ret != c.want {
					b.Fatalf("ret %d err %v", ret, err)
				}
				per = d
			}
			b.ReportMetric(float64(per.Nanoseconds()), "ns/pkt")
			b.ReportMetric(1e3/float64(per.Nanoseconds()), "Mpps/core")
		})
	}
}

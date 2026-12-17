package loader

import (
	"errors"
	"os"
	"os/exec"
	"testing"

	"github.com/cilium/ebpf"
)

const (
	xdpDrop = 1
	xdpPass = 2
	xdpTX   = 3
)

// requireBPF skips when the process may not load BPF, unless SHIELD_REQUIRE_BPF=1
// (set by `make test`), where a missing privilege is a failure, not a skip.
func requireBPF(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if errors.Is(err, os.ErrPermission) && os.Getenv("SHIELD_REQUIRE_BPF") != "1" {
		t.Skipf("no BPF privileges: %v", err)
	}
	t.Fatal(err)
}

// requireLab skips tests that change network interfaces unless they run in
// the throwaway test container (SHIELD_LAB=1, set by `make docker-test`).
func requireLab(t *testing.T) {
	t.Helper()
	if os.Getenv("SHIELD_LAB") != "1" {
		t.Skip("needs the lab container (SHIELD_LAB=1)")
	}
}

func load(t *testing.T, c Config) *Objects {
	t.Helper()
	o, err := Load()
	requireBPF(t, err)
	t.Cleanup(func() { o.Close() })
	if _, err := o.Apply(c, nil); err != nil {
		t.Fatal(err)
	}
	return o
}

// run sends one packet and returns the XDP action and the reason counted.
func run(t *testing.T, o *Objects, pkt []byte) (uint32, int) {
	t.Helper()
	before, err := o.Stats()
	if err != nil {
		t.Fatal(err)
	}
	ret, err := o.Program().Run(&ebpf.RunOptions{Data: pkt})
	if err != nil {
		t.Fatal(err)
	}
	after, _ := o.Stats()
	reason := -1
	for i := range after {
		if after[i].Packets != before[i].Packets {
			if reason != -1 {
				t.Fatalf("two reasons counted for one packet: %s and %s", ReasonNames[reason], ReasonNames[i])
			}
			reason = i
		}
	}
	return ret, reason
}

func expect(t *testing.T, o *Objects, name string, pkt []byte, wantRet uint32, wantReason Reason) {
	t.Helper()
	ret, r := run(t, o, pkt)
	if ret != wantRet || r != int(wantReason) {
		got := "none"
		if r >= 0 {
			got = ReasonNames[r]
		}
		t.Errorf("%s: got ret=%d reason=%s, want ret=%d reason=%s", name, ret, got, wantRet, ReasonNames[wantReason])
	}
}

func TestParse(t *testing.T) {
	o := load(t, Config{Mode: ModeEnforce})

	v4 := func(proto byte, l4 []byte) []byte {
		return eth(ethIPv4, ipv4("198.51.100.7", "203.0.113.1", proto, l4))
	}
	v6 := func(nh byte, l4 []byte) []byte {
		return eth(ethIPv6, ipv6("2001:db8:1::7", "2001:db8:2::1", nh, l4))
	}

	cases := []struct {
		name   string
		pkt    []byte
		ret    uint32
		reason Reason
	}{
		{"v4 tcp syn", v4(pTCP, tcp(40000, 443, fSYN)), xdpPass, shieldReasonREASON_PASS},
		{"v4 tcp ack+psh", v4(pTCP, tcp(40000, 443, fACK|fPSH)), xdpPass, shieldReasonREASON_PASS},
		{"v4 tcp with options", v4(pTCP, tcp(40000, 443, fSYN, 2, 4, 5, 0xb4, 1, 3, 3, 7)), xdpPass, shieldReasonREASON_PASS},
		{"v4 udp", v4(pUDP, udp(5353, 53, []byte("hi"))), xdpPass, shieldReasonREASON_PASS},
		{"v4 icmp", v4(pICMP, icmpEcho()), xdpPass, shieldReasonREASON_PASS},
		{"v4 gre (other proto)", v4(47, make([]byte, 8)), xdpPass, shieldReasonREASON_PASS},
		{"vlan v4 tcp", vlanEth(10, ethIPv4, ipv4("198.51.100.7", "203.0.113.1", pTCP, tcp(1, 2, fSYN))), xdpPass, shieldReasonREASON_PASS},
		{"v6 tcp", v6(pTCP, tcp(40000, 443, fSYN)), xdpPass, shieldReasonREASON_PASS},
		{"v6 udp", v6(pUDP, udp(1000, 53, nil)), xdpPass, shieldReasonREASON_PASS},
		{"v6 icmpv6", v6(pICMPv6, icmpEcho()), xdpPass, shieldReasonREASON_PASS},
		{"v6 hop+dst opts then tcp", v6(0, append([]byte{60, 0, 1, 4, 0, 0, 0, 0}, append([]byte{pTCP, 0, 1, 4, 0, 0, 0, 0}, tcp(1, 80, fSYN)...)...)), xdpPass, shieldReasonREASON_PASS},
		{"arp", eth(ethARP, make([]byte, 28)), xdpPass, shieldReasonREASON_PASS_NONIP},

		{"v4 truncated (tot_len > frame)", func() []byte { p := v4(pTCP, tcp(1, 2, fSYN)); be16(p[16:], 1500); return p }(), xdpDrop, shieldReasonREASON_DROP_MALFORMED},
		{"v4 ihl < 5", func() []byte { p := v4(pUDP, udp(1, 2, nil)); p[14] = 0x44; return p }(), xdpDrop, shieldReasonREASON_DROP_MALFORMED},
		{"tcp doff < 5", func() []byte { p := v4(pTCP, tcp(1, 2, fSYN)); p[14+20+12] = 0x40; return p }(), xdpDrop, shieldReasonREASON_DROP_MALFORMED},
		{"udp len < 8", func() []byte { p := v4(pUDP, udp(1, 2, nil)); be16(p[14+20+4:], 4); return p }(), xdpDrop, shieldReasonREASON_DROP_MALFORMED},
		{"v6 payload_len > frame", func() []byte { p := v6(pUDP, udp(1, 2, nil)); be16(p[14+4:], 1400); return p }(), xdpDrop, shieldReasonREASON_DROP_MALFORMED},
		{"vlan truncated", eth(ethVLAN, []byte{0, 1}), xdpDrop, shieldReasonREASON_DROP_MALFORMED},

		{"tcp syn+fin", v4(pTCP, tcp(1, 2, fSYN|fFIN)), xdpDrop, shieldReasonREASON_DROP_INVALID},
		{"tcp syn+rst", v4(pTCP, tcp(1, 2, fSYN|fRST)), xdpDrop, shieldReasonREASON_DROP_INVALID},
		{"tcp null scan", v4(pTCP, tcp(1, 2, 0)), xdpDrop, shieldReasonREASON_DROP_INVALID},
		{"tcp xmas", v4(pTCP, tcp(1, 2, fFIN|fPSH|fURG)), xdpDrop, shieldReasonREASON_DROP_INVALID},
		{"tcp dport 0", v4(pTCP, tcp(1, 0, fSYN)), xdpDrop, shieldReasonREASON_DROP_INVALID},
		{"v4 loopback source", eth(ethIPv4, ipv4("127.0.0.1", "203.0.113.1", pUDP, udp(1, 2, nil))), xdpDrop, shieldReasonREASON_DROP_INVALID},
		{"v4 multicast source", eth(ethIPv4, ipv4("224.0.0.5", "203.0.113.1", pUDP, udp(1, 2, nil))), xdpDrop, shieldReasonREASON_DROP_INVALID},
		{"v6 multicast source", eth(ethIPv6, ipv6("ff02::1", "2001:db8::1", pUDP, udp(1, 2, nil))), xdpDrop, shieldReasonREASON_DROP_INVALID},
		{"v6 routing header type 0", v6(43, append([]byte{pTCP, 0, 0, 0, 0, 0, 0, 0}, tcp(1, 2, fSYN)...)), xdpDrop, shieldReasonREASON_DROP_INVALID},
		{"v6 too many ext headers", v6(60, func() []byte {
			var b []byte
			for i := 0; i < 7; i++ {
				b = append(b, 60, 0, 1, 4, 0, 0, 0, 0)
			}
			return append(b, tcp(1, 2, fSYN)...)
		}()), xdpDrop, shieldReasonREASON_DROP_INVALID},

		{"v4 non-first fragment", func() []byte { p := v4(pUDP, make([]byte, 16)); be16(p[14+6:], 100); return p }(), xdpPass, shieldReasonREASON_PASS},
		{"v6 non-first fragment", v6(44, append([]byte{pUDP, 0, 0, 0x50, 0, 0, 0, 1}, make([]byte, 16)...)), xdpPass, shieldReasonREASON_PASS},
	}
	for _, c := range cases {
		expect(t, o, c.name, c.pkt, c.ret, c.reason)
	}
}

func TestMonitorModePassesEverything(t *testing.T) {
	o := load(t, Config{Mode: ModeMonitor})
	pkt := eth(ethIPv4, ipv4("198.51.100.7", "203.0.113.1", pTCP, tcp(1, 2, fSYN|fFIN)))
	expect(t, o, "invalid in monitor", pkt, xdpPass, shieldReasonREASON_DROP_INVALID)
}

func TestUnconfiguredFailsOpen(t *testing.T) {
	o, err := Load()
	requireBPF(t, err)
	defer o.Close()
	// Zeroed config = monitor mode: even garbage passes.
	pkt := eth(ethIPv4, ipv4("127.0.0.1", "203.0.113.1", pTCP, tcp(1, 2, 0)))
	if ret, _ := run(t, o, pkt); ret != xdpPass {
		t.Fatalf("ret = %d, want pass", ret)
	}
}

func TestConfigSwapIsAtomic(t *testing.T) {
	o := load(t, Config{Mode: ModeMonitor})
	_, s1, _ := o.ActiveConfig()
	if _, err := o.Apply(Config{Mode: ModeEnforce, SshPort: 22}, nil); err != nil {
		t.Fatal(err)
	}
	c, s2, _ := o.ActiveConfig()
	if s1 == s2 || c.Mode != ModeEnforce || c.SshPort != 22 {
		t.Fatalf("slot %d->%d, config %+v", s1, s2, c)
	}
}

func TestProtoStats(t *testing.T) {
	o := load(t, Config{Mode: ModeEnforce})
	run(t, o, eth(ethIPv4, ipv4("198.51.100.7", "203.0.113.1", pUDP, udp(1, 53, nil))))
	ps, err := o.ProtoStats()
	if err != nil {
		t.Fatal(err)
	}
	if ps[shieldProtoIdxPROTO_UDP].Packets != 1 || ps[shieldProtoIdxPROTO_UDP].Bytes != 42 {
		t.Fatalf("udp counter = %+v", ps[shieldProtoIdxPROTO_UDP])
	}
}

// TestAttachDetach attaches to a veth inside the test's network namespace
// (the dev container), never to a host interface.
func TestAttachDetach(t *testing.T) {
	requireLab(t)
	o := load(t, Config{Mode: ModeMonitor})
	if out, err := exec.Command("ip", "link", "add", "shtest0", "type", "veth", "peer", "name", "shtest1").CombinedOutput(); err != nil {
		if os.Getenv("SHIELD_REQUIRE_BPF") != "1" {
			t.Skipf("cannot create veth: %s", out)
		}
		t.Fatalf("create veth: %s", out)
	}
	defer exec.Command("ip", "link", "del", "shtest0").Run()

	l, mode, err := Attach(o.Program(), "shtest0", "native", true)
	if err != nil {
		t.Fatal(err)
	}
	if mode != "native" {
		t.Errorf("veth should support native XDP, got %s", mode)
	}
	if _, _, err := Attach(o.Program(), "shtest0", "native", true); !errors.Is(err, ErrXDPInUse) {
		t.Errorf("second attach: err = %v, want ErrXDPInUse", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l2, _, err := Attach(o.Program(), "shtest0", "generic", false)
	if err != nil {
		t.Fatalf("re-attach after detach: %v", err)
	}
	l2.Close()

	if _, _, err := Attach(o.Program(), "does-not-exist0", "native", true); err == nil {
		t.Error("attach to missing interface succeeded")
	}
}

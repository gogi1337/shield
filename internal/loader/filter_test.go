package loader

import (
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

func v4pkt(src string, proto byte, l4 []byte) []byte {
	return eth(ethIPv4, ipv4(src, "203.0.113.1", proto, l4))
}

func v6pkt(src string, proto byte, l4 []byte) []byte {
	return eth(ethIPv6, ipv6(src, "2001:db8:ffff::1", proto, l4))
}

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestAllowlistBypassesEverything(t *testing.T) {
	o := load(t, Config{Mode: ModeEnforce, Flags: FlagDropUnlisted, SrcPps: 1, SynPps: 1})
	if err := o.Allow(pfx("192.0.2.0/24"), ListAllow); err != nil {
		t.Fatal(err)
	}
	if err := o.Block(pfx("192.0.2.10/32"), 0); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		expect(t, o, "allowlisted, unlisted port, over limit, also blocked", v4pkt("192.0.2.10", pTCP, tcp(1000, 9999, fSYN)), xdpPass, shieldReasonREASON_ALLOW)
	}
	expect(t, o, "allowlisted invalid flags", v4pkt("192.0.2.10", pTCP, tcp(1000, 22, 0)), xdpPass, shieldReasonREASON_ALLOW)
	if err := o.Allow(pfx("2001:db8:aaaa::/48"), ListAllow); err != nil {
		t.Fatal(err)
	}
	expect(t, o, "v6 allowlisted", v6pkt("2001:db8:aaaa:1::5", pUDP, udp(1, 9999, nil)), xdpPass, shieldReasonREASON_ALLOW)
	expect(t, o, "v4 not allowlisted, unlisted port", v4pkt("198.51.100.1", pTCP, tcp(1000, 9999, fSYN)), xdpDrop, shieldReasonREASON_DROP_PORT)

	got, err := o.AllowEntries()
	if err != nil || got[pfx("192.0.2.0/24")] != ListAllow || got[pfx("2001:db8:aaaa::/48")] != ListAllow {
		t.Fatalf("AllowEntries = %v, %v", got, err)
	}
	if err := o.Unallow(pfx("192.0.2.0/24")); err != nil {
		t.Fatal(err)
	}
	expect(t, o, "after unallow, still blocked", v4pkt("192.0.2.10", pTCP, tcp(1000, 22, fSYN)), xdpDrop, shieldReasonREASON_DROP_BLOCK)
}

func TestBlocklistAndExpiry(t *testing.T) {
	o := load(t, Config{Mode: ModeEnforce})
	if err := o.Block(pfx("198.51.100.0/24"), 0); err != nil {
		t.Fatal(err)
	}
	if err := o.Block(pfx("2001:db8:bad::/48"), 0); err != nil {
		t.Fatal(err)
	}
	if err := o.Block(pfx("203.0.113.50/32"), 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	expect(t, o, "v4 blocked prefix", v4pkt("198.51.100.77", pUDP, udp(1, 53, nil)), xdpDrop, shieldReasonREASON_DROP_BLOCK)
	expect(t, o, "v6 blocked prefix", v6pkt("2001:db8:bad:7::1", pUDP, udp(1, 53, nil)), xdpDrop, shieldReasonREASON_DROP_BLOCK)
	expect(t, o, "v6 outside prefix", v6pkt("2001:db8:bae::1", pUDP, udp(1, 53, nil)), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "temporary block active", v4pkt("203.0.113.50", pUDP, udp(1, 53, nil)), xdpDrop, shieldReasonREASON_DROP_BLOCK)
	time.Sleep(80 * time.Millisecond)
	expect(t, o, "temporary block expired (kernel checks expiry)", v4pkt("203.0.113.50", pUDP, udp(1, 53, nil)), xdpPass, shieldReasonREASON_PASS)

	n, err := o.PurgeExpiredBlocks()
	if err != nil || n != 1 {
		t.Fatalf("purge = %d, %v; want 1", n, err)
	}
	bs, _ := o.Blocks()
	if len(bs) != 2 {
		t.Fatalf("blocks after purge = %v", bs)
	}
	if err := o.Unblock(pfx("198.51.100.0/24")); err != nil {
		t.Fatal(err)
	}
	expect(t, o, "after unblock", v4pkt("198.51.100.77", pUDP, udp(1, 53, nil)), xdpPass, shieldReasonREASON_PASS)
	if err := o.Block(netip.Prefix{}, 0); err == nil {
		t.Error("invalid prefix accepted")
	}
}

func TestFragments(t *testing.T) {
	frag := func() []byte { p := v4pkt("198.51.100.7", pUDP, make([]byte, 16)); be16(p[14+6:], 100); return p }
	o := load(t, Config{Mode: ModeEnforce})
	expect(t, o, "fragments pass by default", frag(), xdpPass, shieldReasonREASON_PASS)
	o = load(t, Config{Mode: ModeEnforce, Flags: FlagDropFragments})
	expect(t, o, "fragments dropped", frag(), xdpDrop, shieldReasonREASON_DROP_FRAGMENT)
	expect(t, o, "v6 fragment dropped", v6pkt("2001:db8::7", 44, append([]byte{pUDP, 0, 0, 0x50, 0, 0, 0, 1}, make([]byte, 16)...)), xdpDrop, shieldReasonREASON_DROP_FRAGMENT)
}

func TestPortFilter(t *testing.T) {
	o, err := Load()
	requireBPF(t, err)
	defer o.Close()
	ports := []Port{{Proto: pTCP, Port: 25565}, {Proto: pUDP, Port: 19132}, {Proto: pTCP, Port: 443, ProxyOnly: true}}
	if _, err := o.Apply(Config{Mode: ModeEnforce, Flags: FlagDropUnlisted, SshPort: 2222}, ports); err != nil {
		t.Fatal(err)
	}
	if err := o.Allow(pfx("173.245.48.0/20"), ListProxy); err != nil {
		t.Fatal(err)
	}
	expect(t, o, "listed tcp", v4pkt("198.51.100.7", pTCP, tcp(1, 25565, fSYN)), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "listed udp", v4pkt("198.51.100.7", pUDP, udp(1, 19132, nil)), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "ssh always open", v4pkt("198.51.100.7", pTCP, tcp(1, 2222, fSYN)), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "udp on tcp-only port", v4pkt("198.51.100.7", pUDP, udp(1, 25565, nil)), xdpDrop, shieldReasonREASON_DROP_PORT)
	expect(t, o, "unlisted", v4pkt("198.51.100.7", pTCP, tcp(1, 8080, fSYN)), xdpDrop, shieldReasonREASON_DROP_PORT)
	expect(t, o, "icmp not port filtered", v4pkt("198.51.100.7", pICMP, icmpEcho()), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "proxy-only port, direct", v4pkt("198.51.100.7", pTCP, tcp(1, 443, fSYN)), xdpDrop, shieldReasonREASON_DROP_PROXY_ONLY)
	expect(t, o, "proxy-only port, via proxy", v4pkt("173.245.50.1", pTCP, tcp(1, 443, fSYN)), xdpPass, shieldReasonREASON_PASS)

	ps, err := o.PortStats()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[[2]int]uint64{}
	for _, p := range ps {
		seen[[2]int{int(p.Proto), int(p.Port)}] = p.Packets
	}
	if seen[[2]int{pTCP, 25565}] != 1 || seen[[2]int{pTCP, 0}] != 2 || seen[[2]int{pUDP, 0}] != 1 {
		t.Errorf("port stats = %v", seen)
	}

	// Reload with different ports: old slot's ports must be gone.
	if _, err := o.Apply(Config{Mode: ModeEnforce, Flags: FlagDropUnlisted, SshPort: 22}, []Port{{Proto: pTCP, Port: 8080}}); err != nil {
		t.Fatal(err)
	}
	expect(t, o, "new port open after reload", v4pkt("198.51.100.7", pTCP, tcp(1, 8080, fSYN)), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "old port closed after reload", v4pkt("198.51.100.7", pTCP, tcp(1, 25565, fSYN)), xdpDrop, shieldReasonREASON_DROP_PORT)
	if ap, _ := o.ActivePorts(); len(ap) != 1 {
		t.Errorf("active ports = %v", ap)
	}
	var n int
	var k shieldPortKey
	var v uint32
	for it := o.Ports.Iterate(); it.Next(&k, &v); {
		n++
	}
	if n != 1 {
		t.Errorf("ports map has %d entries, want 1 (stale slot not cleaned)", n)
	}
}

func TestPerSourceRateLimit(t *testing.T) {
	o := load(t, Config{Mode: ModeEnforce, SrcPps: 5, SrcBurst: 5})
	for i := 0; i < 5; i++ {
		expect(t, o, "within burst", v4pkt("198.51.100.7", pUDP, udp(1, 53, nil)), xdpPass, shieldReasonREASON_PASS)
	}
	expect(t, o, "over burst", v4pkt("198.51.100.7", pUDP, udp(1, 53, nil)), xdpDrop, shieldReasonREASON_DROP_RATE_SRC)
	expect(t, o, "other source unaffected", v4pkt("198.51.100.8", pUDP, udp(1, 53, nil)), xdpPass, shieldReasonREASON_PASS)

	// Age the bucket by one second: it refills.
	k := shieldSrcKey{Family: 4}
	copy(k.Addr[:], []byte{198, 51, 100, 7})
	var st shieldSrcState
	if err := o.RateSrc.Lookup(k, &st); err != nil {
		t.Fatal(err)
	}
	st.Pkt.LastNs -= uint64(time.Second)
	if err := o.RateSrc.Update(k, st, ebpf.UpdateExist); err != nil {
		t.Fatal(err)
	}
	expect(t, o, "after refill", v4pkt("198.51.100.7", pUDP, udp(1, 53, nil)), xdpPass, shieldReasonREASON_PASS)

	srcs, err := o.Sources()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range srcs {
		if s.Prefix == pfx("198.51.100.7/32") {
			found = true
			if s.Packets != 7 || s.Drops != 1 {
				t.Errorf("source stats = %+v", s)
			}
		}
	}
	if !found {
		t.Errorf("source not tracked: %v", srcs)
	}
}

func TestIPv6SourcesGroupedBy64(t *testing.T) {
	o := load(t, Config{Mode: ModeEnforce, SrcPps: 2})
	expect(t, o, "a", v6pkt("2001:db8:1:2::1", pUDP, udp(1, 53, nil)), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "b same /64", v6pkt("2001:db8:1:2::ffff", pUDP, udp(1, 53, nil)), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "c same /64 over limit", v6pkt("2001:db8:1:2:aaaa::9", pUDP, udp(1, 53, nil)), xdpDrop, shieldReasonREASON_DROP_RATE_SRC)
	expect(t, o, "other /64", v6pkt("2001:db8:1:3::1", pUDP, udp(1, 53, nil)), xdpPass, shieldReasonREASON_PASS)
	srcs, _ := o.Sources()
	ok := false
	for _, s := range srcs {
		ok = ok || s.Prefix == pfx("2001:db8:1:2::/64")
	}
	if !ok {
		t.Errorf("sources = %v", srcs)
	}
}

func TestSynLimit(t *testing.T) {
	o := load(t, Config{Mode: ModeEnforce, SynPps: 2})
	syn := v4pkt("198.51.100.7", pTCP, tcp(1, 443, fSYN))
	ack := v4pkt("198.51.100.7", pTCP, tcp(1, 443, fACK))
	expect(t, o, "syn 1", syn, xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "syn 2", syn, xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "syn 3", syn, xdpDrop, shieldReasonREASON_DROP_RATE_SYN)
	expect(t, o, "ack not syn-limited", ack, xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "syn+ack not syn-limited", v4pkt("198.51.100.7", pTCP, tcp(1, 443, fSYN|fACK)), xdpPass, shieldReasonREASON_PASS)
	if sc, err := o.SynStats(); err != nil || sc.Packets != 3 {
		t.Errorf("SYN counter = %+v, %v; want 3 (SYN+ACK and ACK not counted)", sc, err)
	}
}

func TestGlobalLimit(t *testing.T) {
	var c Config
	c.Mode = ModeEnforce
	c.GlobalPps[shieldProtoIdxPROTO_UDP] = 3
	o := load(t, c)
	for i := 1; i <= 3; i++ {
		expect(t, o, "udp under global", v4pkt("198.51.100."+string(rune('0'+i)), pUDP, udp(1, 53, nil)), xdpPass, shieldReasonREASON_PASS)
	}
	expect(t, o, "udp over global (new source)", v4pkt("198.51.100.9", pUDP, udp(1, 53, nil)), xdpDrop, shieldReasonREASON_DROP_RATE_GLOBAL)
	expect(t, o, "tcp has its own bucket", v4pkt("198.51.100.9", pTCP, tcp(1, 53, fSYN)), xdpPass, shieldReasonREASON_PASS)
}

func TestTrustedProxySkipsPerSourceLimits(t *testing.T) {
	var c Config
	c.Mode = ModeEnforce
	c.SrcPps = 1
	c.GlobalPps[shieldProtoIdxPROTO_TCP] = 4
	o := load(t, c)
	if err := o.Allow(pfx("173.245.48.0/20"), ListProxy); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		expect(t, o, "proxy, no per-source limit", v4pkt("173.245.48.1", pTCP, tcp(1, 443, fACK)), xdpPass, shieldReasonREASON_PASS)
	}
	expect(t, o, "proxy still under global limit", v4pkt("173.245.48.1", pTCP, tcp(1, 443, fACK)), xdpDrop, shieldReasonREASON_DROP_RATE_GLOBAL)
	expect(t, o, "proxy invalid packets still dropped", v4pkt("173.245.48.1", pTCP, tcp(1, 443, 0)), xdpDrop, shieldReasonREASON_DROP_INVALID)
}

func TestMonitorModeCountsRateDrops(t *testing.T) {
	o := load(t, Config{Mode: ModeMonitor, SrcPps: 1})
	expect(t, o, "first", v4pkt("198.51.100.7", pUDP, udp(1, 53, nil)), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "would drop", v4pkt("198.51.100.7", pUDP, udp(1, 53, nil)), xdpPass, shieldReasonREASON_DROP_RATE_SRC)
}

func TestRateLimitEvents(t *testing.T) {
	o := load(t, Config{Mode: ModeEnforce, SrcPps: 1})
	rd, err := o.EventReader()
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()
	for i := 0; i < 10; i++ {
		run(t, o, v6pkt("2001:db8:5:6::1", pUDP, udp(1, 53, nil)))
	}
	rd.SetDeadline(time.Now().Add(time.Second))
	rec, err := rd.Read()
	if err != nil {
		t.Fatal(err)
	}
	ev, err := ParseEvent(rec.RawSample)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Source != pfx("2001:db8:5:6::/64") || ev.Reason != int(shieldReasonREASON_DROP_RATE_SRC) || ev.Drops != 1 {
		t.Fatalf("event = %+v", ev)
	}
	// At most one event per source per second.
	rd.SetDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := rd.Read(); err == nil {
		t.Fatal("second event within one second")
	}
}

func TestRepliesToOutgoingConnections(t *testing.T) {
	var c Config
	c.Mode = ModeEnforce
	c.Flags = FlagDropUnlisted
	c.SrcPps = 2
	c.EphLo, c.EphHi = 32768, 60999
	c.GlobalPps[shieldProtoIdxPROTO_UDP] = 8
	o, err := Load()
	requireBPF(t, err)
	defer o.Close()
	if _, err := o.Apply(c, []Port{{Proto: pTCP, Port: 25565}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		expect(t, o, "download segment (ACK to ephemeral port), not per-source limited", v4pkt("192.0.2.80", pTCP, tcp(443, 45000, fACK)), xdpPass, shieldReasonREASON_PASS)
	}
	expect(t, o, "SYN+ACK reply", v4pkt("192.0.2.81", pTCP, tcp(443, 45001, fSYN|fACK)), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "DNS answer", v4pkt("192.0.2.53", pUDP, udp(53, 50000, nil)), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "DHCP offer", v4pkt("192.0.2.1", pUDP, udp(67, 68, nil)), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "SYN to unlisted ephemeral port", v4pkt("198.51.100.7", pTCP, tcp(1234, 45000, fSYN)), xdpDrop, shieldReasonREASON_DROP_PORT)
	expect(t, o, "UDP to unlisted low port", v4pkt("198.51.100.7", pUDP, udp(1234, 9999, nil)), xdpDrop, shieldReasonREASON_DROP_PORT)
	expect(t, o, "ACK to unlisted low port passes to the stack", v4pkt("198.51.100.7", pTCP, tcp(1234, 9999, fACK)), xdpPass, shieldReasonREASON_PASS)
	// Service ports are never "replies", even with ACK: per-source limits apply.
	expect(t, o, "service 1", v4pkt("198.51.100.9", pTCP, tcp(1234, 25565, fACK)), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "service 2", v4pkt("198.51.100.9", pTCP, tcp(1234, 25565, fACK)), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "service 3 over limit", v4pkt("198.51.100.9", pTCP, tcp(1234, 25565, fACK)), xdpDrop, shieldReasonREASON_DROP_RATE_SRC)
	// Replies are still visible per source, and still under global limits.
	srcs, _ := o.Sources()
	seen := false
	for _, s := range srcs {
		if s.Prefix == pfx("192.0.2.80/32") && s.Packets == 5 && s.Drops == 0 {
			seen = true
		}
	}
	if !seen {
		t.Errorf("reply source not counted: %v", srcs)
	}
	for i := 0; i < 8; i++ {
		run(t, o, v4pkt("192.0.2.53", pUDP, udp(53, 50001, nil)))
	}
	expect(t, o, "UDP replies over the global limit", v4pkt("192.0.2.53", pUDP, udp(53, 50002, nil)), xdpDrop, shieldReasonREASON_DROP_RATE_GLOBAL)
}

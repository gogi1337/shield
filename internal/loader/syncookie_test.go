package loader

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os/exec"
	"testing"

	"github.com/cilium/ebpf"
)

func synOpts() []byte { return []byte{2, 4, 0x05, 0xb4, 1, 1, 4, 2} } // MSS 1460, NOP, NOP, SACK-perm

func runOut(t *testing.T, o *Objects, pkt []byte) (uint32, []byte) {
	t.Helper()
	opts := &ebpf.RunOptions{Data: pkt, DataOut: make([]byte, 512)}
	ret, err := o.Program().Run(opts)
	if err != nil {
		t.Fatal(err)
	}
	return ret, opts.DataOut
}

func cookieObjects(t *testing.T, mode uint32) *Objects {
	t.Helper()
	if !SynCookieSupported() {
		t.Skip("kernel lacks XDP SYN-cookie helpers")
	}
	o, err := Load()
	requireBPF(t, err)
	t.Cleanup(func() { o.Close() })
	ports := []Port{{Proto: pTCP, Port: 25565, SynCookie: true}, {Proto: pTCP, Port: 80}}
	if _, err := o.Apply(Config{Mode: mode, Flags: FlagSynCookie}, ports); err != nil {
		t.Fatal(err)
	}
	return o
}

// checkSum verifies a ones'-complement checksum over b (with optional pseudo header sum).
func checkSum(b []byte, initial uint32) bool { return csum(b, initial) == 0 }

func pseudo(src, dst []byte, l4len int) uint32 {
	ph := append(append(append([]byte(nil), src...), dst...), 0, pTCP, 0, 0)
	if len(src) == 16 {
		ph = append(append(append([]byte(nil), src...), dst...), 0, 0, 0, 0, 0, 0, 0, pTCP)
		binary.BigEndian.PutUint32(ph[32:], uint32(l4len))
	} else {
		be16(ph[10:], uint16(l4len))
	}
	var s uint32
	for i := 0; i+1 < len(ph); i += 2 {
		s += uint32(binary.BigEndian.Uint16(ph[i:]))
	}
	return s
}

func TestSynCookieIPv4(t *testing.T) {
	o := cookieObjects(t, ModeEnforce)
	syn := v4pkt("198.51.100.7", pTCP, tcp(40000, 25565, fSYN, synOpts()...))
	ret, out := runOut(t, o, syn)
	if ret != xdpTX {
		t.Fatalf("SYN: ret = %d, want XDP_TX", ret)
	}
	if len(out) != 14+20+24 {
		t.Fatalf("SYN-ACK length = %d", len(out))
	}
	if !bytes.Equal(out[0:6], macA) || !bytes.Equal(out[6:12], macB) {
		t.Error("MACs not swapped")
	}
	ip, th := out[14:34], out[34:58]
	if !checkSum(ip, 0) {
		t.Error("bad IPv4 checksum")
	}
	if !bytes.Equal(ip[12:16], []byte{203, 0, 113, 1}) || !bytes.Equal(ip[16:20], []byte{198, 51, 100, 7}) {
		t.Errorf("addresses not swapped: % x", ip[12:20])
	}
	if !checkSum(th, pseudo(ip[12:16], ip[16:20], 24)) {
		t.Error("bad TCP checksum")
	}
	if binary.BigEndian.Uint16(th[0:]) != 25565 || binary.BigEndian.Uint16(th[2:]) != 40000 {
		t.Error("ports not swapped")
	}
	if th[13] != fSYN|fACK {
		t.Errorf("flags = %#x", th[13])
	}
	if binary.BigEndian.Uint32(th[8:]) != 1001 {
		t.Errorf("ack = %d, want 1001", binary.BigEndian.Uint32(th[8:]))
	}
	if th[20] != 2 || th[21] != 4 || binary.BigEndian.Uint16(th[22:]) == 0 || binary.BigEndian.Uint16(th[22:]) > 1460 {
		t.Errorf("MSS option = % x", th[20:24])
	}
	cookie := binary.BigEndian.Uint32(th[4:])

	ack := func(ackSeq uint32) []byte {
		l4 := tcp(40000, 25565, fACK)
		binary.BigEndian.PutUint32(l4[4:], 1001)
		binary.BigEndian.PutUint32(l4[8:], ackSeq)
		return v4pkt("198.51.100.7", pTCP, l4)
	}
	expect(t, o, "valid cookie ACK", ack(cookie+1), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "forged ACK", ack(cookie+12345), xdpDrop, shieldReasonREASON_DROP_SYNCOOKIE)
	expect(t, o, "SYN to port without cookies", v4pkt("198.51.100.7", pTCP, tcp(40000, 80, fSYN, synOpts()...)), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "ACK to port without cookies", v4pkt("198.51.100.7", pTCP, tcp(40000, 80, fACK)), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "RST not cookie-checked", v4pkt("198.51.100.7", pTCP, tcp(40000, 25565, fRST)), xdpPass, shieldReasonREASON_PASS)
}

func TestSynCookieIPv6(t *testing.T) {
	o := cookieObjects(t, ModeEnforce)
	syn := v6pkt("2001:db8:1::7", pTCP, tcp(40000, 25565, fSYN, synOpts()...))
	ret, out := runOut(t, o, syn)
	if ret != xdpTX {
		t.Fatalf("SYN: ret = %d, want XDP_TX", ret)
	}
	if len(out) != 14+40+24 {
		t.Fatalf("SYN-ACK length = %d", len(out))
	}
	ip, th := out[14:54], out[54:78]
	if binary.BigEndian.Uint16(ip[4:]) != 24 || ip[6] != pTCP {
		t.Errorf("IPv6 header = % x", ip[:8])
	}
	if !checkSum(th, pseudo(ip[8:24], ip[24:40], 24)) {
		t.Error("bad TCP checksum")
	}
	if th[13] != fSYN|fACK {
		t.Errorf("flags = %#x", th[13])
	}
	cookie := binary.BigEndian.Uint32(th[4:])
	ack := func(ackSeq uint32) []byte {
		l4 := tcp(40000, 25565, fACK)
		binary.BigEndian.PutUint32(l4[4:], 1001)
		binary.BigEndian.PutUint32(l4[8:], ackSeq)
		return v6pkt("2001:db8:1::7", pTCP, l4)
	}
	expect(t, o, "valid cookie ACK", ack(cookie+1), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "forged ACK", ack(cookie^0xdeadbeef), xdpDrop, shieldReasonREASON_DROP_SYNCOOKIE)
}

func TestSynCookieVLANAndOptions(t *testing.T) {
	o := cookieObjects(t, ModeEnforce)
	syn := vlanEth(7, ethIPv4, ipv4("198.51.100.7", "203.0.113.1", pTCP, tcp(40000, 25565, fSYN)))
	ret, out := runOut(t, o, syn)
	if ret != xdpTX || len(out) != 18+20+24 || binary.BigEndian.Uint16(out[14:]) != 7 {
		t.Fatalf("VLAN SYN without options: ret=%d len=%d", ret, len(out))
	}
	// IPv4 options: not handled in XDP, passed on to the kernel/SYNPROXY.
	p := v4pkt("198.51.100.7", pTCP, tcp(40000, 25565, fSYN))
	ipopt := append(append(append([]byte(nil), p[:34]...), 1, 1, 1, 1), p[34:]...)
	ipopt[14] = 0x46
	be16(ipopt[16:], uint16(len(ipopt)-14))
	be16(ipopt[24:], 0)
	be16(ipopt[24:], csum(ipopt[14:38], 0))
	expect(t, o, "SYN with IP options passes", ipopt, xdpPass, shieldReasonREASON_PASS)
}

func TestSynCookieMonitorAndOff(t *testing.T) {
	o := cookieObjects(t, ModeMonitor)
	syn := v4pkt("198.51.100.7", pTCP, tcp(40000, 25565, fSYN, synOpts()...))
	expect(t, o, "monitor: counted, passed", syn, xdpPass, shieldReasonREASON_SYNCOOKIE_SENT)

	if _, err := o.Apply(Config{Mode: ModeEnforce}, []Port{{Proto: pTCP, Port: 25565, SynCookie: true}}); err != nil {
		t.Fatal(err)
	}
	expect(t, o, "flag off: normal pass", syn, xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "flag off: ACK not checked", v4pkt("198.51.100.7", pTCP, tcp(40000, 25565, fACK)), xdpPass, shieldReasonREASON_PASS)
}

func TestCompatProgramHasNoCookies(t *testing.T) {
	o, err := loadVariant(false)
	requireBPF(t, err)
	defer o.Close()
	if o.SynCookies {
		t.Fatal("compat variant claims SYN cookies")
	}
	if _, err := o.Apply(Config{Mode: ModeEnforce, Flags: FlagSynCookie}, []Port{{Proto: pTCP, Port: 25565, SynCookie: true}}); err != nil {
		t.Fatal(err)
	}
	expect(t, o, "compat: SYN passes", v4pkt("198.51.100.7", pTCP, tcp(40000, 25565, fSYN)), xdpPass, shieldReasonREASON_PASS)
	expect(t, o, "compat: still filters", v4pkt("198.51.100.7", pTCP, tcp(40000, 25565, 0)), xdpDrop, shieldReasonREASON_DROP_INVALID)
}

func TestEgress(t *testing.T) {
	e, err := LoadEgress()
	requireBPF(t, err)
	defer e.Close()
	for _, p := range [][]byte{
		v4pkt("203.0.113.1", pTCP, tcp(443, 40000, fACK)),
		v6pkt("2001:db8::1", pUDP, udp(53, 4000, nil)),
		eth(ethARP, make([]byte, 28)),
	} {
		ret, err := e.ShieldEgress.Run(&ebpf.RunOptions{Data: p})
		if err != nil {
			t.Fatal(err)
		}
		if int32(ret) != -1 {
			t.Fatalf("egress ret = %d, want TC_ACT_UNSPEC (-1)", int32(ret))
		}
	}
	st, err := e.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if st[shieldProtoIdxPROTO_TCP].Packets != 1 || st[shieldProtoIdxPROTO_UDP].Packets != 1 || st[shieldProtoIdxPROTO_NONIP].Packets != 1 {
		t.Fatalf("egress stats = %+v", st)
	}

	requireLab(t)
	if out, err := exec.Command("ip", "link", "add", "shtest2", "type", "veth", "peer", "name", "shtest3").CombinedOutput(); err != nil {
		t.Fatalf("create veth: %s", out)
	}
	defer exec.Command("ip", "link", "del", "shtest2").Run()
	l, err := e.Attach("shtest2")
	if errors.Is(err, ErrNoTCX) {
		t.Skip(err) // < 6.6: egress stats are off by design
	}
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}

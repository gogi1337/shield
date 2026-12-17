package loader

import (
	"encoding/binary"
	"net/netip"
)

// Minimal packet builders for BPF_PROG_TEST_RUN. Checksums are filled in
// where the code under test or the kernel helpers look at them.

var (
	macA = []byte{0x02, 0, 0, 0, 0, 0xa}
	macB = []byte{0x02, 0, 0, 0, 0, 0xb}
)

const (
	ethIPv4 = 0x0800
	ethIPv6 = 0x86dd
	ethARP  = 0x0806
	ethVLAN = 0x8100

	pTCP    = 6
	pUDP    = 17
	pICMP   = 1
	pICMPv6 = 58

	fFIN = 0x01
	fSYN = 0x02
	fRST = 0x04
	fPSH = 0x08
	fACK = 0x10
	fURG = 0x20
)

func be16(b []byte, v uint16) { binary.BigEndian.PutUint16(b, v) }

func eth(etype uint16, payload []byte) []byte {
	b := make([]byte, 14, 14+len(payload))
	copy(b, macB)
	copy(b[6:], macA)
	be16(b[12:], etype)
	return append(b, payload...)
}

func vlanEth(vid, etype uint16, payload []byte) []byte {
	b := eth(ethVLAN, nil)
	b = append(b, 0, 0, 0, 0)
	be16(b[14:], vid)
	be16(b[16:], etype)
	return append(b, payload...)
}

func csum(b []byte, initial uint32) uint16 {
	s := initial
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s > 0xffff {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func ipv4(src, dst string, proto byte, payload []byte) []byte {
	h := make([]byte, 20, 20+len(payload))
	h[0] = 0x45
	be16(h[2:], uint16(20+len(payload)))
	h[8] = 64
	h[9] = proto
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(h[12:], s[:])
	copy(h[16:], d[:])
	be16(h[10:], csum(h, 0))
	l4 := append([]byte(nil), payload...)
	if proto == pTCP || proto == pUDP {
		l4csum(l4, proto, s[:], d[:])
	}
	return append(h, l4...)
}

func ipv6(src, dst string, nh byte, payload []byte) []byte {
	h := make([]byte, 40, 40+len(payload))
	h[0] = 0x60
	be16(h[4:], uint16(len(payload)))
	h[6] = nh
	h[7] = 64
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(h[8:], s[:])
	copy(h[24:], d[:])
	return append(h, payload...)
}

// l4csum fills the TCP/UDP checksum using the pseudo header.
func l4csum(l4 []byte, proto byte, src, dst []byte) {
	off := 16
	if proto == pUDP {
		off = 6
	}
	if len(l4) < off+2 {
		return
	}
	l4[off], l4[off+1] = 0, 0
	ph := append(append(append([]byte(nil), src...), dst...), 0, proto, 0, 0)
	be16(ph[len(ph)-2:], uint16(len(l4)))
	var s uint32
	for i := 0; i+1 < len(ph); i += 2 {
		s += uint32(binary.BigEndian.Uint16(ph[i:]))
	}
	be16(l4[off:], csum(l4, s))
}

func tcp(sport, dport uint16, flags byte, opts ...byte) []byte {
	for len(opts)%4 != 0 {
		opts = append(opts, 0)
	}
	h := make([]byte, 20, 20+len(opts))
	be16(h, sport)
	be16(h[2:], dport)
	binary.BigEndian.PutUint32(h[4:], 1000) // seq
	h[12] = byte((20 + len(opts)) / 4 << 4)
	h[13] = flags
	be16(h[14:], 64240)
	return append(h, opts...)
}

func udp(sport, dport uint16, payload []byte) []byte {
	h := make([]byte, 8, 8+len(payload))
	be16(h, sport)
	be16(h[2:], dport)
	be16(h[4:], uint16(8+len(payload)))
	return append(h, payload...)
}

func icmpEcho() []byte { return []byte{8, 0, 0xf7, 0xff, 0, 0, 0, 0} }

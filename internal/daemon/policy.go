package daemon

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"

	"shield/internal/config"
	"shield/internal/detector"
	"shield/internal/loader"
)

// Protocol indexes of loader.Config.GlobalPps (same order as enum proto_idx).
const (
	protoOther = 0
	protoTCP   = 1
	protoUDP   = 2
	protoICMP  = 3
)

func scale(v uint32, div uint32) uint32 {
	if v == 0 { // 0 = unlimited stays unlimited
		return 0
	}
	if v/div == 0 {
		return 1
	}
	return v / div
}

// dataplaneConfig derives what the XDP program enforces from the file config
// and the current mitigation state:
//
//	NORMAL      configured limits
//	ELEVATED    per-source limits halved
//	MITIGATING  per-source limits halved, XDP SYN cookies (syn_cookies: auto)
//	HIGH_RISK   per-source limits /4, global UDP/ICMP /4, unlisted ports dropped
//	            (only if services are listed), SYN cookies
//	RECOVERY    like ELEVATED, until the engine returns to NORMAL
func dataplaneConfig(c *config.Config, st detector.State, cookiesSupported bool) loader.Config {
	lo, hi := ephemeralRange()
	lc := loader.Config{SshPort: uint32(c.Management.SSHPort), State: uint32(st), EphLo: lo, EphHi: hi}
	if c.Mode == "enforce" {
		lc.Mode = loader.ModeEnforce
	}
	if c.Fragments == "drop" {
		lc.Flags |= loader.FlagDropFragments
	}
	if c.DropUnlistedPorts {
		lc.Flags |= loader.FlagDropUnlisted
	}
	src, syn := c.Limits.PerSourcePPS, c.Limits.PerSourceSynPPS
	g := [5]uint32{}
	g[protoOther] = c.Limits.GlobalOtherPPS
	g[protoTCP] = c.Limits.GlobalTCPPPS
	g[protoUDP] = c.Limits.GlobalUDPPPS
	g[protoICMP] = c.Limits.GlobalICMPPPS

	switch st {
	case detector.Elevated, detector.Mitigating, detector.Recovery:
		src, syn = scale(src, 2), scale(syn, 2)
	case detector.HighRisk:
		src, syn = scale(src, 4), scale(syn, 4)
		g[protoUDP], g[protoICMP] = scale(g[protoUDP], 4), scale(g[protoICMP], 4)
		if len(c.Services) > 0 {
			lc.Flags |= loader.FlagDropUnlisted
		}
	}

	cookies := false
	switch c.SynCookies {
	case "always":
		cookies = true
	case "auto":
		cookies = st == detector.Mitigating || st == detector.HighRisk
	}
	if cookies && cookiesSupported {
		lc.Flags |= loader.FlagSynCookie
	}

	lc.SrcPps, lc.SynPps = src, syn
	lc.GlobalPps = g
	return lc
}

// servicePorts converts the services to dataplane ports.
func servicePorts(c *config.Config) []loader.Port {
	var out []loader.Port
	for _, s := range c.Services {
		p := loader.Port{Port: uint16(s.Port), ProxyOnly: c.IsProxyOnly(s.Port)}
		if s.Protocol == "tcp" {
			p.Proto = unix.IPPROTO_TCP
			p.SynCookie = s.SynCookiesFor()
		} else {
			p.Proto = unix.IPPROTO_UDP
		}
		out = append(out, p)
	}
	return out
}

// cookiePorts lists the TCP ports that take part in SYN cookies.
func cookiePorts(c *config.Config) []int {
	var out []int
	for _, s := range c.Services {
		if s.SynCookiesFor() {
			out = append(out, s.Port)
		}
	}
	return out
}

// ephemeralRange reads net.ipv4.ip_local_port_range (also used for IPv6).
func ephemeralRange() (uint16, uint16) {
	lo, hi := uint16(32768), uint16(60999) // kernel default
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return lo, hi
	}
	var l, h int
	if _, err := fmt.Sscan(string(b), &l, &h); err == nil && 0 < l && l <= h && h <= 65535 {
		return uint16(l), uint16(h)
	}
	return lo, hi
}

package daemon

import (
	"testing"

	"shield/internal/api"
	"shield/internal/config"
	"shield/internal/detector"
	"shield/internal/loader"
)

func testConfig(t *testing.T, y string) *config.Config {
	t.Helper()
	c, err := config.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDataplanePolicy(t *testing.T) {
	c := testConfig(t, `
interface: eth0
mode: enforce
management: {allow: [192.0.2.1]}
services: [{name: mc, protocol: tcp, port: 25565}]
limits: {per_source_pps: 1000, per_source_syn_pps: 40, global_udp_pps: 8000, global_icmp_pps: 100}
`)
	n := dataplaneConfig(c, detector.Normal, true)
	if n.Mode != loader.ModeEnforce || n.SrcPps != 1000 || n.SynPps != 40 || n.Flags&loader.FlagSynCookie != 0 || n.SshPort != 22 {
		t.Errorf("NORMAL: %+v", n)
	}
	e := dataplaneConfig(c, detector.Elevated, true)
	if e.SrcPps != 500 || e.SynPps != 20 || e.Flags&loader.FlagSynCookie != 0 {
		t.Errorf("ELEVATED: %+v", e)
	}
	m := dataplaneConfig(c, detector.Mitigating, true)
	if m.SrcPps != 500 || m.Flags&loader.FlagSynCookie == 0 {
		t.Errorf("MITIGATING: %+v", m)
	}
	if dataplaneConfig(c, detector.Mitigating, false).Flags&loader.FlagSynCookie != 0 {
		t.Error("cookies enabled without kernel support")
	}
	h := dataplaneConfig(c, detector.HighRisk, true)
	if h.SrcPps != 250 || h.GlobalPps[protoUDP] != 2000 || h.GlobalPps[protoICMP] != 25 || h.GlobalPps[protoTCP] != 0 ||
		h.Flags&loader.FlagDropUnlisted == 0 || h.Flags&loader.FlagSynCookie == 0 {
		t.Errorf("HIGH_RISK: %+v", h)
	}
	r := dataplaneConfig(c, detector.Recovery, true)
	if r.SrcPps != 500 || r.Flags&loader.FlagSynCookie != 0 {
		t.Errorf("RECOVERY: %+v", r)
	}

	c.SynCookies = "always"
	if dataplaneConfig(c, detector.Normal, true).Flags&loader.FlagSynCookie == 0 {
		t.Error("always: cookies off in NORMAL")
	}
	c.SynCookies = "off"
	if dataplaneConfig(c, detector.HighRisk, true).Flags&loader.FlagSynCookie != 0 {
		t.Error("off: cookies on in HIGH_RISK")
	}
	c.Services = nil
	if dataplaneConfig(c, detector.HighRisk, true).Flags&loader.FlagDropUnlisted != 0 {
		t.Error("HIGH_RISK drops all ports when no services are listed")
	}
	if scale(1, 4) != 1 || scale(0, 4) != 0 {
		t.Error("scale must keep 0 = unlimited and never reach 0 from a limit")
	}
}

func TestAuthorize(t *testing.T) {
	read := api.Request{Cmd: "status"}
	write := api.Request{Cmd: "block", Args: []string{"192.0.2.9"}}
	mitRead := api.Request{Cmd: "mitigation"}
	mitWrite := api.Request{Cmd: "mitigation", Args: []string{"set", "HIGH_RISK"}}
	for _, c := range []struct {
		req     api.Request
		uid     uint32
		inGroup bool
		ok      bool
	}{
		{read, 0, false, true},
		{write, 0, false, true},
		{read, 1000, true, true},
		{mitRead, 1000, true, true},
		{write, 1000, true, false},
		{mitWrite, 1000, true, false},
		{api.Request{Cmd: "off"}, 1000, true, false},
		{read, 1000, false, false},
	} {
		if err := authorize(c.req, c.uid, c.inGroup); (err == nil) != c.ok {
			t.Errorf("%v uid=%d group=%v: err=%v", c.req, c.uid, c.inGroup, err)
		}
	}
}

package config

import (
	"os"
	"strings"
	"testing"
)

func TestExampleConfigIsValid(t *testing.T) {
	c, err := Load("../../configs/config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != "monitor" || c.Interface != "eth0" || len(c.Services) != 2 {
		t.Fatalf("unexpected: %+v", c)
	}
	if !c.Services[0].SynCookiesFor() {
		t.Error("tcp service should default to syn cookies")
	}
}

func TestDefaults(t *testing.T) {
	c, err := Parse([]byte("interface: eth1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != "monitor" || c.FailMode != "open" || c.Management.SSHPort != 22 || !c.AutoBlock.Enabled {
		t.Fatalf("defaults not applied: %+v", c)
	}
	if c.PrefixPPS() != 10000 {
		t.Errorf("PrefixPPS = %d", c.PrefixPPS())
	}
}

func TestInvalid(t *testing.T) {
	cases := map[string]string{
		"":                               "interface: required",
		"interface: eth0\nmode: block":   "mode",
		"interface: eth0\nmode: enforce": "management.allow: required in enforce mode",
		"interface: eth0\nintreface: x":  "field intreface not found",
		"interface: eth0\nmanagement: {allow: [nonsense]}":                                                  "not an IP address",
		"interface: eth0\nservices: [{name: a, protocol: sctp, port: 1}]":                                   "protocol",
		"interface: eth0\nservices: [{name: a, protocol: tcp, port: 70000}]":                                "out of range",
		"interface: eth0\nservices: [{name: a, protocol: tcp, port: 1}, {name: b, protocol: tcp, port: 1}]": "duplicate",
		"interface: eth0\nservices: [{name: a, protocol: udp, port: 1, syn_cookies: true}]":                 "only applies to tcp",
		"interface: eth0\nproxy_only_ports: [443]":                                                          "not a listed service",
		"interface: eth0\nservices: [{name: a, protocol: tcp, port: 443}]\nproxy_only_ports: [443]":         "needs trusted_proxies",
		"interface: eth0\nauto_block: {enabled: true, after_seconds_over_limit: 5, block_seconds: 0}":       "no permanent",
		"interface: eth0\nadaptive: {enter_factor: {elevated: 5, mitigating: 3, high_risk: 12}}":            "enter_factor",
		"interface: eth0\nmetrics: {enabled: true, listen: nope}":                                           "metrics.listen",
		"interface: eth0/x": "invalid name",
		"interface: eth0\nlimits: {per_source_pps: 10, per_source_syn_pps: 20}": "no effect",
	}
	for in, want := range cases {
		_, err := Parse([]byte(in))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want containing %q", in, err, want)
		}
	}
}

func TestAllErrorsReportedAtOnce(t *testing.T) {
	_, err := Parse([]byte("mode: x\nfragments: y\n"))
	if err == nil || strings.Count(err.Error(), "\n  - ") < 3 {
		t.Fatalf("want several errors, got %v", err)
	}
}

func TestParsePrefix(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1":        "192.0.2.1/32",
		"192.0.2.77/24":    "192.0.2.0/24",
		"2001:db8::1":      "2001:db8::1/128",
		"2001:db8::1/48":   "2001:db8::/48",
		"::ffff:192.0.2.1": "192.0.2.1/32",
	} {
		p, err := ParsePrefix(in)
		if err != nil || p.String() != want {
			t.Errorf("%s -> %v, %v; want %s", in, p, err, want)
		}
	}
	if _, err := ParsePrefix("::ffff:192.0.2.0/120"); err == nil {
		t.Error("mapped CIDR accepted")
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load("/nonexistent/shield.yaml"); !os.IsNotExist(err) {
		t.Fatalf("err = %v", err)
	}
}

func TestRemoteAPIAndPterodactylValidation(t *testing.T) {
	cases := map[string]string{
		"remote_api: {enabled: true}":                                                                                           "remote_api.allow: required",
		"remote_api: {enabled: true, allow: [192.0.2.1], listen: nope}":                                                         "must be host:port",
		"remote_api: {enabled: true, allow: [192.0.2.1], tls: plain}":                                                           "remote_api.tls",
		"remote_api: {enabled: true, allow: [192.0.2.1], tls: files}":                                                           "needs cert_file and key_file",
		"remote_api: {enabled: true, allow: [192.0.2.1], listen: ':22'}":                                                        "SSH port",
		"remote_api: {enabled: true, allow: [bad]}":                                                                             "remote_api.allow",
		"remote_api: {enabled: true, allow: [192.0.2.1], listen: ':25565'}\nservices: [{name: mc, protocol: tcp, port: 25565}]": "already the service",
		"pterodactyl: {enabled: true, sync_seconds: 1}":                                                                         "sync_seconds",
		"pterodactyl: {enabled: true, allocations: some}":                                                                       "pterodactyl.allocations",
	}
	for y, want := range cases {
		_, err := Parse([]byte("interface: eth0\n" + y))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", y, err, want)
		}
	}
	ok := []string{
		"remote_api: {enabled: true, allow: [192.0.2.0/24], tls: off}",
		"remote_api: {enabled: true, tls: wings}\npterodactyl: {enabled: true}", // panel address allowed automatically
	}
	for _, y := range ok {
		c, err := Parse([]byte("interface: eth0\n" + y))
		if err != nil {
			t.Errorf("%q: %v", y, err)
			continue
		}
		if c.RemoteAPIPort() != 8443 {
			t.Errorf("%q: port %d", y, c.RemoteAPIPort())
		}
	}
}

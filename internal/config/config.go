// Package config loads and validates /etc/shield/config.yaml.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

const DefaultPath = "/etc/shield/config.yaml"

type Config struct {
	Interface         string      `yaml:"interface"`
	Mode              string      `yaml:"mode"`     // monitor | enforce
	XDPMode           string      `yaml:"xdp_mode"` // native | generic
	Management        Management  `yaml:"management"`
	Services          []Service   `yaml:"services"`
	DropUnlistedPorts bool        `yaml:"drop_unlisted_ports"`
	Limits            Limits      `yaml:"limits"`
	Fragments         string      `yaml:"fragments"` // pass | drop
	AutoBlock         AutoBlock   `yaml:"auto_block"`
	Allowlist         []string    `yaml:"allowlist"`
	FailMode          string      `yaml:"fail_mode"`   // open | keep
	SynCookies        string      `yaml:"syn_cookies"` // auto | always | off
	Adaptive          Adaptive    `yaml:"adaptive"`
	TrustedProxies    []string    `yaml:"trusted_proxies"`
	ProxyOnlyPorts    []int       `yaml:"proxy_only_ports"`
	Metrics           Metrics     `yaml:"metrics"`
	Logging           Logging     `yaml:"logging"`
	RemoteAPI         RemoteAPI   `yaml:"remote_api"`
	Pterodactyl       Pterodactyl `yaml:"pterodactyl"`
}

// RemoteAPI is the HTTPS control API for a panel (the Pterodactyl
// extension). It runs the same commands as the local socket, except "off".
type RemoteAPI struct {
	Enabled   bool     `yaml:"enabled"`
	Listen    string   `yaml:"listen"`
	TokenFile string   `yaml:"token_file"` // 0600, at least 32 characters
	Allow     []string `yaml:"allow"`      // client addresses; the panel's is added when pterodactyl is enabled
	TLS       string   `yaml:"tls"`        // wings | files | off
	CertFile  string   `yaml:"cert_file"`  // tls: files
	KeyFile   string   `yaml:"key_file"`
}

// Pterodactyl connects shield to a Pterodactyl 2.0 panel: allocations of
// this Wings node become services, and the panel may use the remote API.
type Pterodactyl struct {
	Enabled     bool   `yaml:"enabled"`
	WingsConfig string `yaml:"wings_config"` // Wings' config.yml: node uuid, panel URL, ports, TLS
	APIKeyFile  string `yaml:"api_key_file"` // Application API key: nodes + allocations read
	SyncSeconds int    `yaml:"sync_seconds"`
	Allocations string `yaml:"allocations"` // assigned | all
	SynCookies  bool   `yaml:"syn_cookies"` // SYN cookies on synced TCP ports (they work through Docker's DNAT)
}

type Management struct {
	SSHPort int      `yaml:"ssh_port"`
	Allow   []string `yaml:"allow"`
}

type Service struct {
	Name     string `yaml:"name"`
	Protocol string `yaml:"protocol"` // tcp | udp
	Port     int    `yaml:"port"`
	// SynCookies opts a TCP service out of SYN cookies. Default true for TCP.
	SynCookies *bool `yaml:"syn_cookies"`
}

type Limits struct {
	PerSourcePPS    uint32 `yaml:"per_source_pps"`
	PerSourceSynPPS uint32 `yaml:"per_source_syn_pps"`
	PerPrefixPPS    uint32 `yaml:"per_prefix_pps"` // IPv4 /24 and IPv6 /48 aggregates, enforced by the daemon (0 = 10 x per_source_pps)
	GlobalICMPPPS   uint32 `yaml:"global_icmp_pps"`
	GlobalUDPPPS    uint32 `yaml:"global_udp_pps"`
	GlobalTCPPPS    uint32 `yaml:"global_tcp_pps"`
	GlobalOtherPPS  uint32 `yaml:"global_other_pps"`
}

type AutoBlock struct {
	Enabled               bool `yaml:"enabled"`
	AfterSecondsOverLimit int  `yaml:"after_seconds_over_limit"`
	BlockSeconds          int  `yaml:"block_seconds"`
}

type Adaptive struct {
	Enabled                 bool       `yaml:"enabled"`
	LearningSeconds         int        `yaml:"learning_seconds"`
	BaselineHalfLifeSeconds int        `yaml:"baseline_half_life_seconds"`
	EnterFactor             StateLevel `yaml:"enter_factor"`
	EnterAfterSeconds       int        `yaml:"enter_after_seconds"`
	ExitAfterSeconds        int        `yaml:"exit_after_seconds"`
	AbsolutePPS             StateLevel `yaml:"absolute_pps"`
}

type StateLevel struct {
	Elevated   float64 `yaml:"elevated"`
	Mitigating float64 `yaml:"mitigating"`
	HighRisk   float64 `yaml:"high_risk"`
}

type Metrics struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen"`
}

type Logging struct {
	Level string `yaml:"level"` // debug | info | warn | error
}

// Default returns the defaults applied before the file is read.
func Default() Config {
	return Config{
		Mode:       "monitor",
		XDPMode:    "native",
		Management: Management{SSHPort: 22},
		Limits: Limits{
			PerSourcePPS:    1000,
			PerSourceSynPPS: 50,
			GlobalICMPPPS:   1000,
			GlobalUDPPPS:    100000,
		},
		Fragments:  "pass",
		AutoBlock:  AutoBlock{Enabled: true, AfterSecondsOverLimit: 5, BlockSeconds: 300},
		FailMode:   "open",
		SynCookies: "auto",
		Adaptive: Adaptive{
			Enabled:                 true,
			LearningSeconds:         86400,
			BaselineHalfLifeSeconds: 600,
			EnterFactor:             StateLevel{Elevated: 3, Mitigating: 6, HighRisk: 12},
			EnterAfterSeconds:       5,
			ExitAfterSeconds:        60,
			AbsolutePPS:             StateLevel{Elevated: 50000, Mitigating: 150000, HighRisk: 500000},
		},
		Metrics: Metrics{Enabled: true, Listen: "127.0.0.1:9105"},
		Logging: Logging{Level: "info"},
		RemoteAPI: RemoteAPI{
			Listen:    "0.0.0.0:8443",
			TokenFile: "/etc/shield/remote-api.token",
			TLS:       "wings",
		},
		Pterodactyl: Pterodactyl{
			WingsConfig: "/etc/pterodactyl/config.yml",
			APIKeyFile:  "/etc/shield/pterodactyl.key",
			SyncSeconds: 60,
			Allocations: "assigned",
			SynCookies:  true,
		},
	}
}

// Load reads and validates a config file. Unknown keys are errors, so a typo
// can't silently disable a protection.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Parse decodes and validates YAML.
func Parse(raw []byte) (*Config, error) {
	c := Default()
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	// io.EOF = empty file: defaults, which then fail on the missing interface.
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Validate checks every field. It returns all problems at once.
func (c *Config) Validate() error {
	var errs []string
	bad := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }

	if c.Interface == "" {
		bad("interface: required (shield never picks an interface by itself)")
	} else if strings.ContainsAny(c.Interface, "/ ") || len(c.Interface) > 15 {
		bad("interface: invalid name %q", c.Interface)
	}
	oneOf := func(field, v string, ok ...string) {
		for _, o := range ok {
			if v == o {
				return
			}
		}
		bad("%s: %q must be one of %s", field, v, strings.Join(ok, ", "))
	}
	oneOf("mode", c.Mode, "monitor", "enforce")
	oneOf("xdp_mode", c.XDPMode, "native", "generic")
	oneOf("fragments", c.Fragments, "pass", "drop")
	oneOf("fail_mode", c.FailMode, "open", "keep")
	oneOf("syn_cookies", c.SynCookies, "auto", "always", "off")
	oneOf("logging.level", c.Logging.Level, "debug", "info", "warn", "error")

	if c.Management.SSHPort < 1 || c.Management.SSHPort > 65535 {
		bad("management.ssh_port: %d out of range", c.Management.SSHPort)
	}
	if _, err := Prefixes(c.Management.Allow); err != nil {
		bad("management.allow: %v", err)
	}
	if c.Mode == "enforce" && len(c.Management.Allow) == 0 {
		bad("management.allow: required in enforce mode, so you can't lock yourself out")
	}
	if _, err := Prefixes(c.Allowlist); err != nil {
		bad("allowlist: %v", err)
	}
	proxies, err := Prefixes(c.TrustedProxies)
	if err != nil {
		bad("trusted_proxies: %v", err)
	}

	seen := map[string]bool{}
	tcpPorts := map[int]bool{}
	for i, s := range c.Services {
		if s.Protocol != "tcp" && s.Protocol != "udp" {
			bad("services[%d] (%s): protocol %q must be tcp or udp", i, s.Name, s.Protocol)
		}
		if s.Port < 1 || s.Port > 65535 {
			bad("services[%d] (%s): port %d out of range", i, s.Name, s.Port)
		}
		if s.SynCookies != nil && *s.SynCookies && s.Protocol != "tcp" {
			bad("services[%d] (%s): syn_cookies only applies to tcp", i, s.Name)
		}
		k := fmt.Sprintf("%s/%d", s.Protocol, s.Port)
		if seen[k] {
			bad("services[%d] (%s): duplicate %s", i, s.Name, k)
		}
		seen[k] = true
		if s.Protocol == "tcp" {
			tcpPorts[s.Port] = true
		}
	}
	for _, p := range c.ProxyOnlyPorts {
		if !seen[fmt.Sprintf("tcp/%d", p)] && !seen[fmt.Sprintf("udp/%d", p)] {
			bad("proxy_only_ports: %d is not a listed service", p)
		}
	}
	if len(c.ProxyOnlyPorts) > 0 && len(proxies) == 0 {
		bad("proxy_only_ports: needs trusted_proxies, or every client is dropped on those ports")
	}
	for _, p := range c.ProxyOnlyPorts {
		if p == c.Management.SSHPort {
			bad("proxy_only_ports: %d is the SSH port", p)
		}
	}

	if c.AutoBlock.Enabled {
		if c.AutoBlock.AfterSecondsOverLimit < 1 {
			bad("auto_block.after_seconds_over_limit: must be >= 1")
		}
		if c.AutoBlock.BlockSeconds < 1 || c.AutoBlock.BlockSeconds > 7*86400 {
			bad("auto_block.block_seconds: must be 1..604800 (no permanent auto-bans)")
		}
	}
	if c.Limits.PerSourceSynPPS > 0 && c.Limits.PerSourcePPS > 0 && c.Limits.PerSourceSynPPS > c.Limits.PerSourcePPS {
		bad("limits.per_source_syn_pps: larger than per_source_pps has no effect")
	}

	a := c.Adaptive
	if a.Enabled {
		if a.LearningSeconds < 0 || a.BaselineHalfLifeSeconds < 1 || a.EnterAfterSeconds < 1 || a.ExitAfterSeconds < 1 {
			bad("adaptive: learning_seconds >= 0, baseline_half_life_seconds, enter_after_seconds, exit_after_seconds >= 1")
		}
		f := a.EnterFactor
		if !(1 < f.Elevated && f.Elevated <= f.Mitigating && f.Mitigating <= f.HighRisk) {
			bad("adaptive.enter_factor: need 1 < elevated <= mitigating <= high_risk")
		}
		p := a.AbsolutePPS
		if !(0 < p.Elevated && p.Elevated <= p.Mitigating && p.Mitigating <= p.HighRisk) {
			bad("adaptive.absolute_pps: need 0 < elevated <= mitigating <= high_risk")
		}
	}
	if c.Metrics.Enabled {
		if _, _, err := net.SplitHostPort(c.Metrics.Listen); err != nil {
			bad("metrics.listen: %v", err)
		}
	}
	if r := c.RemoteAPI; r.Enabled {
		port := c.RemoteAPIPort()
		if port == 0 {
			bad("remote_api.listen: %q must be host:port", r.Listen)
		}
		if r.TokenFile == "" {
			bad("remote_api.token_file: required")
		}
		oneOf("remote_api.tls", r.TLS, "wings", "files", "off")
		if r.TLS == "files" && (r.CertFile == "" || r.KeyFile == "") {
			bad("remote_api: tls: files needs cert_file and key_file")
		}
		if r.TLS == "wings" && !c.Pterodactyl.Enabled && c.Pterodactyl.WingsConfig == "" {
			bad("remote_api: tls: wings needs pterodactyl.wings_config")
		}
		if _, err := Prefixes(r.Allow); err != nil {
			bad("remote_api.allow: %v", err)
		}
		if len(r.Allow) == 0 && !c.Pterodactyl.Enabled {
			bad("remote_api.allow: required (with pterodactyl enabled, the panel's address is allowed automatically)")
		}
		if port == c.Management.SSHPort {
			bad("remote_api.listen: port %d is the SSH port", port)
		}
		for _, s := range c.Services {
			if s.Protocol == "tcp" && s.Port == port {
				bad("remote_api.listen: port %d is already the service %q", port, s.Name)
			}
		}
	}
	if p := c.Pterodactyl; p.Enabled {
		if p.WingsConfig == "" {
			bad("pterodactyl.wings_config: required")
		}
		if p.APIKeyFile == "" {
			bad("pterodactyl.api_key_file: required")
		}
		if p.SyncSeconds < 10 || p.SyncSeconds > 3600 {
			bad("pterodactyl.sync_seconds: must be 10..3600")
		}
		oneOf("pterodactyl.allocations", p.Allocations, "assigned", "all")
	}
	if len(errs) > 0 {
		return fmt.Errorf("invalid config:\n  - %s", strings.Join(errs, "\n  - "))
	}
	return nil
}

// Prefixes parses addresses or CIDRs ("192.0.2.1", "2001:db8::/32").
func Prefixes(in []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		p, err := ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// ParsePrefix parses an address (as /32 or /128) or a CIDR.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q: %v", s, err)
		}
		if p.Addr().Is4In6() {
			return netip.Prefix{}, fmt.Errorf("%q: use the plain IPv4 form", s)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q: not an IP address or CIDR", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// SynCookiesFor reports whether a service takes part in SYN cookies.
func (s Service) SynCookiesFor() bool {
	return s.Protocol == "tcp" && (s.SynCookies == nil || *s.SynCookies)
}

// IsProxyOnly reports whether the service port only accepts trusted proxies.
func (c *Config) IsProxyOnly(port int) bool {
	for _, p := range c.ProxyOnlyPorts {
		if p == port {
			return true
		}
	}
	return false
}

// PrefixPPS is the per-prefix limit used by the daemon.
func (c *Config) PrefixPPS() uint32 {
	if c.Limits.PerPrefixPPS > 0 {
		return c.Limits.PerPrefixPPS
	}
	return 10 * c.Limits.PerSourcePPS
}

// RemoteAPIPort is the TCP port of the remote API, or 0 if the address is
// not host:port with a valid port.
func (c *Config) RemoteAPIPort() int {
	_, p, err := net.SplitHostPort(c.RemoteAPI.Listen)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}

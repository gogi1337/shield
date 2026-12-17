package daemon

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	cliOnce sync.Once
	cliBin  string
	cliErr  error
)

// buildCLI builds bin/shield once per test run.
func buildCLI(t *testing.T) string {
	t.Helper()
	cliOnce.Do(func() {
		if cliBin = os.Getenv("SHIELD_CLI"); cliBin != "" {
			return // prebuilt (kernel matrix VM)
		}
		dir, err := filepath.Abs("../../bin")
		if err != nil {
			cliErr = err
			return
		}
		cliBin = filepath.Join(dir, "shield-test")
		out, err := exec.Command("go", "build", "-o", cliBin, "shield/cmd/shield").CombinedOutput()
		if err != nil {
			cliErr = fmt.Errorf("%v: %s", err, out)
		}
	})
	if cliErr != nil {
		t.Fatal(cliErr)
	}
	return cliBin
}

func (l *lab) cli(args ...string) string {
	l.t.Helper()
	argv := append([]string{args[0], "-s", l.sock}, args[1:]...)
	out, err := exec.Command(buildCLI(l.t), argv...).CombinedOutput()
	if err != nil {
		l.t.Fatalf("shield %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// send runs tests/lab/send.py out of the veth peer (packets arrive on iface).
func send(t *testing.T, iface string, args ...string) {
	t.Helper()
	argv := append([]string{"../../tests/lab/send.py", "--iface", iface + "p"}, args...)
	if out, err := exec.Command("python3", argv...).CombinedOutput(); err != nil {
		t.Fatalf("send.py %v: %v\n%s", args, err, out)
	}
}

var promLine = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*(\{([a-zA-Z_][a-zA-Z0-9_]*="([^"\\]|\\.)*",?)*\})? (-?[0-9.e+]+|NaN|[+-]Inf)$`)

func scrape(t *testing.T, addr string) map[string]float64 {
	t.Helper()
	resp, err := http.Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Errorf("content type %q", ct)
	}
	out := map[string]float64{}
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		if strings.HasPrefix(line, "# ") {
			continue
		}
		if !promLine.MatchString(line) {
			t.Errorf("bad exposition line: %q", line)
			continue
		}
		i := strings.LastIndexByte(line, ' ')
		v, _ := strconv.ParseFloat(line[i+1:], 64)
		out[line[:i]] = v
	}
	return out
}

func TestTrafficAutoBlockCLIAndMetrics(t *testing.T) {
	requireLab(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3/scapy not available")
	}
	veth(t, "shd5")
	y := strings.NewReplacer(
		"auto_block: {enabled: true, after_seconds_over_limit: 2, block_seconds: 60}",
		"auto_block: {enabled: true, after_seconds_over_limit: 2, block_seconds: 60}\nlimits: {per_source_pps: 20, per_source_syn_pps: 5}",
		"metrics: {enabled: false}", `metrics: {enabled: true, listen: "127.0.0.1:0"}`,
	).Replace(labConfig)
	l := startLab(t, "shd5", y)

	// One source well over its limit for ~4 s, one under it.
	send(t, "shd5", "--src", "198.51.100.7", "--dst", "203.0.113.1", "--proto", "udp", "--count", "240", "--pps", "60")
	send(t, "shd5", "--src", "198.51.100.8", "--dst", "203.0.113.1", "--proto", "udp", "--count", "10")
	time.Sleep(1500 * time.Millisecond) // let the sampler run

	blocks := l.cli("blocks")
	if !strings.Contains(blocks, "198.51.100.7/32") || strings.Contains(blocks, "198.51.100.8") {
		t.Errorf("blocks:\n%s", blocks)
	}
	top := l.cli("top", "5")
	if !strings.Contains(top, "198.51.100.7/32") || !strings.Contains(top, "SOURCE") {
		t.Errorf("top:\n%s", top)
	}
	t.Logf("shield blocks:\n%s\nshield top 5:\n%s", blocks, top)
	t.Logf("shield status:\n%s", l.cli("status"))
	t.Logf("shield traffic:\n%s", l.cli("traffic"))
	stats := l.cli("stats")
	t.Logf("shield stats:\n%s", stats)
	for _, want := range []string{"drop_rate_source", "drop_blocklist", "REASON"} {
		if !strings.Contains(stats, want) {
			t.Errorf("stats missing %q:\n%s", want, stats)
		}
	}
	for cmd, want := range map[string]string{
		"status":     "interface:        shd5",
		"traffic":    "udp/53",
		"allowlist":  "10.9.9.9/32",
		"mitigation": "state:",
		"history":    "TIME",
	} {
		args := []string{cmd}
		if cmd == "history" {
			args = append(args, "5m")
		}
		if out := l.cli(args...); !strings.Contains(out, want) {
			t.Errorf("shield %s: missing %q:\n%s", cmd, want, out)
		}
	}
	if out := l.cli("status", "-json"); !strings.Contains(out, `"interface": "shd5"`) {
		t.Errorf("status -json:\n%s", out)
	}

	l.d.mu.Lock()
	addr := l.d.metricsAddr
	l.d.mu.Unlock()
	m := scrape(t, addr)
	checks := map[string]func(float64) bool{
		`shield_up`: func(v float64) bool { return v == 1 },
		`shield_packets_total{reason="drop_rate_source"}`:                func(v float64) bool { return v > 0 },
		`shield_packets_total{reason="drop_blocklist"}`:                  func(v float64) bool { return v > 0 },
		`shield_auto_blocks_total{kind="source"}`:                        func(v float64) bool { return v == 1 },
		`shield_state{state="NORMAL"}`:                                   func(v float64) bool { return v == 1 },
		`shield_enforce`:                                                 func(v float64) bool { return v == 1 },
		`shield_blocks`:                                                  func(v float64) bool { return v == 1 },
		`shield_protocol_packets_total{direction="in",proto="udp"}`:      func(v float64) bool { return v == 250 },
		`shield_port_packets_total{proto="udp",port="53",service="dns"}`: func(v float64) bool { return v > 0 },
	}
	for k, ok := range checks {
		v, found := m[k]
		if !found || !ok(v) {
			t.Errorf("metric %s = %v (found %v)", k, v, found)
		}
	}
	for k := range m {
		if strings.Contains(k, "198.51.100") {
			t.Errorf("client address leaked into metrics: %s", k)
		}
	}
	resp, err := http.Get("http://" + addr + "/other")
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("non-metrics path: %v %v", resp, err)
	}
}

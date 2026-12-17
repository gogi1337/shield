package daemon

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shield/internal/api"
	"shield/internal/config"
	"shield/internal/loader"
)

// These tests run the real daemon on a veth inside the test container.
func requireLab(t *testing.T) {
	t.Helper()
	if os.Getenv("SHIELD_LAB") != "1" {
		t.Skip("needs the lab container (SHIELD_LAB=1, make docker-test)")
	}
}

func sh(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

func veth(t *testing.T, name string) {
	t.Helper()
	sh(t, "ip", "link", "add", name, "type", "veth", "peer", "name", name+"p")
	sh(t, "ip", "link", "set", name, "up")
	sh(t, "ip", "link", "set", name+"p", "up")
	t.Cleanup(func() { exec.Command("ip", "link", "del", name).Run() })
}

const labConfig = `
interface: %IF%
mode: enforce
management: {allow: [10.9.9.9]}
services:
  - {name: mc, protocol: tcp, port: 25565}
  - {name: dns, protocol: udp, port: 53}
auto_block: {enabled: true, after_seconds_over_limit: 2, block_seconds: 60}
adaptive: {enabled: false}
metrics: {enabled: false}
`

type lab struct {
	t       *testing.T
	sock    string
	cfgPath string
	done    chan error
	cancel  context.CancelFunc
	d       *Daemon
}

func startLab(t *testing.T, iface, yaml string) *lab {
	t.Helper()
	dir := t.TempDir()
	l := &lab{t: t, sock: filepath.Join(dir, "run", "shield.sock"), cfgPath: filepath.Join(dir, "config.yaml"), done: make(chan error, 1)}
	l.writeConfig(strings.ReplaceAll(yaml, "%IF%", iface))
	c, err := config.Load(l.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	l.d = New(c, Options{ConfigPath: l.cfgPath, SocketPath: l.sock, PinDir: filepath.Join(dir, "bpf"),
		StatePath: filepath.Join(dir, "state.json"), Log: log})
	ctx, cancel := context.WithCancel(context.Background())
	l.cancel = cancel
	go func() { l.done <- l.d.Run(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var st api.Status
		err := api.Call(l.sock, api.Request{Cmd: "status"}, &st)
		if err == nil {
			break
		}
		select {
		case err := <-l.done:
			t.Fatalf("daemon exited: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon not up: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Cleanup(func() { l.stop() })
	return l
}

func (l *lab) writeConfig(y string) {
	if err := os.WriteFile(l.cfgPath, []byte(y), 0o600); err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) call(cmd string, out any, args ...string) error {
	return api.Call(l.sock, api.Request{Cmd: cmd, Args: args}, out)
}

func (l *lab) stop() error {
	l.cancel()
	select {
	case err := <-l.done:
		l.done <- err
		return err
	case <-time.After(10 * time.Second):
		l.t.Fatal("daemon did not stop")
		return nil
	}
}

func xdpAttached(t *testing.T, iface string) bool {
	return strings.Contains(sh(t, "ip", "-d", "link", "show", iface), "prog/xdp")
}

func nftTableExists() bool {
	return exec.Command("nft", "list", "table", "inet", nftTable).Run() == nil
}

func TestDaemonLifecycle(t *testing.T) {
	requireLab(t)
	veth(t, "shd0")
	l := startLab(t, "shd0", labConfig)

	if !xdpAttached(t, "shd0") {
		t.Fatal("XDP not attached")
	}
	var st api.Status
	if err := l.call("status", &st); err != nil {
		t.Fatal(err)
	}
	tcx := st.Egress == "tcx" // < 6.6: "unavailable: tcx not supported ..."
	if st.Mode != "enforce" || st.XDPMode != "native" || st.State != "NORMAL" ||
		!(tcx || strings.Contains(st.Egress, "tcx not supported")) {
		t.Errorf("status = %+v", st)
	}
	if loader.SynCookieSupported() && !nftTableExists() {
		t.Error("SYNPROXY table not installed")
	}

	// Lists and blocks through the socket.
	var al []api.AllowEntry
	if err := l.call("allowlist", &al); err != nil || len(al) != 1 || al[0].Prefix != "10.9.9.9/32" {
		t.Fatalf("allowlist = %v, %v", al, err)
	}
	if err := l.call("block", nil, "198.51.100.0/24", "120"); err != nil {
		t.Fatal(err)
	}
	if err := l.call("block", nil, "10.9.9.0/24"); err == nil {
		t.Error("blocking a range that covers the management IP was accepted")
	}
	var bl []api.Block
	if err := l.call("blocks", &bl); err != nil || len(bl) != 1 || bl[0].RemainingSeconds < 100 {
		t.Fatalf("blocks = %v, %v", bl, err)
	}
	if err := l.call("unblock", nil, "198.51.100.0/24"); err != nil {
		t.Fatal(err)
	}
	if err := l.call("allow", nil, "192.0.2.50"); err != nil {
		t.Fatal(err)
	}
	if err := l.call("unallow", nil, "10.9.9.9"); err == nil {
		t.Error("removed a config allowlist entry at runtime")
	}

	// Manual mitigation state.
	var m api.Mitigation
	if err := l.call("mitigation", &m, "set", "MITIGATING"); err != nil || m.State != "MITIGATING" || !m.Forced {
		t.Fatalf("mitigation set: %+v %v", m, err)
	}
	l.call("status", &st)
	if loader.SynCookieSupported() && !st.SynCookiesActive {
		t.Error("SYN cookies not active in MITIGATING")
	}
	if err := l.call("mitigation", &m, "auto"); err != nil || m.Forced {
		t.Fatalf("mitigation auto: %+v %v", m, err)
	}

	// Reload: invalid keeps the old config; interface change refused; valid applies.
	l.writeConfig("interface: shd0\nmode: bogus\n")
	if err := l.call("reload", nil); err == nil {
		t.Error("invalid reload accepted")
	}
	l.call("status", &st)
	if st.Mode != "enforce" {
		t.Errorf("mode after failed reload = %s", st.Mode)
	}
	l.writeConfig(strings.ReplaceAll(labConfig, "%IF%", "lo"))
	if err := l.call("reload", nil); err == nil || !strings.Contains(err.Error(), "restart") {
		t.Errorf("interface change on reload: %v", err)
	}
	l.writeConfig(strings.ReplaceAll(strings.ReplaceAll(labConfig, "%IF%", "shd0"), "mode: enforce", "mode: monitor"))
	if err := l.call("reload", nil); err != nil {
		t.Fatal(err)
	}
	l.call("status", &st)
	if st.Mode != "monitor" {
		t.Errorf("mode after reload = %s", st.Mode)
	}
	if err := l.call("allowlist", &al); err != nil || len(al) != 2 {
		t.Errorf("runtime allow entry lost on reload: %v", al)
	}

	// Stats and top come from the per-second sampler.
	time.Sleep(1200 * time.Millisecond)
	var stats api.Stats
	if err := l.call("stats", &stats); err != nil || len(stats.Reasons) != loader.NumReasons {
		t.Fatalf("stats = %+v, %v", stats, err)
	}
	var tr api.Traffic
	if err := l.call("traffic", &tr); err != nil || len(tr.In) != loader.NumProtos || tr.EgressAvailable != tcx {
		t.Fatalf("traffic = %+v, %v", tr, err)
	}

	// shield off: detaches and stops.
	if err := l.call("off", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-l.done:
		if err != nil {
			t.Fatal(err)
		}
		l.done <- nil
	case <-time.After(5 * time.Second):
		t.Fatal("daemon kept running after off")
	}
	if xdpAttached(t, "shd0") {
		t.Error("XDP still attached after off")
	}
	if nftTableExists() {
		t.Error("nft table left after off")
	}
}

func TestDaemonStopDetaches(t *testing.T) {
	requireLab(t)
	veth(t, "shd1")
	l := startLab(t, "shd1", labConfig)
	if err := l.stop(); err != nil {
		t.Fatal(err)
	}
	if xdpAttached(t, "shd1") {
		t.Error("XDP still attached after stop (fail_mode open)")
	}
	if nftTableExists() {
		t.Error("nft table left after stop")
	}
}

func TestDaemonRefusesExistingXDP(t *testing.T) {
	requireLab(t)
	veth(t, "shd2")
	o, err := loader.Load()
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	other, _, err := loader.Attach(o.Program(), "shd2", "native", false)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	c := testConfig(t, strings.ReplaceAll(labConfig, "%IF%", "shd2"))
	dir := t.TempDir()
	d := New(c, Options{SocketPath: filepath.Join(dir, "s.sock"), StatePath: filepath.Join(dir, "state.json"), Log: slog.New(slog.DiscardHandler)})
	err = d.Run(context.Background())
	if !errors.Is(err, loader.ErrXDPInUse) {
		t.Fatalf("err = %v, want ErrXDPInUse", err)
	}
	if nftTableExists() {
		t.Error("nft rules left behind after a failed start")
	}
}

func TestDaemonMissingInterface(t *testing.T) {
	requireLab(t)
	c := testConfig(t, strings.ReplaceAll(labConfig, "%IF%", "nosuch0"))
	dir := t.TempDir()
	d := New(c, Options{SocketPath: filepath.Join(dir, "s.sock"), StatePath: filepath.Join(dir, "state.json"), Log: slog.New(slog.DiscardHandler)})
	if err := d.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "nosuch0") {
		t.Fatalf("err = %v", err)
	}
}

// TestSocketAuth runs the real CLI as other users against the daemon.
func TestSocketAuth(t *testing.T) {
	requireLab(t)
	if _, err := exec.LookPath("setpriv"); err != nil {
		t.Skip("setpriv not available")
	}
	veth(t, "shd3")
	bin := buildCLI(t)
	for d := filepath.Dir(bin); d != "/"; d = filepath.Dir(d) {
		os.Chmod(d, 0o755) // the test runs as root; nobody must reach the binary
	}
	l := startLab(t, "shd3", labConfig)
	// Open the socket and the directories above it so only SO_PEERCRED decides.
	for d := filepath.Dir(l.sock); d != "/tmp" && d != "/"; d = filepath.Dir(d) {
		os.Chmod(d, 0o755)
	}
	os.Chmod(l.sock, 0o666)

	exec.Command("groupadd", "-g", "4242", ReadGroup).Run()
	t.Cleanup(func() { exec.Command("groupdel", ReadGroup).Run() })

	as := func(gid string, args ...string) (string, error) {
		argv := append([]string{"--reuid=65534", "--regid=" + gid, "--clear-groups", bin, args[0], "-s", l.sock}, args[1:]...)
		cmd := exec.Command("setpriv", argv...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := as("65534", "status"); err == nil || !strings.Contains(out, "run as root") {
		t.Errorf("stranger: %v %s", err, out)
	}
	if out, err := as("4242", "status"); err != nil {
		t.Errorf("group shield, status: %v %s", err, out)
	}
	if out, err := as("4242", "block", "198.51.100.1"); err == nil || !strings.Contains(out, "needs root") {
		t.Errorf("group shield, block: %v %s", err, out)
	}
	if out, err := as("4242", "off"); err == nil || !strings.Contains(out, "needs root") {
		t.Errorf("group shield, off: %v %s", err, out)
	}
}

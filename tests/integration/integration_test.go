// Package integration runs the real shield binary in the test container.
// Run with `make docker-integration`; the tests skip elsewhere.
package integration

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"shield/internal/loader"
)

func need(t *testing.T, env string) {
	t.Helper()
	if os.Getenv(env) != "1" {
		t.Skipf("needs %s=1 (make docker-integration)", env)
	}
}

var (
	binOnce sync.Once
	bin     string
	binErr  error
)

func shieldBin(t *testing.T) string {
	t.Helper()
	binOnce.Do(func() {
		if bin = os.Getenv("SHIELD_CLI"); bin != "" {
			return // prebuilt (kernel matrix VM)
		}
		bin = filepath.Join(os.TempDir(), "shield-integration")
		out, err := exec.Command("go", "build", "-o", bin, "shield/cmd/shield").CombinedOutput()
		if err != nil {
			binErr = fmt.Errorf("%v: %s", err, out)
		}
	})
	if binErr != nil {
		t.Fatal(binErr)
	}
	return bin
}

var (
	passOnce sync.Once
	passObj  string
	passErr  error
)

func xdpPass(t *testing.T) string {
	t.Helper()
	passOnce.Do(func() {
		passObj = filepath.Join(os.TempDir(), "shield-xdp-pass.o")
		out, err := exec.Command("clang", "-O2", "-g", "-target", "bpf", "-c", "../lab/xdp_pass.c", "-o", passObj).CombinedOutput()
		if err != nil {
			passErr = fmt.Errorf("%v: %s", err, out)
		}
	})
	if passErr != nil {
		t.Fatal(passErr)
	}
	return passObj
}

func sh(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func xdpProgID(t *testing.T, iface string) string {
	out := sh(t, "ip", "-d", "link", "show", iface)
	i := strings.Index(out, "prog/xdp id ")
	if i < 0 {
		return ""
	}
	return strings.Fields(out[i+len("prog/xdp id "):])[0]
}

// daemon is a `shield daemon` subprocess.
type daemon struct {
	t    *testing.T
	cmd  *exec.Cmd
	log  *bytes.Buffer
	sock string
	cfg  string
	done chan struct{}
}

func startDaemon(t *testing.T, cfg, sock string) *daemon {
	t.Helper()
	d := &daemon{t: t, sock: sock, cfg: cfg, log: &bytes.Buffer{}, done: make(chan struct{})}
	d.cmd = exec.Command(shieldBin(t), "daemon", "-c", cfg, "-s", sock)
	d.cmd.Stdout, d.cmd.Stderr = d.log, d.log
	if err := d.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { d.cmd.Wait(); close(d.done) }()
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, err := d.cli("status"); err == nil {
			return d
		}
		select {
		case <-d.done:
			t.Fatalf("daemon exited:\n%s", d.log)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon not ready:\n%s", d.log)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (d *daemon) cli(args ...string) (string, error) {
	argv := append([]string{args[0], "-s", d.sock}, args[1:]...)
	out, err := exec.Command(shieldBin(d.t), argv...).CombinedOutput()
	return string(out), err
}

func (d *daemon) mustCLI(args ...string) string {
	d.t.Helper()
	out, err := d.cli(args...)
	if err != nil {
		d.t.Fatalf("shield %v: %v\n%s", args, err, out)
	}
	return out
}

func (d *daemon) stats() map[string]uint64 {
	d.t.Helper()
	var s struct {
		Reasons []struct {
			Name    string `json:"name"`
			Packets uint64 `json:"packets"`
		} `json:"reasons"`
	}
	if err := json.Unmarshal([]byte(d.mustCLI("stats", "-json")), &s); err != nil {
		d.t.Fatal(err)
	}
	m := map[string]uint64{}
	for _, r := range s.Reasons {
		m[r.Name] = r.Packets
	}
	return m
}

func (d *daemon) signal(sig syscall.Signal) {
	d.cmd.Process.Signal(sig)
	select {
	case <-d.done:
	case <-time.After(15 * time.Second):
		d.t.Fatalf("daemon did not exit on %v:\n%s", sig, d.log)
	}
}

func writeConfig(t *testing.T, iface, extra string) (cfg, sock string) {
	t.Helper()
	dir := t.TempDir()
	cfg = filepath.Join(dir, "config.yaml")
	y := fmt.Sprintf(`interface: %s
mode: enforce
management: {allow: [10.77.0.99]}
services:
  - {name: game, protocol: tcp, port: 25565}
adaptive: {enabled: false}
metrics: {enabled: false}
%s`, iface, extra)
	if err := os.WriteFile(cfg, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg, filepath.Join(dir, "shield.sock")
}

func localVeth(t *testing.T, name string) {
	t.Helper()
	sh(t, "ip", "link", "add", name, "type", "veth", "peer", "name", name+"p")
	sh(t, "ip", "link", "set", name, "up")
	sh(t, "ip", "link", "set", name+"p", "up")
	t.Cleanup(func() { exec.Command("ip", "link", "del", name).Run() })
}

// clientNS is a second network namespace (unshare -n) holding the client
// end of a veth pair. Server side: 10.77.0.1 on srv; client: 10.77.0.2.
type clientNS struct {
	t   *testing.T
	pid int
	srv string
}

func newClientNS(t *testing.T, srv string) *clientNS {
	t.Helper()
	cmd := exec.Command("unshare", "-n", "sleep", "3600")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	n := &clientNS{t: t, pid: cmd.Process.Pid, srv: srv}
	time.Sleep(100 * time.Millisecond)
	cli := srv + "c"
	sh(t, "ip", "link", "add", srv, "type", "veth", "peer", "name", cli)
	t.Cleanup(func() { exec.Command("ip", "link", "del", srv).Run() })
	sh(t, "ip", "link", "set", cli, "netns", strconv.Itoa(n.pid))
	sh(t, "ip", "addr", "add", "10.77.0.1/24", "dev", srv)
	sh(t, "ip", "link", "set", srv, "up")
	// Checksums must be complete on the wire into an XDP veth, and the peer
	// needs its own XDP program to receive XDP_TX frames (see tests/lab/xdp_pass.c).
	sh(t, "ethtool", "-K", srv, "tx", "off")
	n.run("ip", "addr", "add", "10.77.0.2/24", "dev", cli)
	n.run("ip", "link", "set", cli, "up")
	n.run("ip", "link", "set", "lo", "up")
	n.run("ethtool", "-K", cli, "tx", "off")
	n.run("ip", "link", "set", "dev", cli, "xdpdrv", "obj", xdpPass(t), "sec", "xdp")
	return n
}

func (n *clientNS) run(args ...string) string {
	n.t.Helper()
	return sh(n.t, "nsenter", append([]string{"-t", strconv.Itoa(n.pid), "-n"}, args...)...)
}

// connect sends msg twice on one connection and prints both answers. The
// second round's ACK number has moved past the cookie, so it only passes if
// XDP finds the flow in conntrack.
func (n *clientNS) connect(msg string) (string, error) {
	py := fmt.Sprintf(`import socket
s = socket.create_connection(("10.77.0.1", 25565), timeout=5)
f = s.makefile("rb")
for _ in range(2):
    s.sendall(b%q)
    print(f.readline().decode().strip())`, msg)
	out, err := exec.Command("nsenter", "-t", strconv.Itoa(n.pid), "-n", "python3", "-c", py).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func echoServer(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "10.77.0.1:25565")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					c.Write([]byte("echo:" + line))
				}
			}()
		}
	}()
}

func sendPy(t *testing.T, ns *clientNS, args ...string) {
	t.Helper()
	argv := append([]string{"-t", strconv.Itoa(ns.pid), "-n", "python3", "../lab/send.py"}, args...)
	if out, err := exec.Command("nsenter", argv...).CombinedOutput(); err != nil {
		t.Fatalf("send.py: %v\n%s", err, out)
	}
}

func TestIntegrationHandshakeThroughXDPSynCookies(t *testing.T) {
	need(t, "SHIELD_NETNS")
	if !loader.SynCookieSupported() {
		t.Skip("kernel lacks XDP SYN-cookie helpers (< 6.0)")
	}
	ns := newClientNS(t, "shs0")
	echoServer(t)
	cfg, sock := writeConfig(t, "shs0", "syn_cookies: always\n")
	d := startDaemon(t, cfg, sock)
	defer d.signal(syscall.SIGTERM)

	if st := d.mustCLI("status"); !strings.Contains(st, "active now") {
		t.Fatalf("cookies not active:\n%s", st)
	}
	for i := 0; i < 3; i++ {
		out, err := ns.connect(fmt.Sprintf("hello %d\n", i))
		want := fmt.Sprintf("echo:hello %d\necho:hello %d", i, i)
		if err != nil || out != want {
			t.Fatalf("connection %d through XDP SYN cookies + SYNPROXY: %q %v\n%s", i, out, err, d.log)
		}
	}
	time.Sleep(1200 * time.Millisecond)
	s := d.stats()
	if s["syncookie_sent"] < 3 {
		t.Errorf("syncookie_sent = %d: SYN-ACKs did not come from XDP", s["syncookie_sent"])
	}
	if s["drop_syncookie"] != 0 {
		t.Errorf("legit segments dropped as forged ACKs: %d", s["drop_syncookie"])
	}

	// A forged ACK (no valid cookie, no conntrack entry) is dropped in XDP.
	mac := strings.TrimSpace(sh(t, "cat", "/sys/class/net/shs0/address"))
	before := s["drop_syncookie"]
	sendPy(t, ns, "--iface", "shs0c", "--dmac", mac, "--src", "10.77.0.2", "--dst", "10.77.0.1",
		"--proto", "tcp", "--dport", "25565", "--flags", "A", "--count", "5")
	time.Sleep(1200 * time.Millisecond)
	if got := d.stats()["drop_syncookie"]; got < before+5 {
		t.Errorf("forged ACKs: drop_syncookie %d -> %d", before, got)
	}
}

func TestIntegrationSynFloodLegitClientStillConnects(t *testing.T) {
	need(t, "SHIELD_NETNS")
	ns := newClientNS(t, "shs1")
	echoServer(t)
	cfg, sock := writeConfig(t, "shs1", "syn_cookies: always\n")
	d := startDaemon(t, cfg, sock)
	defer d.signal(syscall.SIGTERM)

	mac := strings.TrimSpace(sh(t, "cat", "/sys/class/net/shs1/address"))
	flood := exec.Command("nsenter", "-t", strconv.Itoa(ns.pid), "-n", "python3", "../lab/send.py",
		"--iface", "shs1c", "--dmac", mac, "--src", "10.200.0.1", "--srcs", "1000",
		"--dst", "10.77.0.1", "--proto", "tcp", "--dport", "25565", "--flags", "S", "--count", "5000")
	if err := flood.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond) // python + scapy start-up
	ok := 0
	for i := 0; i < 5; i++ {
		start := time.Now()
		out, err := ns.connect("during flood\n")
		if err == nil && out == "echo:during flood\necho:during flood" {
			ok++
		}
		t.Logf("connect %d: %v, ok=%v", i, time.Since(start).Round(time.Millisecond), err == nil)
	}
	flood.Wait()
	if ok != 5 {
		t.Fatalf("legit connections during spoofed SYN flood: %d/5\n%s", ok, d.log)
	}
	time.Sleep(1200 * time.Millisecond)
	s := d.stats()
	t.Logf("after 5000 spoofed SYNs from 1000 sources: syncookie_sent=%d drop_rate_syn=%d pass=%d",
		s["syncookie_sent"], s["drop_rate_syn"], s["pass"])
	// Before 6.0 the kernel's own SYN cookies answer the flood.
	if loader.SynCookieSupported() && s["syncookie_sent"]+s["drop_rate_syn"] < 4000 {
		t.Errorf("flood not handled in XDP: %v", s)
	}
}

func TestIntegrationDaemonKillFailsOpen(t *testing.T) {
	need(t, "SHIELD_NETNS")
	localVeth(t, "shk0")
	cfg, sock := writeConfig(t, "shk0", "")
	d := startDaemon(t, cfg, sock)
	if xdpProgID(t, "shk0") == "" {
		t.Fatal("not attached")
	}
	d.signal(syscall.SIGKILL)
	if id := xdpProgID(t, "shk0"); id != "" {
		t.Fatalf("XDP still attached after the daemon was killed (fail_mode open): prog %s", id)
	}
	// Restart after a crash works (stale socket and nft table are replaced).
	d = startDaemon(t, cfg, sock)
	d.signal(syscall.SIGTERM)
	exec.Command("nft", "delete", "table", "inet", "shield").Run()
}

func TestIntegrationKeepMode(t *testing.T) {
	need(t, "SHIELD_BPFFS")
	localVeth(t, "shk1")
	cfg, sock := writeConfig(t, "shk1", "fail_mode: keep\n")
	t.Cleanup(func() { exec.Command(shieldBin(t), "off", "-s", sock).Run() })

	d := startDaemon(t, cfg, sock)
	d.mustCLI("block", "198.51.100.0/24", "600")
	firstProg := xdpProgID(t, "shk1")
	d.signal(syscall.SIGKILL)

	if xdpProgID(t, "shk1") != firstProg {
		t.Fatal("keep: filter gone after the daemon was killed")
	}
	if _, err := os.Stat("/sys/fs/bpf/shield/link"); err != nil {
		t.Fatalf("pinned link missing: %v", err)
	}
	// Still filtering with no daemon: the blocked source is dropped.
	sh(t, "python3", "../lab/send.py", "--iface", "shk1p", "--src", "198.51.100.5", "--dst", "10.0.0.1", "--count", "3")

	d = startDaemon(t, cfg, sock)
	if !strings.Contains(d.log.String(), "pinned link (no gap)") {
		t.Errorf("restart did not reuse the pinned link:\n%s", d.log)
	}
	if id := xdpProgID(t, "shk1"); id == "" || id == firstProg {
		t.Errorf("program not replaced in place: %s -> %s", firstProg, id)
	}
	if b := d.mustCLI("blocks"); !strings.Contains(b, "198.51.100.0/24") {
		t.Errorf("block lost across restart:\n%s", b)
	}
	time.Sleep(1200 * time.Millisecond)
	if s := d.stats(); s["drop_blocklist"] < 3 {
		t.Errorf("drops while the daemon was down not counted: %v", s)
	}

	d.signal(syscall.SIGTERM)
	if xdpProgID(t, "shk1") == "" {
		t.Fatal("keep: filter gone after a normal stop")
	}
	// `shield off` with no daemon removes the pinned filter.
	out, err := exec.Command(shieldBin(t), "off", "-s", sock).CombinedOutput()
	if err != nil {
		t.Fatalf("shield off: %v\n%s", err, out)
	}
	if id := xdpProgID(t, "shk1"); id != "" {
		t.Fatalf("still attached after shield off: %s", id)
	}
	if _, err := os.Stat("/sys/fs/bpf/shield"); !os.IsNotExist(err) {
		t.Errorf("pins left: %v", err)
	}
	// `shield off` through a running keep-mode daemon.
	d = startDaemon(t, cfg, sock)
	d.mustCLI("off")
	<-d.done
	if xdpProgID(t, "shk1") != "" {
		t.Fatal("still attached after shield off (daemon)")
	}
}

// TestIntegrationDockerPublishedPortSynCookies checks that XDP SYN cookies +
// SYNPROXY work for a Docker-published port, as Pterodactyl game ports are:
// the port is DNAT'ed (prerouting and output) to a container behind a
// bridge. The cookie ACK is conntrack-invalid, so it skips NAT and reaches
// SYNPROXY in input; SYNPROXY's SYN to the backend goes through output,
// where the DNAT sends it to the container, and the container's SYN-ACK
// is taken by SYNPROXY in postrouting.
func TestIntegrationDockerPublishedPortSynCookies(t *testing.T) {
	need(t, "SHIELD_NETNS")
	if !loader.SynCookieSupported() {
		t.Skip("kernel lacks XDP SYN-cookie helpers (< 6.0)")
	}
	if v, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); strings.TrimSpace(string(v)) != "1" {
		t.Skip("net.ipv4.ip_forward is not 1 (docker run --sysctl net.ipv4.ip_forward=1)")
	}
	ns := newClientNS(t, "shs4")

	// The "container": its own netns on bridge shbr0, like pterodactyl0.
	ct := exec.Command("unshare", "-n", "sleep", "3600")
	if err := ct.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ct.Process.Kill(); ct.Wait() })
	time.Sleep(100 * time.Millisecond)
	ctRun := func(args ...string) string {
		return sh(t, "nsenter", append([]string{"-t", strconv.Itoa(ct.Process.Pid), "-n"}, args...)...)
	}
	sh(t, "ip", "link", "add", "shbr0", "type", "bridge")
	t.Cleanup(func() { exec.Command("ip", "link", "del", "shbr0").Run() })
	sh(t, "ip", "addr", "add", "172.30.0.1/24", "dev", "shbr0")
	sh(t, "ip", "link", "set", "shbr0", "up")
	sh(t, "ip", "link", "add", "shct0", "type", "veth", "peer", "name", "shct0c")
	t.Cleanup(func() { exec.Command("ip", "link", "del", "shct0").Run() })
	sh(t, "ip", "link", "set", "shct0", "master", "shbr0", "up")
	sh(t, "ip", "link", "set", "shct0c", "netns", strconv.Itoa(ct.Process.Pid))
	ctRun("ip", "addr", "add", "172.30.0.2/24", "dev", "shct0c")
	ctRun("ip", "link", "set", "shct0c", "up")
	ctRun("ip", "link", "set", "lo", "up")
	ctRun("ip", "route", "add", "default", "via", "172.30.0.1")

	// The game server: echoes each line with the client address it sees.
	srv := exec.Command("nsenter", "-t", strconv.Itoa(ct.Process.Pid), "-n", "python3", "-c", `
import socket, threading
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(("0.0.0.0", 30000)); ls.listen(16)
def serve(c, a):
    f = c.makefile("rb")
    for line in f:
        c.sendall(b"echo:" + a[0].encode() + b":" + line)
while True:
    c, a = ls.accept(); threading.Thread(target=serve, args=(c, a), daemon=True).start()
`)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })

	// Docker's NAT for "-p 30000:30000", as nft (Docker's iptables-nft rules
	// do the same: DOCKER chain from prerouting and from output, masquerade).
	if err := exec.Command("sh", "-c", `nft -f - <<'NFT'
table ip dockerlab {
	chain pre { type nat hook prerouting priority dstnat; fib daddr type local tcp dport 30000 dnat to 172.30.0.2:30000; }
	chain out { type nat hook output priority -100; ip daddr != 127.0.0.0/8 fib daddr type local tcp dport 30000 dnat to 172.30.0.2:30000; }
	chain post { type nat hook postrouting priority srcnat; ip saddr 172.30.0.0/24 oifname != "shbr0" masquerade; }
	chain forward_ { type filter hook forward priority filter; policy drop; ct state established,related accept; iifname "shbr0" accept; oifname "shbr0" ip daddr 172.30.0.2 tcp dport 30000 accept; }
}
NFT`).Run(); err != nil {
		t.Fatalf("docker-style nat: %v", err)
	}
	t.Cleanup(func() { exec.Command("nft", "delete", "table", "ip", "dockerlab").Run() })

	connect := func(msg string) (string, error) {
		py := fmt.Sprintf(`import socket
s = socket.create_connection(("10.77.0.1", 30000), timeout=5)
f = s.makefile("rb")
for _ in range(2):
    s.sendall(b%q)
    print(f.readline().decode().strip())`, msg)
		out, err := exec.Command("nsenter", "-t", strconv.Itoa(ns.pid), "-n", "python3", "-c", py).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	// Baseline: the published port works without shield.
	var out string
	var err error
	for i := 0; i < 20; i++ { // server start-up
		if out, err = connect("plain\n"); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if out != "echo:10.77.0.2:plain\necho:10.77.0.2:plain" {
		t.Fatalf("published port without shield: %q %v", out, err)
	}

	cfg, sock := writeConfig(t, "shs4", "syn_cookies: always\ndrop_unlisted_ports: true\n")
	cfgRaw, _ := os.ReadFile(cfg)
	os.WriteFile(cfg, []byte(strings.Replace(string(cfgRaw), "port: 25565}", "port: 25565}\n  - {name: docker-game, protocol: tcp, port: 30000}", 1)), 0o600)
	d := startDaemon(t, cfg, sock)
	defer d.signal(syscall.SIGTERM)
	if st := d.mustCLI("status"); !strings.Contains(st, "active now") {
		t.Fatalf("cookies not active:\n%s", st)
	}
	for i := 0; i < 3; i++ {
		out, err := connect(fmt.Sprintf("hello %d\n", i))
		want := fmt.Sprintf("echo:10.77.0.2:hello %d\necho:10.77.0.2:hello %d", i, i)
		if err != nil || out != want {
			t.Fatalf("connection %d to a DNAT'ed port through XDP cookies + SYNPROXY: %q %v\n%s", i, out, err, d.log)
		}
	}
	time.Sleep(1200 * time.Millisecond)
	s := d.stats()
	if s["syncookie_sent"] < 3 || s["drop_syncookie"] != 0 {
		t.Errorf("syncookie_sent %d (want >= 3), drop_syncookie %d (want 0)", s["syncookie_sent"], s["drop_syncookie"])
	}

	// Calm state, syn_cookies: auto: XDP passes the SYN and the kernel's
	// SYNPROXY answers it; that path must reach the container too.
	cfgRaw, _ = os.ReadFile(cfg)
	os.WriteFile(cfg, []byte(strings.Replace(string(cfgRaw), "syn_cookies: always", "syn_cookies: auto", 1)), 0o600)
	d.mustCLI("reload")
	if st := d.mustCLI("status"); strings.Contains(st, "active now") {
		t.Fatalf("cookies still active after auto:\n%s", st)
	}
	before := d.stats()["syncookie_sent"]
	for i := 0; i < 3; i++ {
		out, err := connect(fmt.Sprintf("calm %d\n", i))
		want := fmt.Sprintf("echo:10.77.0.2:calm %d\necho:10.77.0.2:calm %d", i, i)
		if err != nil || out != want {
			t.Fatalf("connection %d to a DNAT'ed port through kernel SYNPROXY: %q %v\n%s", i, out, err, d.log)
		}
	}
	time.Sleep(1200 * time.Millisecond)
	if got := d.stats()["syncookie_sent"]; got != before {
		t.Errorf("XDP answered SYNs with cookies off: %d -> %d", before, got)
	}
}

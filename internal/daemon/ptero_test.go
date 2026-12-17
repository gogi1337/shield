package daemon

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"shield/internal/api"
	"shield/internal/config"
	"shield/internal/loader"
	"shield/internal/pterodactyl"
)

func TestAllocServices(t *testing.T) {
	w := &pterodactyl.Wings{}
	w.API.Port, w.System.SFTP.BindPort = 8080, 2022
	allocs := []pterodactyl.Allocation{
		{IP: "203.0.113.1", Port: 25565, Assigned: true},
		{IP: "203.0.113.2", Port: 25565, Assigned: true}, // same port, other IP
		{IP: "203.0.113.1", Port: 27015, Assigned: false},
		{IP: "203.0.113.1", Port: 0, Assigned: true},
	}
	pc := config.Pterodactyl{Allocations: "assigned"}
	s := allocServices(allocs, w, pc)
	if len(s) != 4 || s[0].Port != 8080 || s[1].Port != 2022 || s[2].Port != 25565 || s[3].Protocol != "udp" ||
		s[2].SynCookiesFor() || !s[0].SynCookiesFor() || countPorts(s) != 1 {
		t.Fatalf("assigned: %+v", s)
	}
	pc.Allocations, pc.SynCookies = "all", true
	s = allocServices(allocs, w, pc)
	if countPorts(s) != 2 || !s[2].SynCookiesFor() {
		t.Fatalf("all: %+v", s)
	}
	if sameServices(s, allocServices(allocs, w, config.Pterodactyl{Allocations: "all"})) {
		t.Error("syn_cookies change not seen as a change")
	}
}

type testPanel struct {
	mu    sync.Mutex
	ports []int
	fail  bool
}

func (p *testPanel) set(fail bool, ports ...int) {
	p.mu.Lock()
	p.ports, p.fail = ports, fail
	p.mu.Unlock()
}

func (p *testPanel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if p.fail || r.Header.Get("Authorization") != "Bearer "+strings.Repeat("k", 48) {
		w.WriteHeader(503)
		fmt.Fprint(w, `{"errors":[{"code":"HttpException","status":"503","detail":"down"}]}`)
		return
	}
	meta := `"meta":{"pagination":{"total":1,"count":1,"per_page":100,"current_page":1,"total_pages":1,"links":{}}}`
	if r.URL.Path == "/api/application/nodes" {
		fmt.Fprintf(w, `{"object":"list","data":[{"object":"node","attributes":{"id":4,"uuid":%q,"name":"lab-node","daemon_listen":8080,"daemon_sftp":2022}}],%s}`, r.URL.Query().Get("filter[uuid]"), meta)
		return
	}
	var data []string
	for i, port := range p.ports {
		data = append(data, fmt.Sprintf(`{"object":"allocation","attributes":{"id":%d,"ip":"0.0.0.0","alias":null,"port":%d,"notes":null,"assigned":true}}`, i+1, port))
	}
	fmt.Fprintf(w, `{"object":"list","data":[%s],%s}`, strings.Join(data, ","), meta)
}

// pteroFiles writes a Wings config pointing at panelURL and an API key.
func pteroFiles(t *testing.T, dir, panelURL string, cert, key string) (wings, keyFile string) {
	wings, keyFile = filepath.Join(dir, "wings.yml"), filepath.Join(dir, "ptero.key")
	y := fmt.Sprintf("uuid: 5d1e8b11-0000-4000-8000-000000000001\nremote: %s\ntoken_id: x\ntoken: y\napi:\n  port: 8080\n  ssl:\n    enabled: true\n    cert: %s\n    key: %s\nsystem:\n  sftp:\n    bind_port: 2022\n", panelURL, cert, key)
	os.WriteFile(wings, []byte(y), 0o600)
	os.WriteFile(keyFile, []byte(strings.Repeat("k", 48)), 0o600)
	return
}

func activePorts(t *testing.T, d *Daemon) map[string]bool {
	t.Helper()
	d.mu.Lock()
	ps, err := d.objs.ActivePorts()
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]bool{}
	for _, p := range ps {
		proto := "udp"
		if p.Proto == 6 {
			proto = "tcp"
		}
		m[fmt.Sprintf("%s/%d", proto, p.Port)] = true
	}
	return m
}

func TestPterodactylSync(t *testing.T) {
	requireLab(t)
	veth(t, "shd7")
	dir := t.TempDir()
	panel := &testPanel{}
	panel.set(false, 30000, 30001)
	srv := httptest.NewServer(panel)
	defer srv.Close()
	certFile, keyFile, pool := selfSigned(t, dir)
	wings, apiKey := pteroFiles(t, dir, srv.URL, certFile, keyFile)
	tokenFile := filepath.Join(dir, "token")
	token := strings.Repeat("t", 40)
	os.WriteFile(tokenFile, []byte(token), 0o600)

	y := labConfig + fmt.Sprintf(`drop_unlisted_ports: true
remote_api: {enabled: true, listen: "127.0.0.1:18444", token_file: %s, tls: wings}
pterodactyl: {enabled: true, wings_config: %s, api_key_file: %s, sync_seconds: 3600}
`, tokenFile, wings, apiKey)
	l := startLab(t, "shd7", y)

	// The first sync runs at start.
	var st api.Status
	for i := 0; i < 50; i++ {
		l.call("status", &st)
		if st.Pterodactyl != nil && st.Pterodactyl.LastSync != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	p := st.Pterodactyl
	if p == nil || p.NodeID != 4 || p.NodeName != "lab-node" || p.Ports != 2 || p.LastError != "" || p.FromCache {
		t.Fatalf("status: %+v", p)
	}
	ports := activePorts(t, l.d)
	for _, want := range []string{"tcp/30000", "udp/30000", "tcp/30001", "udp/30001", "tcp/8080", "tcp/2022", "tcp/18444", "tcp/25565", "udp/53"} {
		if !ports[want] {
			t.Errorf("missing %s in %v", want, ports)
		}
	}

	// The panel (127.0.0.1, from Wings' remote) may use the remote API,
	// over Wings' certificate.
	c := &remoteClient{t: t, url: "https://127.0.0.1:18444", token: token,
		hc: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}}
	if code, r := c.cmd("status", nil); code != 200 || !r.OK {
		t.Errorf("panel calling remote API: %d %+v", code, r)
	}

	// Allocation changes apply on the next sync.
	panel.set(false, 30001, 30002)
	if err := l.d.syncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	ports = activePorts(t, l.d)
	if ports["tcp/30000"] || !ports["tcp/30002"] || !ports["udp/30002"] {
		t.Errorf("after change: %v", ports)
	}

	// The panel failing changes nothing.
	panel.set(true)
	if err := l.d.syncOnce(context.Background()); err == nil {
		t.Error("sync against a failing panel succeeded")
	}
	if ports := activePorts(t, l.d); !ports["tcp/30002"] {
		t.Errorf("ports lost while the panel is down: %v", ports)
	}

	// The set was saved for restarts.
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(l.d.opt.StatePath), "pterodactyl.json"))
	if err != nil || !strings.Contains(string(raw), "30002") {
		t.Errorf("cache: %s %v", raw, err)
	}
}

// A restart while the panel is unreachable starts with the saved ports.
func TestPterodactylCacheRestore(t *testing.T) {
	dir := t.TempDir()
	wings, apiKey := pteroFiles(t, dir, "https://panel.invalid", "", "")
	cached := pteroCache{NodeUUID: "5d1e8b11-0000-4000-8000-000000000001", Services: []config.Service{
		{Name: "pterodactyl:31000", Protocol: "tcp", Port: 31000}, {Name: "pterodactyl:31000", Protocol: "udp", Port: 31000}}}
	raw, _ := json.Marshal(cached)
	os.WriteFile(filepath.Join(dir, "pterodactyl.json"), raw, 0o600)
	c, err := config.Parse([]byte(fmt.Sprintf("interface: lo\npterodactyl: {enabled: true, wings_config: %s, api_key_file: %s}\n", wings, apiKey)))
	if err != nil {
		t.Fatal(err)
	}
	d := New(c, Options{StatePath: filepath.Join(dir, "state.json"), Log: slog.New(slog.DiscardHandler)})
	if err := d.initPtero(); err != nil {
		t.Fatal(err)
	}
	got := servicePorts(d.cfg)
	if !d.ptero.status.FromCache || d.ptero.status.Ports != 1 || !containsPort(got, 6, 31000) || !containsPort(got, 17, 31000) {
		t.Errorf("restored: %+v %+v", d.ptero.status, got)
	}

	// Another node's saved set is ignored.
	cached.NodeUUID = "other"
	raw, _ = json.Marshal(cached)
	os.WriteFile(filepath.Join(dir, "pterodactyl.json"), raw, 0o600)
	d = New(c, Options{StatePath: filepath.Join(dir, "state.json"), Log: slog.New(slog.DiscardHandler)})
	d.initPtero()
	if containsPort(servicePorts(d.cfg), 6, 31000) {
		t.Error("another node's ports restored")
	}

	// A key readable by others is refused.
	os.Chmod(apiKey, 0o644)
	if err := New(c, Options{StatePath: filepath.Join(dir, "state.json")}).initPtero(); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("world-readable key: %v", err)
	}
}

func containsPort(ps []loader.Port, proto uint8, port uint16) bool {
	for _, p := range ps {
		if p.Proto == proto && p.Port == port {
			return true
		}
	}
	return false
}

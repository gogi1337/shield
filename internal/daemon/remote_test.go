package daemon

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shield/internal/api"
)

// selfSigned writes a certificate for 127.0.0.1 and returns its paths and
// a pool that trusts it.
func selfSigned(t *testing.T, dir string) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "shield-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600)
	cert, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return certFile, keyFile, pool
}

type remoteClient struct {
	t     *testing.T
	url   string
	token string
	hc    *http.Client
}

func (c *remoteClient) do(method, path, token, body string) (int, api.Response) {
	c.t.Helper()
	req, _ := http.NewRequest(method, c.url+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	var r api.Response
	json.NewDecoder(res.Body).Decode(&r)
	return res.StatusCode, r
}

func (c *remoteClient) cmd(cmd string, out any, args ...string) (int, api.Response) {
	c.t.Helper()
	b, _ := json.Marshal(api.Request{Cmd: cmd, Args: args})
	code, r := c.do("POST", "/v1/command", c.token, string(b))
	if out != nil && r.OK {
		json.Unmarshal(r.Data, out)
	}
	return code, r
}

const remoteLabConfig = labConfig + `remote_api:
  enabled: true
  listen: "127.0.0.1:18443"
  token_file: %TOKEN%
  allow: [%ALLOW%]
  tls: files
  cert_file: %CERT%
  key_file: %KEY%
`

func TestRemoteAPI(t *testing.T) {
	requireLab(t)
	veth(t, "shd6")
	dir := t.TempDir()
	certFile, keyFile, pool := selfSigned(t, dir)
	tokenFile := filepath.Join(dir, "token")
	token := strings.Repeat("a1", 20)
	os.WriteFile(tokenFile, []byte(token+"\n"), 0o600)
	cfg := func(allow string) string {
		return strings.NewReplacer("%TOKEN%", tokenFile, "%CERT%", certFile, "%KEY%", keyFile, "%ALLOW%", allow).Replace(remoteLabConfig)
	}
	l := startLab(t, "shd6", cfg("127.0.0.1"))
	c := &remoteClient{t: t, url: "https://127.0.0.1:18443", token: token,
		hc: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}}

	// Auth.
	if code, _ := c.do("POST", "/v1/command", "", `{"cmd":"status"}`); code != 401 {
		t.Errorf("no token: %d", code)
	}
	if code, _ := c.do("POST", "/v1/command", strings.Repeat("b", 40), `{"cmd":"status"}`); code != 401 {
		t.Errorf("wrong token: %d", code)
	}
	var st api.Status
	if code, r := c.cmd("status", &st); code != 200 || !r.OK || st.Interface != "shd6" {
		t.Fatalf("status: %d %+v %+v", code, r, st)
	}

	// Method, path, body checks.
	if code, _ := c.do("GET", "/v1/command", token, ""); code != 405 {
		t.Errorf("GET: %d", code)
	}
	if code, _ := c.do("POST", "/v2/other", token, "{}"); code != 404 {
		t.Errorf("other path: %d", code)
	}
	if code, _ := c.do("POST", "/v1/command", token, `{"cmd":"status","x":1}`); code != 400 {
		t.Errorf("unknown field: %d", code)
	}
	if code, _ := c.do("POST", "/v1/command", token, `{"cmd":"status","args":["`+strings.Repeat("x", 20000)+`"]}`); code != 400 {
		t.Errorf("oversized body: %d", code)
	}
	// Plain HTTP to the TLS port is not served.
	if res, err := http.Post("http://127.0.0.1:18443/v1/command", "application/json", bytes.NewReader([]byte(`{}`))); err == nil {
		if res.StatusCode == 200 {
			t.Error("plain HTTP answered")
		}
		res.Body.Close()
	}

	// Commands that change things work and are the same as on the socket.
	if code, r := c.cmd("block", nil, "198.51.100.0/24", "600"); code != 200 || !r.OK {
		t.Fatalf("block: %d %+v", code, r)
	}
	var blocks []api.Block
	l.call("blocks", &blocks)
	if len(blocks) != 1 || blocks[0].Prefix != "198.51.100.0/24" {
		t.Errorf("blocks after remote block: %+v", blocks)
	}
	if _, r := c.cmd("block", nil, "not-an-ip"); r.OK || r.Error == "" {
		t.Errorf("bad block accepted: %+v", r)
	}
	if code, r := c.cmd("off", nil); code != 403 || r.OK {
		t.Errorf("off: %d %+v", code, r)
	}
	if code, _ := c.cmd("status", &st); code != 200 {
		t.Fatal("daemon gone after remote off")
	}

	// The API port is in the dataplane's service ports, like any service.
	l.d.mu.Lock()
	ports, err := l.d.objs.ActivePorts()
	l.d.mu.Unlock()
	found := false
	for _, p := range ports {
		if p.Proto == 6 && p.Port == 18443 {
			found = true
		}
	}
	if err != nil || !found {
		t.Errorf("remote API port is not a dataplane service: %+v %v", ports, err)
	}

	// Token rotation and allow list changes apply on reload.
	newToken := strings.Repeat("c3", 20)
	os.WriteFile(tokenFile, []byte(newToken), 0o600)
	if err := l.call("reload", nil); err != nil {
		t.Fatal(err)
	}
	if code, _ := c.cmd("status", nil); code != 401 {
		t.Errorf("old token after rotation: %d", code)
	}
	c.token = newToken
	if code, _ := c.cmd("status", nil); code != 200 {
		t.Errorf("new token: %d", code)
	}
	l.writeConfig(strings.ReplaceAll(cfg("10.0.0.0/8"), "%IF%", "shd6"))
	if err := l.call("reload", nil); err != nil {
		t.Fatal(err)
	}
	if code, _ := c.cmd("status", nil); code != 403 {
		t.Errorf("address no longer allowed: %d", code)
	}

	// A token readable by others is refused on reload; the old one stays.
	os.Chmod(tokenFile, 0o644)
	if err := l.call("reload", nil); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("world-readable token: %v", err)
	}
}

func TestReadToken(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "t")
	os.WriteFile(p, []byte("short"), 0o600)
	if _, err := readToken(p); err == nil || !strings.Contains(err.Error(), "shorter") {
		t.Errorf("short: %v", err)
	}
	os.WriteFile(p, []byte(strings.Repeat("x", 32)), 0o640)
	os.Chmod(p, 0o640)
	if _, err := readToken(p); err == nil {
		t.Error("group-readable accepted")
	}
	os.Chmod(p, 0o600)
	if _, err := readToken(p); err != nil {
		t.Error(err)
	}
}

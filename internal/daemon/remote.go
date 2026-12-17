package daemon

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"shield/internal/api"
	"shield/internal/config"
	"shield/internal/pterodactyl"
)

// The remote API: POST /v1/command with an api.Request body, answered with
// an api.Response, exactly like the local socket. Used by the Pterodactyl
// extension. Every request needs an allowed source address and the bearer
// token; "off" is refused (it would need someone on the node to undo).
const (
	remotePath       = "/v1/command"
	remoteMaxBody    = 16 << 10
	remoteConcurrent = 8
	minTokenLen      = 32
)

type remoteAPI struct {
	token atomic.Pointer[[sha256.Size]byte]
	allow atomic.Pointer[[]netip.Prefix]
	sem   chan struct{}

	logMu   sync.Mutex
	lastLog map[string]time.Time
}

func readToken(path string) ([sha256.Size]byte, error) {
	tok, err := readSecret("remote_api.token_file", path, minTokenLen)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("%w (make one: openssl rand -hex 32 > %s; chmod 600 %[2]s)", err, path)
	}
	return sha256.Sum256([]byte(tok)), nil
}

// configure (re)loads the token and the allowed addresses. The panel's
// addresses come from the Pterodactyl sync.
func (r *remoteAPI) configure(rc config.RemoteAPI, panel []netip.Addr) error {
	sum, err := readToken(rc.TokenFile)
	if err != nil {
		return err
	}
	allow, err := config.Prefixes(rc.Allow)
	if err != nil {
		return fmt.Errorf("remote_api.allow: %w", err)
	}
	for _, a := range panel {
		allow = append(allow, netip.PrefixFrom(a, a.BitLen()))
	}
	r.token.Store(&sum)
	r.allow.Store(&allow)
	return nil
}

func (r *remoteAPI) allowed(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range *r.allow.Load() {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// rateLog reports whether a message of this kind may be logged now (at
// most one per 10 s), so a scan can't flood the journal.
func (r *remoteAPI) rateLog(kind string) bool {
	r.logMu.Lock()
	defer r.logMu.Unlock()
	if time.Since(r.lastLog[kind]) < 10*time.Second {
		return false
	}
	r.lastLog[kind] = time.Now()
	return true
}

func remoteError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(api.Response{Error: msg})
}

func (d *Daemon) remoteHandler(r *remoteAPI) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ap, err := netip.ParseAddrPort(req.RemoteAddr)
		if err != nil || !r.allowed(ap.Addr()) {
			if r.rateLog("forbidden") {
				d.log.Warn("remote API: address not allowed", "remote", req.RemoteAddr)
			}
			remoteError(w, http.StatusForbidden, "address not allowed")
			return
		}
		if req.URL.Path != remotePath {
			remoteError(w, http.StatusNotFound, "not found")
			return
		}
		if req.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			remoteError(w, http.StatusMethodNotAllowed, "use POST")
			return
		}
		tok, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
		sum := sha256.Sum256([]byte(tok))
		if want := r.token.Load(); !ok || subtle.ConstantTimeCompare(sum[:], want[:]) != 1 {
			if r.rateLog("auth") {
				d.log.Warn("remote API: bad token", "remote", req.RemoteAddr)
			}
			remoteError(w, http.StatusUnauthorized, "bad token")
			return
		}
		select {
		case r.sem <- struct{}{}:
			defer func() { <-r.sem }()
		default:
			remoteError(w, http.StatusTooManyRequests, "too many concurrent requests")
			return
		}
		var cmd api.Request
		dec := json.NewDecoder(http.MaxBytesReader(w, req.Body, remoteMaxBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cmd); err != nil {
			remoteError(w, http.StatusBadRequest, "bad request: "+err.Error())
			return
		}
		if cmd.Cmd == "off" {
			remoteError(w, http.StatusForbidden, "off is only available on the node itself")
			return
		}
		resp := d.exec(cmd, "remote "+ap.Addr().Unmap().String())
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	})
}

// certLoader serves a certificate from files and reloads it when they
// change, so a Let's Encrypt renewal needs no restart.
type certLoader struct {
	certFile, keyFile string
	mu                sync.Mutex
	cert              *tls.Certificate
	mod               time.Time
}

func (c *certLoader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	mod := time.Time{}
	for _, f := range []string{c.certFile, c.keyFile} {
		if fi, err := os.Stat(f); err == nil && fi.ModTime().After(mod) {
			mod = fi.ModTime()
		}
	}
	if c.cert == nil || mod.After(c.mod) {
		cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
		if err != nil {
			if c.cert != nil {
				return c.cert, nil // keep serving the last good one
			}
			return nil, err
		}
		c.cert, c.mod = &cert, mod
	}
	return c.cert, nil
}

// remoteTLS returns the TLS config for the remote API, or nil for tls: off.
func remoteTLS(c *config.Config) (*tls.Config, error) {
	var cl certLoader
	switch c.RemoteAPI.TLS {
	case "off":
		return nil, nil
	case "files":
		cl.certFile, cl.keyFile = c.RemoteAPI.CertFile, c.RemoteAPI.KeyFile
	case "wings":
		w, err := pterodactyl.ReadWings(c.Pterodactyl.WingsConfig)
		if err != nil {
			return nil, err
		}
		if !w.API.SSL.Enabled || w.API.SSL.Cert == "" {
			return nil, errors.New("tls: wings, but Wings has no certificate (api.ssl.enabled is false, e.g. behind a proxy): use tls: files")
		}
		cl.certFile, cl.keyFile = w.API.SSL.Cert, w.API.SSL.Key
	}
	if _, err := cl.get(nil); err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: cl.get}, nil
}

// startRemote serves the remote API until ctx ends. Returns the bound address.
func (d *Daemon) startRemote(ctx context.Context) (string, error) {
	c := d.base
	r := &remoteAPI{sem: make(chan struct{}, remoteConcurrent), lastLog: map[string]time.Time{}}
	if err := r.configure(c.RemoteAPI, d.panelAddrs); err != nil {
		return "", err
	}
	tc, err := remoteTLS(c)
	if err != nil {
		return "", err
	}
	ln, err := net.Listen("tcp", c.RemoteAPI.Listen)
	if err != nil {
		return "", err
	}
	if tc != nil {
		ln = tls.NewListener(ln, tc)
	} else {
		d.mu.Lock()
		d.warn("remote API without TLS (remote_api.tls: off): the token crosses the network in clear text")
		d.mu.Unlock()
	}
	srv := &http.Server{
		Handler:           d.remoteHandler(r),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          log.New(io.Discard, "", 0), // TLS noise from scanners
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			d.log.Error("remote API server", "err", err)
		}
	}()
	d.mu.Lock()
	d.remote = r
	d.mu.Unlock()
	scheme := "https"
	if tc == nil {
		scheme = "http"
	}
	d.log.Info("remote API", "addr", scheme+"://"+ln.Addr().String()+remotePath, "tls", c.RemoteAPI.TLS)
	return ln.Addr().String(), nil
}

// sameListener reports whether two remote API configs need the same
// listener; the token and the allowed addresses can change on reload.
func sameListener(a, b config.RemoteAPI) bool {
	return a.Enabled == b.Enabled && a.Listen == b.Listen && a.TLS == b.TLS &&
		a.CertFile == b.CertFile && a.KeyFile == b.KeyFile
}

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"shield/internal/api"
	"shield/internal/config"
	"shield/internal/pterodactyl"
)

// The Pterodactyl sync: every sync_seconds, read this node's allocations
// from the panel's Application API and make their ports services (tcp and
// udp: an allocation has no protocol). The last good set is saved, so a
// restart while the panel is down keeps game ports open.

type ptero struct {
	client *pterodactyl.Client
	wings  *pterodactyl.Wings
	cache  string
	status api.Ptero
}

type pteroCache struct {
	NodeUUID string           `json:"node_uuid"`
	Services []config.Service `json:"services"`
}

// readSecret reads a token or key file that must not be readable by others.
func readSecret(field, path string, minLen int) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("%s: %w", field, err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s: %s is readable by group/others (chmod 600)", field, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s: %w", field, err)
	}
	s := strings.TrimSpace(string(raw))
	if len(s) < minLen {
		return "", fmt.Errorf("%s: shorter than %d characters", field, minLen)
	}
	return s, nil
}

// initPtero runs before the dataplane starts: it reads Wings' config and
// the API key, and restores the saved allocation ports.
func (d *Daemon) initPtero() error {
	pc := d.base.Pterodactyl
	w, err := pterodactyl.ReadWings(pc.WingsConfig)
	if err != nil {
		return err
	}
	key, err := readSecret("pterodactyl.api_key_file", pc.APIKeyFile, 16)
	if err != nil {
		return err
	}
	p := &ptero{
		wings:  w,
		cache:  filepath.Join(filepath.Dir(d.opt.StatePath), "pterodactyl.json"),
		client: &pterodactyl.Client{Base: w.Remote, Key: key, UserAgent: "shield/" + Version, HTTP: &http.Client{Timeout: 15 * time.Second}},
		status: api.Ptero{Panel: w.Remote, NodeUUID: w.UUID},
	}
	d.ptero = p
	var c pteroCache
	if raw, err := os.ReadFile(p.cache); err == nil {
		if json.Unmarshal(raw, &c) == nil && c.NodeUUID == w.UUID {
			d.synced = c.Services
			d.cfg = effective(d.base, d.synced)
			p.status.FromCache = true
			p.status.Ports = countPorts(c.Services)
			d.log.Info("pterodactyl: restored saved allocation ports", "ports", p.status.Ports)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d.panelAddrs = resolvePanel(ctx, w.PanelHost())
	if len(d.panelAddrs) == 0 && len(d.base.RemoteAPI.Allow) == 0 && d.base.RemoteAPI.Enabled {
		d.log.Warn("pterodactyl: could not resolve the panel yet; remote API refuses everyone until it does", "panel", w.PanelHost())
	}
	return nil
}

func resolvePanel(ctx context.Context, host string) []netip.Addr {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	return slices.Compact(addrs)
}

// allocServices turns allocations into services: every port as tcp and
// udp, plus Wings' API and SFTP ports (tcp).
func allocServices(allocs []pterodactyl.Allocation, w *pterodactyl.Wings, pc config.Pterodactyl) []config.Service {
	ports := map[int]bool{}
	for _, a := range allocs {
		if a.Port < 1 || a.Port > 65535 || (pc.Allocations == "assigned" && !a.Assigned) {
			continue
		}
		ports[a.Port] = true
	}
	list := make([]int, 0, len(ports))
	for p := range ports {
		list = append(list, p)
	}
	sort.Ints(list)
	cookies := pc.SynCookies
	out := []config.Service{
		{Name: "wings-api", Protocol: "tcp", Port: w.API.Port},
		{Name: "wings-sftp", Protocol: "tcp", Port: w.System.SFTP.BindPort},
	}
	for _, p := range list {
		name := "pterodactyl:" + strconv.Itoa(p)
		out = append(out,
			config.Service{Name: name, Protocol: "tcp", Port: p, SynCookies: &cookies},
			config.Service{Name: name, Protocol: "udp", Port: p})
	}
	return out
}

func countPorts(s []config.Service) int {
	n := 0
	for _, x := range s {
		if strings.HasPrefix(x.Name, "pterodactyl:") && x.Protocol == "tcp" {
			n++
		}
	}
	return n
}

func sameServices(a, b []config.Service) bool {
	return slices.EqualFunc(a, b, func(x, y config.Service) bool {
		return x.Name == y.Name && x.Protocol == y.Protocol && x.Port == y.Port && x.SynCookiesFor() == y.SynCookiesFor()
	})
}

// syncOnce fetches the allocations and applies them. On any error the
// current ports stay as they are.
func (d *Daemon) syncOnce(ctx context.Context) error {
	p := d.ptero
	node, err := p.client.NodeByUUID(ctx, p.wings.UUID)
	if err != nil {
		return err
	}
	allocs, err := p.client.Allocations(ctx, node.ID)
	if err != nil {
		return err
	}
	d.mu.Lock()
	pc := d.base.Pterodactyl
	d.mu.Unlock()
	svcs := allocServices(allocs, p.wings, pc)

	addrs := resolvePanel(ctx, p.wings.PanelHost())

	d.mu.Lock()
	defer d.mu.Unlock()
	if len(addrs) > 0 && !slices.Equal(addrs, d.panelAddrs) {
		d.panelAddrs = addrs
		if d.remote != nil {
			if err := d.remote.configure(d.base.RemoteAPI, addrs); err != nil {
				d.log.Error("pterodactyl: updating remote API allow list", "err", err)
			}
		}
	}
	p.status.NodeID, p.status.NodeName = node.ID, node.Name
	if !sameServices(svcs, d.synced) {
		if err := d.applySynced(svcs); err != nil {
			return err
		}
		d.log.Info("pterodactyl: allocation ports applied", "node", node.Name, "ports", countPorts(svcs))
		if err := saveJSON(p.cache, pteroCache{NodeUUID: p.wings.UUID, Services: svcs}); err != nil {
			d.log.Warn("pterodactyl: saving allocation ports", "path", p.cache, "err", err)
		}
	}
	p.status.Ports = countPorts(svcs)
	p.status.FromCache = false
	return nil
}

// applySynced makes svcs the synced services; d.mu is held.
func (d *Daemon) applySynced(svcs []config.Service) error {
	old, oldSynced := d.cfg, d.synced
	d.synced = svcs
	d.cfg = effective(d.base, svcs)
	if d.off || d.objs == nil {
		return nil
	}
	err := d.applyDataplane()
	if err == nil {
		err = d.syncNetfilter()
	}
	if err != nil {
		d.cfg, d.synced = old, oldSynced
		if rerr := d.applyDataplane(); rerr != nil {
			d.log.Error("restoring old ports failed", "err", rerr)
		}
		d.syncNetfilter()
		return fmt.Errorf("applying allocation ports: %w", err)
	}
	return nil
}

func saveJSON(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// pteroLoop syncs now and then every sync_seconds until ctx ends.
func (d *Daemon) pteroLoop(ctx context.Context) {
	for {
		sctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		err := d.syncOnce(sctx)
		cancel()
		d.mu.Lock()
		wait := time.Duration(d.base.Pterodactyl.SyncSeconds) * time.Second
		st := &d.ptero.status
		if err != nil {
			if st.LastError != err.Error() {
				d.log.Warn("pterodactyl: sync failed, keeping current ports", "err", err)
			}
			st.LastError = err.Error()
			var ae *pterodactyl.APIError
			if errors.As(err, &ae) && ae.RetryAfter > wait {
				wait = ae.RetryAfter
			}
		} else {
			st.LastError = ""
			st.LastSync = time.Now().UTC().Format(time.RFC3339)
		}
		d.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Package daemon runs shield: it loads and attaches the BPF programs, keeps
// their maps in line with the config and the mitigation state, auto-blocks
// sources, and serves the CLI socket.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"shield/internal/api"
	"shield/internal/config"
	"shield/internal/detector"
	"shield/internal/history"
	"shield/internal/loader"
)

var Version = "dev"

type Options struct {
	ConfigPath string
	SocketPath string
	PinDir     string
	StatePath  string // history + baselines, saved on shutdown
	Log        *slog.Logger
}

const DefaultStatePath = "/var/lib/shield/state.json"

type Daemon struct {
	opt Options
	log *slog.Logger

	mu        sync.Mutex
	cfg       *config.Config
	objs      *loader.Objects
	xdp       link.Link
	xdpMode   string
	egress    *loader.Egress
	egressL   link.Link
	egressErr string
	nf        *netfilter
	state     detector.State
	forced    bool
	started   time.Time
	ab        *autoBlocker
	prev, cur *snapshot
	runtime   map[netip.Prefix]uint32 // allowlist entries added with `shield allow`
	warnings  []string
	off       bool
	cancel    context.CancelFunc
	ticks     int
	engine    *detector.Engine
	hist      *history.History
	prefixAB  *autoBlocker

	autoBlocks, prefixBlocks uint64
	metricsAddr              string

	base       *config.Config   // the config file; cfg = base + services shield adds (effective)
	synced     []config.Service // from the Pterodactyl panel
	panelAddrs []netip.Addr     // allowed to use the remote API
	remote     *remoteAPI
	remoteAddr string
	ptero      *ptero
}

// effective is base plus the services shield adds itself: the remote API
// port and the Pterodactyl allocations. Ports already listed are kept as
// the user wrote them.
func effective(base *config.Config, synced []config.Service) *config.Config {
	c := *base
	c.Services = slices.Clone(base.Services)
	have := map[string]bool{}
	for _, s := range c.Services {
		have[s.Protocol+"/"+strconv.Itoa(s.Port)] = true
	}
	add := func(s config.Service) {
		if k := s.Protocol + "/" + strconv.Itoa(s.Port); !have[k] {
			have[k] = true
			c.Services = append(c.Services, s)
		}
	}
	if base.RemoteAPI.Enabled {
		if p := base.RemoteAPIPort(); p != 0 {
			add(config.Service{Name: "shield-remote-api", Protocol: "tcp", Port: p})
		}
	}
	for _, s := range synced {
		add(s)
	}
	return &c
}

func New(cfg *config.Config, opt Options) *Daemon {
	if opt.SocketPath == "" {
		opt.SocketPath = api.DefaultSocket
	}
	if opt.PinDir == "" {
		opt.PinDir = loader.DefaultPinDir
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.StatePath == "" {
		opt.StatePath = DefaultStatePath
	}
	return &Daemon{
		opt:      opt,
		log:      opt.Log,
		base:     cfg,
		cfg:      effective(cfg, nil),
		nf:       &netfilter{iface: cfg.Interface},
		runtime:  map[netip.Prefix]uint32{},
		ab:       newAutoBlocker(cfg.AutoBlock.AfterSecondsOverLimit),
		prefixAB: newAutoBlocker(cfg.AutoBlock.AfterSecondsOverLimit),
		engine:   detector.New(engineParams(cfg), time.Now()),
		hist:     history.New(),
	}
}

// Run starts shield and blocks until ctx is cancelled or `shield off`.
func (d *Daemon) Run(ctx context.Context) error {
	ctx, d.cancel = context.WithCancel(ctx)
	defer d.cancel()
	if d.base.Pterodactyl.Enabled {
		if err := d.initPtero(); err != nil {
			return err
		}
	}
	if err := d.start(); err != nil {
		d.cleanup()
		return err
	}
	defer d.cleanup()

	ln, err := d.listen()
	if err != nil {
		return err
	}
	if d.cfg.Metrics.Enabled {
		addr, err := d.startMetrics(ctx)
		if err != nil {
			ln.Close()
			return fmt.Errorf("metrics listener %s: %w", d.cfg.Metrics.Listen, err)
		}
		d.mu.Lock()
		d.metricsAddr = addr
		d.mu.Unlock()
		d.log.Info("metrics endpoint", "addr", "http://"+addr+"/metrics")
	}
	if d.base.RemoteAPI.Enabled {
		addr, err := d.startRemote(ctx)
		if err != nil {
			ln.Close()
			return fmt.Errorf("remote API %s: %w", d.base.RemoteAPI.Listen, err)
		}
		d.mu.Lock()
		d.remoteAddr = addr
		d.mu.Unlock()
	}
	var wg sync.WaitGroup
	wg.Add(2)
	if d.ptero != nil {
		wg.Add(1)
		go func() { defer wg.Done(); d.pteroLoop(ctx) }()
	}
	go func() { defer wg.Done(); d.serve(ctx, ln) }()
	go func() { defer wg.Done(); d.eventLoop(ctx) }()
	defer wg.Wait()
	defer ln.Close()

	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			d.tick()
		}
	}
}

func (d *Daemon) start() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	c := d.cfg
	if _, err := net.InterfaceByName(c.Interface); err != nil {
		return fmt.Errorf("interface %q: %w", c.Interface, err)
	}

	var err error
	if c.FailMode == "keep" {
		var reset bool
		d.objs, reset, err = loader.LoadPinned(d.opt.PinDir)
		if reset {
			d.log.Warn("pinned maps did not match this version and were recreated; blocks and counters were reset")
		}
	} else {
		d.objs, err = loader.Load()
	}
	if err != nil {
		return err
	}

	// Configure before attaching: the program never sees a half-set policy.
	if err := d.applyDataplane(); err != nil {
		return err
	}
	if err := d.syncLists(true); err != nil {
		return err
	}

	if c.FailMode == "keep" {
		var reused bool
		d.xdp, d.xdpMode, reused, err = loader.AttachPinned(d.objs.Program(), c.Interface, c.XDPMode, true, d.opt.PinDir)
		if reused {
			d.log.Info("replaced the running shield program through its pinned link (no gap)")
		}
	} else {
		d.xdp, d.xdpMode, err = loader.Attach(d.objs.Program(), c.Interface, c.XDPMode, true)
	}
	if err != nil {
		return err
	}
	if d.xdpMode == "generic" {
		d.warn("XDP runs in generic mode: the NIC driver has no native XDP support, so packets are filtered later and at a much lower rate")
	}

	if d.egress, err = loader.LoadEgress(); err == nil {
		d.egressL, err = d.egress.Attach(c.Interface)
	}
	if err != nil {
		d.egressErr = err.Error()
		d.log.Warn("egress stats unavailable", "err", err)
	}

	if err := d.syncNetfilter(); err != nil {
		return err
	}
	if !d.objs.SynCookies {
		if d.objs.CookieErr != nil {
			d.log.Warn("SYN-cookie program did not load", "err", d.objs.CookieErr)
		}
		d.warn("no XDP SYN cookies, relying on kernel SYN cookies: " + d.objs.NoCookies)
	}
	if v, err := os.ReadFile("/proc/sys/net/ipv4/tcp_syncookies"); err == nil && strings.TrimSpace(string(v)) == "0" {
		d.warn("net.ipv4.tcp_syncookies is 0: kernel SYN cookies are off (set it to 1)")
	}
	if c.Mode == "monitor" {
		d.warn("monitor mode: nothing is dropped, would-drops are only counted")
	}
	saved, err := d.hist.Load(d.opt.StatePath, time.Now())
	if err != nil {
		d.log.Warn("could not load saved history/baselines", "path", d.opt.StatePath, "err", err)
	}
	d.engine.Restore(saved.Baseline, saved.LearningStart)
	d.started = time.Now()
	d.log.Info("shield started", "interface", c.Interface, "xdp_mode", d.xdpMode, "mode", c.Mode,
		"fail_mode", c.FailMode, "syn_cookies_xdp", d.objs.SynCookies, "egress", d.egressErr == "")
	return nil
}

func (d *Daemon) warn(msg string) {
	d.warnings = append(d.warnings, msg)
	d.log.Warn(msg)
}

// cleanup detaches everything, except with fail_mode: keep (unless `shield
// off`), where the pinned program, its maps and the SYNPROXY rules stay.
func (d *Daemon) cleanup() {
	d.mu.Lock()
	defer d.mu.Unlock()
	keep := d.cfg.FailMode == "keep" && !d.off
	if d.egressL != nil {
		d.egressL.Close()
	}
	if d.egress != nil {
		d.egress.Close()
	}
	if d.xdp != nil {
		if d.off && d.cfg.FailMode == "keep" {
			// Detach first, as loader.Unpin does: an unpinned link is released
			// only when bpffs evicts the inode (seconds later on 5.15).
			if err := d.xdp.Detach(); err != nil && !errors.Is(err, ebpf.ErrNotSupported) {
				d.log.Error("detach link", "err", err)
			}
			if err := d.xdp.Unpin(); err != nil {
				d.log.Error("unpin link", "err", err)
			}
		}
		d.xdp.Close()
	}
	if d.off && d.cfg.FailMode == "keep" {
		if err := loader.Unpin(d.opt.PinDir); err != nil {
			d.log.Error("remove pinned maps", "err", err)
		}
	}
	if !keep {
		if err := d.nf.remove(); err != nil {
			d.log.Error("remove nftables rules", "err", err)
		}
	}
	if d.objs != nil {
		d.objs.Close()
	}
	if !d.started.IsZero() {
		if err := d.hist.Save(d.opt.StatePath, d.engine.Baseline(), d.engine.Start()); err != nil {
			d.log.Error("save history/baselines", "path", d.opt.StatePath, "err", err)
		}
	}
	if keep && d.xdp != nil {
		d.log.Info("shield stopped; the filter stays attached (fail_mode: keep). `shield off` removes it")
	} else {
		d.log.Info("shield stopped; filter detached")
	}
}

// applyDataplane writes the config for the current state (atomic swap).
func (d *Daemon) applyDataplane() error {
	lc := dataplaneConfig(d.cfg, d.state, d.objs.SynCookies)
	if _, err := d.objs.Apply(lc, servicePorts(d.cfg)); err != nil {
		return fmt.Errorf("apply config: %w", err)
	}
	return nil
}

func (d *Daemon) desiredLists() (map[netip.Prefix]uint32, error) {
	want := map[netip.Prefix]uint32{}
	proxies, err := config.Prefixes(d.cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	for _, p := range proxies {
		want[p] = loader.ListProxy
	}
	for _, list := range [][]string{d.cfg.Management.Allow, d.cfg.Allowlist} {
		ps, err := config.Prefixes(list)
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			want[p] = loader.ListAllow // allow wins over proxy
		}
	}
	for p, k := range d.runtime {
		if _, ok := want[p]; !ok {
			want[p] = k
		}
	}
	return want, nil
}

// syncLists makes the allowlist map match config + runtime entries. New
// entries are added before old ones are removed, so a reload never opens a
// gap for a management address.
func (d *Daemon) syncLists(startup bool) error {
	want, err := d.desiredLists()
	if err != nil {
		return err
	}
	for p, k := range want {
		if err := d.objs.Allow(p, k); err != nil {
			return fmt.Errorf("allowlist %s: %w", p, err)
		}
	}
	have, err := d.objs.AllowEntries()
	if err != nil {
		return err
	}
	for p := range have {
		if _, ok := want[p]; !ok {
			if err := d.objs.Unallow(p); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *Daemon) syncNetfilter() error {
	if !d.objs.SynCookies || d.cfg.SynCookies == "off" {
		return d.nf.remove()
	}
	ports := cookiePorts(d.cfg)
	if err := d.nf.apply(ports); err != nil {
		return fmt.Errorf("SYNPROXY rules for XDP SYN cookies: %w (set syn_cookies: off to run without them)", err)
	}
	return nil
}

// Reload swaps in a new config. Interface, XDP mode and fail mode need a
// restart. On error the old config stays in force.
func (d *Daemon) Reload(c *config.Config) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	old, oldBase := d.cfg, d.base
	if c.Interface != old.Interface || c.XDPMode != old.XDPMode || c.FailMode != old.FailMode || c.Metrics != old.Metrics ||
		!sameListener(c.RemoteAPI, oldBase.RemoteAPI) ||
		c.Pterodactyl.Enabled != oldBase.Pterodactyl.Enabled || c.Pterodactyl.WingsConfig != oldBase.Pterodactyl.WingsConfig {
		return errors.New("interface, xdp_mode, fail_mode, metrics, remote_api listener/TLS and pterodactyl enabled/wings_config changes need a restart (systemctl restart shield)")
	}
	if d.remote != nil {
		if err := d.remote.configure(c.RemoteAPI, d.panelAddrs); err != nil {
			return fmt.Errorf("reload failed, old config kept: %w", err)
		}
	}
	if d.ptero != nil {
		key, err := readSecret("pterodactyl.api_key_file", c.Pterodactyl.APIKeyFile, 16)
		if err != nil {
			return fmt.Errorf("reload failed, old config kept: %w", err)
		}
		d.ptero.client.Key = key
	}
	d.base = c
	d.cfg = effective(c, d.synced)
	c = d.cfg
	err := d.applyDataplane()
	if err == nil {
		err = d.syncLists(false)
	}
	if err == nil {
		err = d.syncNetfilter()
	}
	if err != nil {
		d.cfg, d.base = old, oldBase
		if d.remote != nil {
			d.remote.configure(oldBase.RemoteAPI, d.panelAddrs)
		}
		if rerr := d.applyDataplane(); rerr != nil {
			d.log.Error("restoring old config failed", "err", rerr)
		}
		d.syncLists(false)
		d.syncNetfilter()
		return fmt.Errorf("reload failed, old config kept: %w", err)
	}
	d.ab.after = c.AutoBlock.AfterSecondsOverLimit
	d.prefixAB.after = c.AutoBlock.AfterSecondsOverLimit
	d.engine.SetParams(engineParams(c))
	d.log.Info("config reloaded", "mode", c.Mode, "services", len(c.Services))
	return nil
}

// ReloadFile loads, validates and applies the config file.
func (d *Daemon) ReloadFile() error {
	c, err := config.Load(d.opt.ConfigPath)
	if err != nil {
		return err
	}
	return d.Reload(c)
}

// setState switches the mitigation state and applies its limits.
func (d *Daemon) setState(s detector.State, why string) error {
	if s == d.state {
		return nil
	}
	old := d.state
	d.state = s
	if err := d.applyDataplane(); err != nil {
		d.state = old
		return err
	}
	if err := d.syncNetfilter(); err != nil {
		d.log.Error("netfilter", "err", err)
	}
	d.log.Warn("mitigation state changed", "from", old.String(), "to", s.String(), "reason", why)
	return nil
}

func (d *Daemon) eventLoop(ctx context.Context) {
	d.mu.Lock()
	rd, err := d.objs.EventReader()
	d.mu.Unlock()
	if err != nil {
		d.log.Error("event reader", "err", err)
		return
	}
	go func() { <-ctx.Done(); rd.Close() }()
	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			d.log.Error("read event", "err", err)
			continue
		}
		ev, err := loader.ParseEvent(rec.RawSample)
		if err != nil {
			continue
		}
		d.onEvent(ev)
	}
}

func (d *Daemon) onEvent(ev loader.Event) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.cfg.AutoBlock.Enabled || !d.ab.observe(ev.Source, ev.Time) {
		return
	}
	dur := time.Duration(d.cfg.AutoBlock.BlockSeconds) * time.Second
	if d.cfg.Mode != "enforce" {
		d.log.Warn("would auto-block (monitor mode)", "source", ev.Source.String(), "seconds", d.cfg.AutoBlock.BlockSeconds,
			"reason", loader.ReasonNames[ev.Reason])
		return
	}
	if err := d.objs.Block(ev.Source, dur); err != nil {
		d.log.Error("auto-block failed (blocklist full?)", "source", ev.Source.String(), "err", err)
		return
	}
	d.autoBlocks++
	d.log.Warn("auto-blocked", "source", ev.Source.String(), "seconds", d.cfg.AutoBlock.BlockSeconds,
		"reason", loader.ReasonNames[ev.Reason], "drops", ev.Drops)
}

// tick runs once a second.
func (d *Daemon) tick() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ticks++
	s, err := d.sample()
	if err != nil {
		d.log.Error("read stats", "err", err)
		return
	}
	d.prev, d.cur = d.cur, s
	d.ab.gc(loader.MonoNow())
	if d.ticks%10 == 0 {
		if n, err := d.objs.PurgeExpiredBlocks(); err != nil {
			d.log.Error("purge blocks", "err", err)
		} else if n > 0 {
			d.log.Info("expired blocks removed", "count", n)
		}
	}
	d.adapt()
}

// Off detaches everything now and stops the daemon.
func (d *Daemon) Off() {
	d.mu.Lock()
	d.off = true
	d.mu.Unlock()
	d.log.Warn("`shield off`: detaching and stopping")
	d.cancel()
}

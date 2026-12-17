package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"shield/internal/api"
	"shield/internal/config"
	"shield/internal/detector"
	"shield/internal/loader"
)

// ReadGroup is the group whose members may run read-only commands.
const ReadGroup = "shield"

func (d *Daemon) listen() (*net.UnixListener, error) {
	dir := filepath.Dir(d.opt.SocketPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	gid := -1
	if g, err := user.LookupGroup(ReadGroup); err == nil {
		gid, _ = strconv.Atoi(g.Gid)
	}
	// The directory guards the socket while it is created.
	if gid >= 0 {
		os.Chown(dir, 0, gid)
	}
	os.Remove(d.opt.SocketPath)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: d.opt.SocketPath, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(d.opt.SocketPath, 0o660); err != nil {
		ln.Close()
		return nil, err
	}
	if gid >= 0 {
		os.Chown(d.opt.SocketPath, 0, gid)
	}
	return ln, nil
}

func (d *Daemon) serve(ctx context.Context, ln *net.UnixListener) {
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			d.log.Error("accept", "err", err)
			continue
		}
		go d.handleConn(c)
	}
}

// peer returns the caller's uid and whether it is in the read group.
func peer(c *net.UnixConn) (uid uint32, inGroup bool, err error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, false, err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, false, err
	}
	if cerr != nil {
		return 0, false, cerr
	}
	return cred.Uid, inReadGroup(cred.Uid, cred.Gid), nil
}

func inReadGroup(uid, gid uint32) bool {
	g, err := user.LookupGroup(ReadGroup)
	if err != nil {
		return false
	}
	if g.Gid == strconv.Itoa(int(gid)) {
		return true
	}
	u, err := user.LookupId(strconv.Itoa(int(uid)))
	if err != nil {
		return false
	}
	ids, err := u.GroupIds()
	if err != nil {
		return false
	}
	for _, id := range ids {
		if id == g.Gid {
			return true
		}
	}
	return false
}

// authorize: root may do everything, group `shield` may read, others nothing.
func authorize(req api.Request, uid uint32, inGroup bool) error {
	if uid == 0 {
		return nil
	}
	if !inGroup {
		return fmt.Errorf("permission denied: run as root, or as a member of group %q for read-only commands", ReadGroup)
	}
	if !api.IsReadOnly(req) {
		return fmt.Errorf("permission denied: %q changes the filter and needs root", req.Cmd)
	}
	return nil
}

func (d *Daemon) handleConn(c *net.UnixConn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	var req api.Request
	resp := api.Response{}
	enc := json.NewEncoder(c)
	if err := json.NewDecoder(c).Decode(&req); err != nil {
		resp.Error = "bad request: " + err.Error()
		enc.Encode(resp)
		return
	}
	uid, inGroup, err := peer(c)
	if err == nil {
		err = authorize(req, uid, inGroup)
	}
	if err != nil {
		resp.Error = err.Error()
		enc.Encode(resp)
		return
	}
	resp = d.exec(req, fmt.Sprintf("uid %d", uid))
	enc.Encode(resp)
	if req.Cmd == "off" && resp.OK {
		d.Off()
	}
}

// exec runs a command and logs every one that changes something, with who
// asked (a local uid or a remote address).
func (d *Daemon) exec(req api.Request, who string) api.Response {
	resp := api.Response{}
	data, err := d.handle(req)
	if err != nil {
		resp.Error = err.Error()
	} else {
		resp.OK = true
		if data != nil {
			resp.Data, _ = json.Marshal(data)
		}
	}
	if !api.IsReadOnly(req) {
		d.log.Info("command", "cmd", req.Cmd, "args", req.Args, "by", who, "ok", resp.OK, "err", resp.Error)
	}
	return resp
}

func (d *Daemon) handle(req api.Request) (any, error) {
	arg := func(i int) string {
		if i < len(req.Args) {
			return req.Args[i]
		}
		return ""
	}
	switch req.Cmd {
	case "status":
		return d.status(), nil
	case "stats":
		return d.stats(), nil
	case "traffic":
		return d.traffic(), nil
	case "top":
		n := 20
		if a := arg(0); a != "" {
			v, err := strconv.Atoi(a)
			if err != nil || v < 1 {
				return nil, fmt.Errorf("top: bad count %q", a)
			}
			n = v
		}
		return d.top(n), nil
	case "blocks":
		return d.blocks()
	case "allowlist":
		return d.allowlist()
	case "block":
		p, err := config.ParsePrefix(arg(0))
		if err != nil {
			return nil, err
		}
		secs := 0
		if a := arg(1); a != "" {
			if secs, err = strconv.Atoi(a); err != nil || secs < 0 {
				return nil, fmt.Errorf("block: bad seconds %q", a)
			}
		}
		return nil, d.block(p, time.Duration(secs)*time.Second)
	case "unblock":
		p, err := config.ParsePrefix(arg(0))
		if err != nil {
			return nil, err
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		return nil, d.objs.Unblock(p)
	case "allow":
		p, err := config.ParsePrefix(arg(0))
		if err != nil {
			return nil, err
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if err := d.objs.Allow(p, loader.ListAllow); err != nil {
			return nil, err
		}
		d.runtime[p] = loader.ListAllow
		return nil, nil
	case "unallow":
		p, err := config.ParsePrefix(arg(0))
		if err != nil {
			return nil, err
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if _, ok := d.runtime[p]; !ok {
			return nil, fmt.Errorf("%s is not a runtime entry; remove it from the config file and reload", p)
		}
		delete(d.runtime, p)
		return nil, d.objs.Unallow(p)
	case "reload":
		return nil, d.ReloadFile()
	case "mitigation":
		return d.mitigation(req.Args)
	case "history":
		return d.history(arg(0))
	case "off":
		return nil, nil // handled after the response is sent
	default:
		return nil, fmt.Errorf("unknown command %q", req.Cmd)
	}
}

func (d *Daemon) block(p netip.Prefix, dur time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	// Refuse to block a management/allowlisted address: it would be ignored
	// by the dataplane anyway and suggests a mistake.
	want, _ := d.desiredLists()
	for a, k := range want {
		if k == loader.ListAllow && (a.Overlaps(p)) {
			return fmt.Errorf("%s overlaps allowlisted %s; remove it from the allowlist first", p, a)
		}
	}
	return d.objs.Block(p, dur)
}

func (d *Daemon) status() api.Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := api.Status{
		Version:          Version,
		Interface:        d.cfg.Interface,
		Mode:             d.cfg.Mode,
		XDPMode:          d.xdpMode,
		FailMode:         d.cfg.FailMode,
		State:            d.state.String(),
		StateForced:      d.forced,
		UptimeSeconds:    int64(time.Since(d.started).Seconds()),
		ConfigPath:       d.opt.ConfigPath,
		Warnings:         d.warnings,
		SynCookiesActive: dataplaneConfig(d.cfg, d.state, d.objs.SynCookies).Flags&loader.FlagSynCookie != 0,
		Learning:         d.learning(),
	}
	switch {
	case !d.objs.SynCookies:
		s.SynCookies = "kernel only: " + d.objs.NoCookies
	case d.cfg.SynCookies == "off":
		s.SynCookies = "off (kernel SYN cookies only)"
	default:
		s.SynCookies = "xdp, " + d.cfg.SynCookies
	}
	if d.egressL != nil {
		s.Egress = "tcx"
	} else {
		s.Egress = "unavailable: " + d.egressErr
	}
	if bs, err := d.objs.Blocks(); err == nil {
		s.Blocks = len(bs)
	}
	if d.cur != nil {
		s.TrackedSources = len(d.cur.sources)
	}
	s.RemoteAPI = d.remoteAddr
	if d.ptero != nil {
		p := d.ptero.status
		s.Pterodactyl = &p
	}
	return s
}

func (d *Daemon) stats() api.Stats {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := api.Stats{Mode: d.cfg.Mode}
	if d.cur == nil {
		return st
	}
	dt := d.dt()
	for i, c := range d.cur.reasons {
		a := api.Counter{Name: loader.ReasonNames[i], Packets: c.Packets, Bytes: c.Bytes}
		if d.prev != nil {
			a.PPS = rate(c.Packets, d.prev.reasons[i].Packets, dt)
			a.BPS = 8 * rate(c.Bytes, d.prev.reasons[i].Bytes, dt)
		}
		st.Reasons = append(st.Reasons, a)
	}
	st.TotalPPS, _, st.DropPPS = d.totals()
	return st
}

func protoCounters(cur, prev []loader.Counter, dt float64) []api.Counter {
	out := make([]api.Counter, len(cur))
	for i, c := range cur {
		out[i] = api.Counter{Name: loader.ProtoNames[i], Packets: c.Packets, Bytes: c.Bytes}
		if prev != nil {
			out[i].PPS = rate(c.Packets, prev[i].Packets, dt)
			out[i].BPS = 8 * rate(c.Bytes, prev[i].Bytes, dt)
		}
	}
	return out
}

func (d *Daemon) traffic() api.Traffic {
	d.mu.Lock()
	defer d.mu.Unlock()
	t := api.Traffic{EgressAvailable: d.egressL != nil}
	if d.cur == nil {
		return t
	}
	dt := d.dt()
	var prevIn, prevOut []loader.Counter
	if d.prev != nil {
		prevIn, prevOut = d.prev.protoIn, d.prev.protoOut
	}
	t.In = protoCounters(d.cur.protoIn, prevIn, dt)
	if d.cur.protoOut != nil {
		t.Out = protoCounters(d.cur.protoOut, prevOut, dt)
	}
	prevPorts := map[[2]int]loader.Counter{}
	if d.prev != nil {
		for _, p := range d.prev.ports {
			prevPorts[[2]int{int(p.Proto), int(p.Port)}] = p.Counter
		}
	}
	names := map[[2]int]string{}
	for _, s := range d.cfg.Services {
		proto := unix.IPPROTO_UDP
		if s.Protocol == "tcp" {
			proto = unix.IPPROTO_TCP
		}
		names[[2]int{proto, s.Port}] = s.Name
	}
	for _, p := range d.cur.ports {
		k := [2]int{int(p.Proto), int(p.Port)}
		pt := api.PortTraffic{Proto: "udp", Port: int(p.Port), Name: names[k],
			Counter: api.Counter{Packets: p.Packets, Bytes: p.Bytes}}
		if p.Proto == unix.IPPROTO_TCP {
			pt.Proto = "tcp"
		}
		if p.Port == 0 {
			pt.Name = "(unlisted ports)"
		}
		if pp, ok := prevPorts[k]; ok {
			pt.PPS = rate(p.Packets, pp.Packets, dt)
			pt.BPS = 8 * rate(p.Bytes, pp.Bytes, dt)
		}
		t.Ports = append(t.Ports, pt)
	}
	sort.Slice(t.Ports, func(i, j int) bool { return t.Ports[i].Packets > t.Ports[j].Packets })
	return t
}

func (d *Daemon) top(n int) []api.Source {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cur == nil {
		return nil
	}
	dt := d.dt()
	prev := map[netip.Prefix]uint64{}
	if d.prev != nil {
		for _, s := range d.prev.sources {
			prev[s.Prefix] = s.Packets
		}
	}
	now := loader.MonoNow()
	out := make([]api.Source, 0, len(d.cur.sources))
	for _, s := range d.cur.sources {
		a := api.Source{Source: s.Prefix.String(), Packets: s.Packets, Bytes: s.Bytes, Drops: s.Drops,
			LastSeenSecAgo: float64(now-min(now, s.LastSeen)) / 1e9}
		if p, ok := prev[s.Prefix]; ok {
			a.PPS = rate(s.Packets, p, dt)
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PPS != out[j].PPS {
			return out[i].PPS > out[j].PPS
		}
		return out[i].Packets > out[j].Packets
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func (d *Daemon) blocks() ([]api.Block, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	bs, err := d.objs.Blocks()
	if err != nil {
		return nil, err
	}
	out := []api.Block{}
	for _, b := range bs {
		a := api.Block{Prefix: b.Prefix.String()}
		if !b.Expires.IsZero() {
			left := int64(time.Until(b.Expires).Seconds())
			if left <= 0 {
				continue // expired, waiting for purge
			}
			a.Expires = b.Expires.Format(time.RFC3339)
			a.RemainingSeconds = left
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Prefix < out[j].Prefix })
	return out, nil
}

func (d *Daemon) allowlist() ([]api.AllowEntry, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	have, err := d.objs.AllowEntries()
	if err != nil {
		return nil, err
	}
	out := []api.AllowEntry{}
	for p, k := range have {
		e := api.AllowEntry{Prefix: p.String(), Kind: "allow", Origin: "config"}
		if k == loader.ListProxy {
			e.Kind = "proxy"
		}
		if _, ok := d.runtime[p]; ok {
			e.Origin = "runtime"
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Prefix < out[j].Prefix })
	return out, nil
}

func (d *Daemon) mitigation(args []string) (any, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case len(args) == 0:
		return d.mitigationInfo(), nil
	case len(args) == 2 && args[0] == "set":
		s, err := detector.ParseState(args[1])
		if err != nil {
			return nil, err
		}
		if err := d.setState(s, "manual override"); err != nil {
			return nil, err
		}
		d.forced = true
		return d.mitigationInfo(), nil
	case len(args) == 1 && args[0] == "auto":
		d.forced = false
		if err := d.setState(d.engine.State(), "back to automatic"); err != nil {
			return nil, err
		}
		d.log.Info("mitigation back to automatic", "state", d.state.String())
		return d.mitigationInfo(), nil
	}
	return nil, errors.New("usage: mitigation [set <state> | auto]")
}

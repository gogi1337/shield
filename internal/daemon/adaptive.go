package daemon

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"shield/internal/api"
	"shield/internal/config"
	"shield/internal/detector"
	"shield/internal/history"
	"shield/internal/loader"
)

func engineParams(c *config.Config) detector.Params {
	a := c.Adaptive
	return detector.Params{
		Learning:    time.Duration(a.LearningSeconds) * time.Second,
		HalfLife:    time.Duration(a.BaselineHalfLifeSeconds) * time.Second,
		EnterFactor: [3]float64{a.EnterFactor.Elevated, a.EnterFactor.Mitigating, a.EnterFactor.HighRisk},
		AbsolutePPS: [3]float64{a.AbsolutePPS.Elevated, a.AbsolutePPS.Mitigating, a.AbsolutePPS.HighRisk},
		EnterAfter:  a.EnterAfterSeconds,
		ExitAfter:   a.ExitAfterSeconds,
	}
}

// metricsFrom computes the per-second metrics the engine watches.
//
//	pps, bps, drop_pps          all ingress
//	tcp_pps udp_pps icmp_pps other_pps
//	syn_pps                     TCP SYNs without ACK
//	sources                     sources (IPv4 /32, IPv6 /64) seen in the last interval
//	prefixes                    distinct IPv4 /24 + IPv6 /48 among them
//	port:<proto>/<n>            pps per listed service port
func metricsFrom(prev, cur *snapshot, nowMono uint64) map[string]float64 {
	dt := cur.at.Sub(prev.at).Seconds()
	m := map[string]float64{}
	for i := range cur.reasons {
		p := rate(cur.reasons[i].Packets, prev.reasons[i].Packets, dt)
		m["pps"] += p
		m["bps"] += 8 * rate(cur.reasons[i].Bytes, prev.reasons[i].Bytes, dt)
		if loader.IsDrop(i) {
			m["drop_pps"] += p
		}
	}
	for i, name := range []string{"other_pps", "tcp_pps", "udp_pps", "icmp_pps"} {
		m[name] = rate(cur.protoIn[i].Packets, prev.protoIn[i].Packets, dt)
	}
	m["syn_pps"] = rate(cur.syn.Packets, prev.syn.Packets, dt)

	window := uint64((dt + 0.5) * 1e9)
	prefixes := map[netip.Prefix]bool{}
	for _, s := range cur.sources {
		if nowMono-min(nowMono, s.LastSeen) <= window {
			m["sources"]++
			prefixes[aggregate(s.Prefix)] = true
		}
	}
	m["prefixes"] = float64(len(prefixes))

	prevPorts := map[[2]int]uint64{}
	for _, p := range prev.ports {
		prevPorts[[2]int{int(p.Proto), int(p.Port)}] = p.Packets
	}
	for _, p := range cur.ports {
		if p.Port == 0 {
			continue
		}
		proto := "udp"
		if p.Proto == unix.IPPROTO_TCP {
			proto = "tcp"
		}
		m["port:"+proto+"/"+strconv.Itoa(int(p.Port))] = rate(p.Packets, prevPorts[[2]int{int(p.Proto), int(p.Port)}], dt)
	}
	return m
}

// aggregate maps a source to its prefix for prefix-level limits:
// IPv4 /32 -> /24, IPv6 /64 -> /48.
func aggregate(p netip.Prefix) netip.Prefix {
	bits := 24
	if p.Addr().Is6() {
		bits = 48
	}
	a, _ := p.Addr().Prefix(bits)
	return a
}

// prefixRates sums the pps of the sources in each aggregate prefix.
func prefixRates(prev, cur *snapshot) map[netip.Prefix]float64 {
	dt := cur.at.Sub(prev.at).Seconds()
	before := map[netip.Prefix]uint64{}
	for _, s := range prev.sources {
		before[s.Prefix] = s.Packets
	}
	out := map[netip.Prefix]float64{}
	for _, s := range cur.sources {
		b, ok := before[s.Prefix]
		if !ok {
			continue // new this second; counted from the next sample on
		}
		out[aggregate(s.Prefix)] += rate(s.Packets, b, dt)
	}
	return out
}

// adapt runs once a second after sampling: adaptive engine, history and
// prefix-level limits.
func (d *Daemon) adapt() {
	if d.prev == nil || d.cur == nil {
		return
	}
	now := time.Now()
	if d.cfg.Adaptive.Enabled {
		st, changed := d.engine.Step(now, metricsFrom(d.prev, d.cur, loader.MonoNow()))
		if changed && d.forced {
			d.log.Info("adaptive engine changed state while overridden", "engine_state", st.String(), "reason", d.engine.Reason())
		}
		if !d.forced && st != d.state {
			if err := d.setState(st, d.engine.Reason()); err != nil {
				d.log.Error("apply mitigation state", "err", err)
			}
		}
	}
	pps, bps, drop := d.totals()
	d.hist.Add(history.Point{T: now, PPS: pps, BPS: bps, DropPPS: drop, State: d.state.String()})
	if d.state == detector.Mitigating || d.state == detector.HighRisk {
		d.prefixLimits()
	}
}

// prefixLimits blocks an IPv4 /24 or IPv6 /48 whose sources together stay
// above limits.per_prefix_pps for after_seconds_over_limit seconds. This
// catches floods spread over many addresses of one network, each under the
// per-source limit. Active in MITIGATING and HIGH_RISK.
func (d *Daemon) prefixLimits() {
	if !d.cfg.AutoBlock.Enabled {
		return
	}
	limit := float64(d.cfg.PrefixPPS())
	if limit == 0 {
		return
	}
	now := loader.MonoNow()
	for p, pps := range prefixRates(d.prev, d.cur) {
		if pps <= limit || !d.prefixAB.observe(p, now) {
			continue
		}
		dur := time.Duration(d.cfg.AutoBlock.BlockSeconds) * time.Second
		if d.cfg.Mode != "enforce" {
			d.log.Warn("would block prefix (monitor mode)", "prefix", p.String(), "pps", int(pps))
			continue
		}
		if err := d.objs.Block(p, dur); err != nil {
			d.log.Error("prefix block failed", "prefix", p.String(), "err", err)
			continue
		}
		d.prefixBlocks++
		d.log.Warn("prefix blocked", "prefix", p.String(), "pps", int(pps), "limit", int(limit), "seconds", d.cfg.AutoBlock.BlockSeconds)
	}
	d.prefixAB.gc(now)
}

func (d *Daemon) learning() bool {
	return d.cfg.Adaptive.Enabled && d.engine.LearningLeft(time.Now()) > 0
}

func (d *Daemon) mitigationInfo() api.Mitigation {
	m := api.Mitigation{
		State:    d.state.String(),
		Forced:   d.forced,
		Learning: d.learning(),
		Since:    d.engine.Since().Format(time.RFC3339),
		Baseline: maps.Clone(d.engine.Baseline()),
		Current:  maps.Clone(d.engine.Last()),
	}
	if m.Learning {
		m.LearningLeftSec = int64(d.engine.LearningLeft(time.Now()).Seconds())
	}
	if !d.cfg.Adaptive.Enabled {
		m.Since = ""
	}
	return m
}

// history: up to 10m as 1-second points, up to 24h as 1-minute averages,
// up to 7d as 1-hour averages. Default 1h.
func (d *Daemon) history(window string) ([]api.HistoryPoint, error) {
	dur := time.Hour
	if window != "" {
		var err error
		if n, ok := strings.CutSuffix(window, "d"); ok {
			days, perr := strconv.Atoi(n)
			dur, err = time.Duration(days)*24*time.Hour, perr
		} else {
			dur, err = time.ParseDuration(window)
		}
		if err != nil || dur <= 0 || dur > 7*24*time.Hour {
			return nil, fmt.Errorf("history: window %q must be like 5m, 1h, 24h or 7d (max 7d)", window)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	var ps []history.Point
	switch {
	case dur <= 10*time.Minute:
		ps = d.hist.Seconds(dur, now)
	case dur <= 24*time.Hour:
		ps = d.hist.Minutes(dur, now)
	default:
		ps = d.hist.Hours(dur, now)
	}
	out := make([]api.HistoryPoint, len(ps))
	for i, p := range ps {
		out[i] = api.HistoryPoint{Time: p.T, PPS: p.PPS, BPS: p.BPS, DropPPS: p.DropPPS, State: p.State}
	}
	if len(out) == 0 {
		return out, errors.New("no history yet for that window")
	}
	return out, nil
}

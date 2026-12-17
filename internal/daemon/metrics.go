package daemon

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sort"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"shield/internal/detector"
	"shield/internal/loader"
	"shield/internal/metrics"
)

// startMetrics serves /metrics until ctx ends. Returns the bound address.
func (d *Daemon) startMetrics(ctx context.Context) (string, error) {
	ln, err := net.Listen("tcp", d.cfg.Metrics.Listen)
	if err != nil {
		return "", err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		metrics.Write(w, d.families())
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			d.log.Error("metrics server", "err", err)
		}
	}()
	return ln.Addr().String(), nil
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// families builds the metric set from the latest sample.
func (d *Daemon) families() []*metrics.Family {
	d.mu.Lock()
	defer d.mu.Unlock()
	f := func(name, help string, t metrics.Type) *metrics.Family {
		return &metrics.Family{Name: name, Help: help, Type: t}
	}
	up := f("shield_up", "1 while the daemon runs.", metrics.Gauge)
	up.Add(1)
	info := f("shield_info", "Build and runtime info.", metrics.Gauge)
	info.Add(1, "version", Version, "interface", d.cfg.Interface, "xdp_mode", d.xdpMode,
		"mode", d.cfg.Mode, "fail_mode", d.cfg.FailMode)

	state := f("shield_state", "Mitigation state (1 for the current one).", metrics.Gauge)
	for s := detector.Normal; s <= detector.Recovery; s++ {
		state.Add(b2f(s == d.state), "state", s.String())
	}
	forced := f("shield_state_forced", "1 if the state was set by hand.", metrics.Gauge)
	forced.Add(b2f(d.forced))
	learning := f("shield_learning", "1 while the adaptive engine only learns.", metrics.Gauge)
	learning.Add(b2f(d.learning()))
	enforce := f("shield_enforce", "1 in enforce mode, 0 in monitor mode.", metrics.Gauge)
	enforce.Add(b2f(d.cfg.Mode == "enforce"))
	cookies := f("shield_syn_cookies_active", "1 while XDP SYN cookies answer SYNs.", metrics.Gauge)
	cookies.Add(b2f(dataplaneConfig(d.cfg, d.state, d.objs.SynCookies).Flags&loader.FlagSynCookie != 0))
	autoB := f("shield_auto_blocks_total", "Sources blocked automatically since start.", metrics.Counter)
	autoB.Add(float64(d.autoBlocks), "kind", "source")
	autoB.Add(float64(d.prefixBlocks), "kind", "prefix")

	out := []*metrics.Family{up, info, state, forced, learning, enforce, cookies, autoB}
	if d.cur == nil {
		return out
	}
	pk := f("shield_packets_total", "Ingress packets by verdict reason (drop_* = would drop in monitor mode).", metrics.Counter)
	by := f("shield_bytes_total", "Ingress bytes by verdict reason.", metrics.Counter)
	for i, c := range d.cur.reasons {
		pk.Add(float64(c.Packets), "reason", loader.ReasonNames[i])
		by.Add(float64(c.Bytes), "reason", loader.ReasonNames[i])
	}
	pp := f("shield_protocol_packets_total", "Packets by direction and protocol.", metrics.Counter)
	pb := f("shield_protocol_bytes_total", "Bytes by direction and protocol.", metrics.Counter)
	for i, c := range d.cur.protoIn {
		pp.Add(float64(c.Packets), "direction", "in", "proto", loader.ProtoNames[i])
		pb.Add(float64(c.Bytes), "direction", "in", "proto", loader.ProtoNames[i])
	}
	for i, c := range d.cur.protoOut {
		pp.Add(float64(c.Packets), "direction", "out", "proto", loader.ProtoNames[i])
		pb.Add(float64(c.Bytes), "direction", "out", "proto", loader.ProtoNames[i])
	}
	syn := f("shield_syn_packets_total", "Ingress TCP SYNs (without ACK).", metrics.Counter)
	syn.Add(float64(d.cur.syn.Packets))

	names := map[[2]int]string{}
	for _, s := range d.cfg.Services {
		proto := unix.IPPROTO_UDP
		if s.Protocol == "tcp" {
			proto = unix.IPPROTO_TCP
		}
		names[[2]int{proto, s.Port}] = s.Name
	}
	ports := append([]loader.PortStat(nil), d.cur.ports...)
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].Proto != ports[j].Proto {
			return ports[i].Proto < ports[j].Proto
		}
		return ports[i].Port < ports[j].Port
	})
	ppk := f("shield_port_packets_total", "Ingress packets per service port (port 0 = all unlisted ports).", metrics.Counter)
	pby := f("shield_port_bytes_total", "Ingress bytes per service port.", metrics.Counter)
	for _, p := range ports {
		proto := "udp"
		if p.Proto == unix.IPPROTO_TCP {
			proto = "tcp"
		}
		svc := names[[2]int{int(p.Proto), int(p.Port)}]
		if p.Port == 0 {
			svc = "unlisted"
		}
		port := strconv.Itoa(int(p.Port))
		ppk.Add(float64(p.Packets), "proto", proto, "port", port, "service", svc)
		pby.Add(float64(p.Bytes), "proto", proto, "port", port, "service", svc)
	}
	srcs := f("shield_tracked_sources", "Sources in the per-source table (max 65536, LRU).", metrics.Gauge)
	srcs.Add(float64(len(d.cur.sources)))
	blocks := f("shield_blocks", "Active blocklist entries.", metrics.Gauge)
	if bs, err := d.objs.Blocks(); err == nil {
		n := 0
		for _, b := range bs {
			if b.Expires.IsZero() || time.Until(b.Expires) > 0 {
				n++
			}
		}
		blocks.Add(float64(n))
	}
	base := f("shield_baseline", "Adaptive baseline per metric.", metrics.Gauge)
	cur := f("shield_current", "Last per-second value per adaptive metric.", metrics.Gauge)
	for _, m := range sortedKeys(d.engine.Baseline()) {
		base.Add(d.engine.Baseline()[m], "metric", m)
	}
	for _, m := range sortedKeys(d.engine.Last()) {
		cur.Add(d.engine.Last()[m], "metric", m)
	}
	return append(out, pk, by, pp, pb, syn, ppk, pby, srcs, blocks, base, cur)
}

func sortedKeys(m map[string]float64) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

package daemon

import (
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"shield/internal/api"
	"shield/internal/history"
	"shield/internal/loader"
)

func snap(at time.Time, mul uint64, now uint64) *snapshot {
	s := &snapshot{
		at:      at,
		reasons: make([]loader.Counter, loader.NumReasons),
		protoIn: make([]loader.Counter, loader.NumProtos),
	}
	s.reasons[0] = loader.Counter{Packets: 1000 * mul, Bytes: 100000 * mul} // pass
	s.reasons[9] = loader.Counter{Packets: 10 * mul, Bytes: 1000 * mul}     // drop_rate_source
	s.protoIn[1] = loader.Counter{Packets: 800 * mul}                       // tcp
	s.protoIn[2] = loader.Counter{Packets: 210 * mul}                       // udp
	s.syn = loader.Counter{Packets: 50 * mul}
	s.ports = []loader.PortStat{{Proto: unix.IPPROTO_TCP, Port: 25565, Counter: loader.Counter{Packets: 700 * mul}}, {Proto: unix.IPPROTO_TCP, Port: 0}}
	s.sources = []loader.Source{
		{Prefix: netip.MustParsePrefix("198.51.100.1/32"), Packets: 400 * mul, LastSeen: now},
		{Prefix: netip.MustParsePrefix("198.51.100.2/32"), Packets: 400 * mul, LastSeen: now},
		{Prefix: netip.MustParsePrefix("2001:db8:1:2::/64"), Packets: 210 * mul, LastSeen: now},
		{Prefix: netip.MustParsePrefix("203.0.113.9/32"), Packets: 0, LastSeen: now - 60e9}, // idle
	}
	return s
}

func TestMetricsFrom(t *testing.T) {
	t0 := time.Unix(1000, 0)
	now := uint64(5000e9)
	m := metricsFrom(snap(t0, 1, now-2e9), snap(t0.Add(time.Second), 2, now), now)
	want := map[string]float64{
		"pps": 1010, "bps": 8 * 101000, "drop_pps": 10, "tcp_pps": 800, "udp_pps": 210,
		"icmp_pps": 0, "other_pps": 0, "syn_pps": 50, "sources": 3, "prefixes": 2, "port:tcp/25565": 700,
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %v, want %v", k, m[k], v)
		}
	}
	if _, ok := m["port:tcp/0"]; ok {
		t.Error("unlisted-port aggregate should not be a metric")
	}
}

func TestPrefixRates(t *testing.T) {
	t0 := time.Unix(1000, 0)
	r := prefixRates(snap(t0, 1, 0), snap(t0.Add(time.Second), 3, 0))
	if r[netip.MustParsePrefix("198.51.100.0/24")] != 1600 || r[netip.MustParsePrefix("2001:db8:1::/48")] != 420 {
		t.Fatalf("prefix rates = %v", r)
	}
}

func TestDaemonAdaptiveAndHistory(t *testing.T) {
	requireLab(t)
	veth(t, "shd4")
	y := strings.Replace(labConfig, "adaptive: {enabled: false}", "adaptive: {enabled: true, learning_seconds: 3600}", 1)
	l := startLab(t, "shd4", y)
	time.Sleep(2500 * time.Millisecond)

	var st api.Status
	if err := l.call("status", &st); err != nil || !st.Learning {
		t.Fatalf("status = %+v, %v (want learning)", st, err)
	}
	var m api.Mitigation
	if err := l.call("mitigation", &m); err != nil || !m.Learning || m.LearningLeftSec < 3500 || len(m.Current) == 0 {
		t.Fatalf("mitigation = %+v, %v", m, err)
	}
	if _, ok := m.Current["syn_pps"]; !ok {
		t.Errorf("current metrics = %v", m.Current)
	}
	var h []api.HistoryPoint
	if err := l.call("history", &h, "5m"); err != nil || len(h) < 1 || h[0].State != "NORMAL" {
		t.Fatalf("history = %v, %v", h, err)
	}
	if err := l.call("history", &h, "30d"); err == nil {
		t.Error("history 30d accepted")
	}
	// Forced state wins over the engine until `auto`.
	if err := l.call("mitigation", &m, "set", "HIGH_RISK"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond)
	l.call("status", &st)
	if st.State != "HIGH_RISK" {
		t.Errorf("engine overrode a forced state: %s", st.State)
	}
	if err := l.call("mitigation", &m, "auto"); err != nil || m.State != "NORMAL" {
		t.Errorf("auto: %+v %v", m, err)
	}

	if err := l.stop(); err != nil {
		t.Fatal(err)
	}
	statePath := l.d.opt.StatePath
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("state not saved: %v", err)
	}
	saved, err := history.New().Load(statePath, time.Now())
	if err != nil || len(saved.Baseline) == 0 || saved.LearningStart.IsZero() {
		t.Fatalf("saved = %+v, %v", saved, err)
	}
}

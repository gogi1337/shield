package detector

import (
	"testing"
	"time"
)

func params() Params {
	return Params{
		Learning:    10 * time.Second,
		HalfLife:    5 * time.Second,
		EnterFactor: [3]float64{3, 6, 12},
		AbsolutePPS: [3]float64{50000, 150000, 500000},
		EnterAfter:  3,
		ExitAfter:   5,
	}
}

func normal() map[string]float64 {
	return map[string]float64{"pps": 2000, "bps": 20e6, "syn_pps": 100, "udp_pps": 300, "tcp_pps": 1700, "sources": 200, "drop_pps": 0}
}

// feed runs n seconds of m and returns the states seen.
func feed(e *Engine, t *time.Time, n int, m map[string]float64) []State {
	var out []State
	for i := 0; i < n; i++ {
		*t = t.Add(time.Second)
		s, _ := e.Step(*t, m)
		out = append(out, s)
	}
	return out
}

func scaled(f float64, keys ...string) map[string]float64 {
	m := normal()
	for _, k := range keys {
		m[k] *= f
	}
	return m
}

func TestLearningOnlyObserves(t *testing.T) {
	now := time.Unix(0, 0)
	e := New(params(), now)
	for _, s := range feed(e, &now, 9, scaled(100, "pps", "syn_pps")) {
		if s != Normal {
			t.Fatal("escalated while learning")
		}
	}
	if e.LearningLeft(now) == 0 {
		t.Fatal("learning ended early")
	}
}

func TestEscalationNeedsTwoMetricsAndTime(t *testing.T) {
	now := time.Unix(0, 0)
	e := New(params(), now)
	feed(e, &now, 30, normal())
	base := e.Baseline()["pps"]
	if base < 1900 || base > 2100 {
		t.Fatalf("baseline pps = %.0f", base)
	}

	// One metric far above baseline: never escalates, and is not learned.
	synBase := e.Baseline()["syn_pps"]
	for _, s := range feed(e, &now, 10, scaled(50, "syn_pps")) {
		if s != Normal {
			t.Fatal("escalated on a single metric")
		}
	}
	if e.Baseline()["syn_pps"] != synBase {
		t.Errorf("single-metric anomaly was learned: %.0f -> %.0f", synBase, e.Baseline()["syn_pps"])
	}
	// Two metrics, but only for 2 seconds (< EnterAfter): no change.
	for _, s := range feed(e, &now, 2, scaled(4, "pps", "tcp_pps")) {
		if s != Normal {
			t.Fatal("escalated on a 2-second spike")
		}
	}
	feed(e, &now, 1, normal())
	// Sustained 4x on two metrics: ELEVATED after 3 seconds.
	st := feed(e, &now, 3, scaled(4, "pps", "tcp_pps"))
	if st[1] != Normal || st[2] != Elevated {
		t.Fatalf("states = %v", st)
	}
	if e.Reason() == "" {
		t.Error("no reason recorded")
	}
	// Baseline frozen during the attack.
	if e.Baseline()["pps"] != base && e.Baseline()["pps"] > 1.01*base {
		t.Errorf("baseline moved during attack: %.0f -> %.0f", base, e.Baseline()["pps"])
	}
}

func TestJumpToHighRiskAndRecovery(t *testing.T) {
	now := time.Unix(0, 0)
	e := New(params(), now)
	feed(e, &now, 30, normal())
	frozen := e.Baseline()["pps"]

	st := feed(e, &now, 3, scaled(20, "pps", "syn_pps", "sources"))
	if st[2] != HighRisk {
		t.Fatalf("want HIGH_RISK directly, got %v", st)
	}
	// Still at 7x: above half of the HIGH_RISK factor (6) -> held.
	for _, s := range feed(e, &now, 10, scaled(7, "pps", "syn_pps")) {
		if s != HighRisk {
			t.Fatalf("left HIGH_RISK while traffic was still above the exit threshold: %v", s)
		}
	}
	// Calm: RECOVERY after ExitAfter seconds, NORMAL after another ExitAfter.
	st = feed(e, &now, 5, normal())
	if st[3] != HighRisk || st[4] != Recovery {
		t.Fatalf("recovery: %v", st)
	}
	st = feed(e, &now, 5, normal())
	if st[3] != Recovery || st[4] != Normal {
		t.Fatalf("back to normal: %v", st)
	}
	if e.Baseline()["pps"] > 1.01*frozen {
		t.Errorf("baseline poisoned: %.0f -> %.0f", frozen, e.Baseline()["pps"])
	}
}

func TestReattackDuringRecovery(t *testing.T) {
	now := time.Unix(0, 0)
	e := New(params(), now)
	feed(e, &now, 30, normal())
	feed(e, &now, 3, scaled(8, "pps", "udp_pps"))
	if e.State() != Mitigating {
		t.Fatalf("state = %v", e.State())
	}
	feed(e, &now, 5, normal())
	if e.State() != Recovery {
		t.Fatalf("state = %v", e.State())
	}
	feed(e, &now, 3, scaled(8, "pps", "udp_pps"))
	if e.State() != Mitigating {
		t.Fatalf("re-attack in recovery: state = %v", e.State())
	}
}

func TestAbsoluteThreshold(t *testing.T) {
	now := time.Unix(0, 0)
	e := New(params(), now)
	feed(e, &now, 30, normal())
	m := normal()
	m["pps"] = 160000 // >= absolute mitigating, even though only one metric
	st := feed(e, &now, 3, m)
	if st[2] != Mitigating {
		t.Fatalf("states = %v", st)
	}
}

func TestFloorsStopTinyBaselinesFromEscalating(t *testing.T) {
	now := time.Unix(0, 0)
	e := New(params(), now)
	quiet := map[string]float64{"pps": 5, "syn_pps": 1, "sources": 2}
	feed(e, &now, 30, quiet)
	busy := map[string]float64{"pps": 500, "syn_pps": 40, "sources": 30} // 100x baseline, but below floors
	for _, s := range feed(e, &now, 10, busy) {
		if s != Normal {
			t.Fatal("escalated on traffic below the floors")
		}
	}
}

func TestRestoreKeepsBaselineAndLearningStart(t *testing.T) {
	now := time.Unix(1000, 0)
	e := New(params(), now)
	e.Restore(map[string]float64{"pps": 1234}, now.Add(-time.Hour))
	if e.Baseline()["pps"] != 1234 || e.LearningLeft(now) != 0 {
		t.Fatalf("baseline %v, learning left %v", e.Baseline(), e.LearningLeft(now))
	}
}

func TestParseState(t *testing.T) {
	for _, s := range []string{"high_risk", "HIGH-RISK", "High_Risk"} {
		if st, err := ParseState(s); err != nil || st != HighRisk {
			t.Errorf("%s: %v %v", s, st, err)
		}
	}
	if _, err := ParseState("panic"); err == nil {
		t.Error("bad state accepted")
	}
}

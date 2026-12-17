package history

import (
	"path/filepath"
	"testing"
	"time"
)

func TestSecondsMinutesHours(t *testing.T) {
	h := New()
	t0 := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 2*3600; i++ { // two hours
		st := "NORMAL"
		if i >= 30 && i < 40 {
			st = "MITIGATING"
		}
		h.Add(Point{T: t0.Add(time.Duration(i) * time.Second), PPS: float64(i % 60), State: st})
	}
	now := t0.Add(2 * time.Hour)
	if s := h.Seconds(time.Hour, now); len(s) != 3600 {
		t.Fatalf("seconds = %d, want 3600 (ring cap)", len(s))
	}
	if s := h.Seconds(time.Minute, now); len(s) != 60 {
		t.Fatalf("last minute = %d", len(s))
	}
	mins := h.Minutes(7*24*time.Hour, now)
	if len(mins) != 119 { // last minute still being averaged
		t.Fatalf("minutes = %d", len(mins))
	}
	if mins[0].PPS != 29.5 {
		t.Errorf("minute average = %v", mins[0].PPS)
	}
	if mins[0].State != "MITIGATING" || mins[1].State != "NORMAL" {
		t.Errorf("minute state = %s, %s (strictest should win)", mins[0].State, mins[1].State)
	}
	hrs := h.Hours(7*24*time.Hour, now)
	if len(hrs) != 2 || hrs[0].State != "MITIGATING" {
		t.Fatalf("hours = %+v", hrs)
	}
}

func TestSaveLoad(t *testing.T) {
	h := New()
	t0 := time.Now().Add(-10 * time.Minute).Truncate(time.Minute)
	for i := 0; i < 300; i++ {
		h.Add(Point{T: t0.Add(time.Duration(i) * time.Second), PPS: 100, State: "NORMAL"})
	}
	path := filepath.Join(t.TempDir(), "sub", "state.json")
	ls := time.Unix(12345, 0).UTC()
	if err := h.Save(path, map[string]float64{"pps": 99}, ls); err != nil {
		t.Fatal(err)
	}
	h2 := New()
	s, err := h2.Load(path, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if s.Baseline["pps"] != 99 || !s.LearningStart.Equal(ls) {
		t.Errorf("saved state = %+v", s)
	}
	if m := h2.Minutes(time.Hour, time.Now()); len(m) != 5 || m[0].PPS != 100 {
		t.Errorf("loaded minutes = %+v", m)
	}
	if _, err := New().Load(filepath.Join(t.TempDir(), "missing"), time.Now()); err != nil {
		t.Errorf("missing file: %v", err)
	}
}

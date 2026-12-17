// Package history keeps traffic history in memory: 1-second points for the
// last hour and 1-minute averages for the last 7 days. The minutes (and the
// adaptive baselines) are saved to disk on shutdown.
package history

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

const (
	secCap = 3600
	minCap = 7 * 24 * 60
)

type Point struct {
	T       time.Time `json:"t"`
	PPS     float64   `json:"pps"`
	BPS     float64   `json:"bps"`
	DropPPS float64   `json:"drop_pps"`
	State   string    `json:"state"`
	sev     int
}

type ring struct {
	buf  []Point
	next int
	full bool
}

func newRing(n int) ring { return ring{buf: make([]Point, n)} }

func (r *ring) add(p Point) {
	r.buf[r.next] = p
	r.next = (r.next + 1) % len(r.buf)
	if r.next == 0 {
		r.full = true
	}
}

// points returns the ring oldest first.
func (r *ring) points() []Point {
	if !r.full {
		return append([]Point(nil), r.buf[:r.next]...)
	}
	return append(append([]Point(nil), r.buf[r.next:]...), r.buf[:r.next]...)
}

type History struct {
	sec, min ring
	acc      Point // current minute being averaged
	n        int
}

func New() *History { return &History{sec: newRing(secCap), min: newRing(minCap)} }

// Severity orders states so a minute shows the strictest state it saw.
var Severity = map[string]int{"NORMAL": 0, "RECOVERY": 1, "ELEVATED": 2, "MITIGATING": 3, "HIGH_RISK": 4}

// Add records one per-second point.
func (h *History) Add(p Point) {
	p.sev = Severity[p.State]
	h.sec.add(p)
	m := p.T.Truncate(time.Minute)
	if h.n > 0 && !m.Equal(h.acc.T) {
		h.flush()
	}
	if h.n == 0 {
		h.acc = Point{T: m, State: p.State, sev: p.sev}
	}
	h.acc.PPS += p.PPS
	h.acc.BPS += p.BPS
	h.acc.DropPPS += p.DropPPS
	if p.sev > h.acc.sev {
		h.acc.State, h.acc.sev = p.State, p.sev
	}
	h.n++
}

func (h *History) flush() {
	n := float64(h.n)
	h.acc.PPS /= n
	h.acc.BPS /= n
	h.acc.DropPPS /= n
	h.min.add(h.acc)
	h.n = 0
}

// Seconds returns the last d of 1-second points (d <= 1h).
func (h *History) Seconds(d time.Duration, now time.Time) []Point {
	return since(h.sec.points(), now.Add(-d))
}

// Minutes returns 1-minute averages for the last d (d <= 7 days).
func (h *History) Minutes(d time.Duration, now time.Time) []Point {
	return since(h.min.points(), now.Add(-d))
}

// Hours returns 1-hour averages for the last d, built from the minutes.
func (h *History) Hours(d time.Duration, now time.Time) []Point {
	var out []Point
	var cur Point
	n := 0
	for _, p := range h.Minutes(d, now) {
		hr := p.T.Truncate(time.Hour)
		if n > 0 && !hr.Equal(cur.T) {
			out = append(out, avg(cur, n))
			n = 0
		}
		if n == 0 {
			cur = Point{T: hr, State: p.State, sev: Severity[p.State]}
		}
		cur.PPS += p.PPS
		cur.BPS += p.BPS
		cur.DropPPS += p.DropPPS
		if s := Severity[p.State]; s > cur.sev {
			cur.State, cur.sev = p.State, s
		}
		n++
	}
	if n > 0 {
		out = append(out, avg(cur, n))
	}
	return out
}

func avg(p Point, n int) Point {
	p.PPS /= float64(n)
	p.BPS /= float64(n)
	p.DropPPS /= float64(n)
	return p
}

func since(ps []Point, t time.Time) []Point {
	for i, p := range ps {
		if !p.T.Before(t) {
			return ps[i:]
		}
	}
	return nil
}

// Saved is what persists across restarts.
type Saved struct {
	Minutes       []Point            `json:"minutes"`
	Baseline      map[string]float64 `json:"baseline,omitempty"`
	LearningStart time.Time          `json:"learning_start,omitempty"`
}

// Save writes the minutes plus extra engine state atomically.
func (h *History) Save(path string, baseline map[string]float64, learningStart time.Time) error {
	if h.n > 0 {
		h.flush()
	}
	b, err := json.Marshal(Saved{Minutes: h.min.points(), Baseline: baseline, LearningStart: learningStart})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load reads a saved file into h, dropping minutes older than 7 days.
// A missing file is not an error.
func (h *History) Load(path string, now time.Time) (Saved, error) {
	var s Saved
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, err
	}
	for _, p := range since(s.Minutes, now.Add(-7*24*time.Hour)) {
		p.sev = Severity[p.State]
		h.min.add(p)
	}
	return s, nil
}

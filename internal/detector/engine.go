package detector

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// Params configure the engine (from config.adaptive).
type Params struct {
	Learning    time.Duration
	HalfLife    time.Duration
	EnterFactor [3]float64 // ELEVATED, MITIGATING, HIGH_RISK
	AbsolutePPS [3]float64
	EnterAfter  int // consecutive seconds above a level before entering it
	ExitAfter   int // consecutive calm seconds before stepping down
}

// exitRatio sets the hysteresis: a level is held until the traffic falls
// below half of what it took to enter it.
const exitRatio = 0.5

// Floors keep tiny baselines from turning normal jitter into huge ratios:
// a ratio is computed against max(baseline, floor).
var floors = map[string]float64{
	"pps": 1000, "bps": 10e6, "syn_pps": 50, "drop_pps": 100,
	"tcp_pps": 200, "udp_pps": 200, "icmp_pps": 200, "other_pps": 200,
	"sources": 50, "prefixes": 20,
}

const portFloor = 200 // for "port:<proto>/<n>" metrics

func floor(name string) float64 {
	if f, ok := floors[name]; ok {
		return f
	}
	return portFloor
}

// Engine learns normal traffic (EWMA per metric) and decides the state.
//
// Entering: level L is the target when total pps >= absolute[L], or when at
// least two metrics are >= factor[L] x baseline. One metric alone never
// escalates. The target must hold for EnterAfter consecutive seconds; the
// engine may then jump straight to it.
//
// Leaving: an attack state is held while the traffic stays above half its
// entry thresholds. After ExitAfter calm seconds it goes to RECOVERY (limits
// halfway back), and after another ExitAfter calm seconds to NORMAL. Traffic
// rising again during RECOVERY escalates as usual.
//
// Baselines only move in calm NORMAL seconds (no metric above the ELEVATED
// factor), so an attack cannot teach the engine that it is normal. During learning the
// engine only observes.
type Engine struct {
	p          Params
	start      time.Time
	baseline   map[string]float64
	state      State
	since      time.Time
	above      [4]int // consecutive seconds with target >= level (index 1..3)
	calm       int    // consecutive seconds below the exit threshold
	lastReason string
	last       map[string]float64
}

func New(p Params, now time.Time) *Engine {
	return &Engine{p: p, start: now, since: now, baseline: map[string]float64{}}
}

// SetParams applies new parameters (on reload); baselines are kept.
func (e *Engine) SetParams(p Params) { e.p = p }

// Restore puts back baselines and the learning start from a previous run.
func (e *Engine) Restore(baseline map[string]float64, start time.Time) {
	for k, v := range baseline {
		e.baseline[k] = v
	}
	if !start.IsZero() && start.Before(e.start) {
		e.start = start
	}
}

func (e *Engine) State() State                 { return e.state }
func (e *Engine) Since() time.Time             { return e.since }
func (e *Engine) Reason() string               { return e.lastReason }
func (e *Engine) Start() time.Time             { return e.start }
func (e *Engine) Last() map[string]float64     { return e.last }
func (e *Engine) Baseline() map[string]float64 { return e.baseline }

// LearningLeft is how long the engine still only observes.
func (e *Engine) LearningLeft(now time.Time) time.Duration {
	if d := e.start.Add(e.p.Learning).Sub(now); d > 0 {
		return d
	}
	return 0
}

// level returns the highest level (0..3) the metrics reach with the
// thresholds scaled by k, and why.
func (e *Engine) level(m map[string]float64, k float64) (int, string) {
	for L := 3; L >= 1; L-- {
		if abs := e.p.AbsolutePPS[L-1] * k; abs > 0 && m["pps"] >= abs {
			return L, fmt.Sprintf("pps %.0f >= %.0f", m["pps"], abs)
		}
		f := e.p.EnterFactor[L-1] * k
		var hits []string
		for name, v := range m {
			b := math.Max(e.baseline[name], floor(name))
			if v/b >= f {
				hits = append(hits, fmt.Sprintf("%s %.1fx", name, v/b))
			}
		}
		if len(hits) >= 2 {
			sort.Strings(hits)
			return L, strings.Join(hits, ", ") + fmt.Sprintf(" (>= %.1fx baseline)", f)
		}
	}
	return 0, ""
}

func severity(s State) int {
	switch s {
	case Elevated:
		return 1
	case Mitigating:
		return 2
	case HighRisk:
		return 3
	}
	return 0 // Normal, Recovery
}

var levelState = [4]State{Normal, Elevated, Mitigating, HighRisk}

// Step feeds one second of metrics. It returns the state and whether it changed.
func (e *Engine) Step(now time.Time, m map[string]float64) (State, bool) {
	e.last = m
	if e.LearningLeft(now) > 0 {
		e.learn(m)
		return e.state, false
	}

	target, why := e.level(m, 1)
	for L := 1; L <= 3; L++ {
		if target >= L {
			e.above[L]++
		} else {
			e.above[L] = 0
		}
	}
	reached := 0
	for L := 3; L >= 1; L-- {
		if e.above[L] >= e.p.EnterAfter {
			reached = L
			break
		}
	}

	old := e.state
	cur := severity(e.state)
	switch {
	case reached > cur:
		e.state = levelState[reached]
		e.calm = 0
		e.lastReason = why
	case e.state == Normal:
		// Only calm NORMAL seconds teach the baseline: not even a single
		// metric (which alone never escalates) may be far above normal.
		if target == 0 && !e.anyAbove(m, e.p.EnterFactor[0]) {
			e.learn(m)
		}
	default:
		if hold, _ := e.level(m, exitRatio); hold >= cur && cur > 0 {
			e.calm = 0
			break
		}
		e.calm++
		if e.calm >= e.p.ExitAfter {
			e.calm = 0
			if e.state == Recovery {
				e.state = Normal
				e.lastReason = "calm through recovery"
			} else {
				e.state = Recovery
				e.lastReason = fmt.Sprintf("calm for %ds", e.p.ExitAfter)
			}
		}
	}
	if e.state != old {
		e.since = now
		return e.state, true
	}
	return e.state, false
}

func (e *Engine) anyAbove(m map[string]float64, f float64) bool {
	for name, v := range m {
		if v/math.Max(e.baseline[name], floor(name)) >= f {
			return true
		}
	}
	return false
}

func (e *Engine) learn(m map[string]float64) {
	alpha := 1 - math.Exp2(-1/math.Max(e.p.HalfLife.Seconds(), 1))
	for k, v := range m {
		b, ok := e.baseline[k]
		if !ok {
			e.baseline[k] = v
			continue
		}
		e.baseline[k] = b + alpha*(v-b)
	}
}

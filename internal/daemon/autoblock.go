package daemon

import (
	"net/netip"
)

// autoBlocker turns rate-limit events into temporary blocks. The dataplane
// sends at most one event per second per source while it is being limited,
// so a run of events about a second apart means "over the limit for N
// consecutive seconds".
type autoBlocker struct {
	after int // consecutive seconds before blocking
	runs  map[netip.Prefix]*run
}

type run struct {
	lastSec int64
	count   int
}

// maxGap is how far apart two events may be and still count as consecutive.
const maxGap = 2

func newAutoBlocker(after int) *autoBlocker {
	return &autoBlocker{after: after, runs: map[netip.Prefix]*run{}}
}

// observe records an event at monotonic time ns. It returns true when the
// source should be blocked now.
func (a *autoBlocker) observe(src netip.Prefix, ns uint64) bool {
	sec := int64(ns / 1e9)
	r := a.runs[src]
	if r == nil || sec-r.lastSec > maxGap {
		r = &run{lastSec: sec - 1}
		a.runs[src] = r
	}
	if sec != r.lastSec {
		r.count++
		r.lastSec = sec
	}
	if r.count >= a.after {
		delete(a.runs, src)
		return true
	}
	return false
}

// gc forgets runs that ended.
func (a *autoBlocker) gc(nowNs uint64) {
	now := int64(nowNs / 1e9)
	for p, r := range a.runs {
		if now-r.lastSec > maxGap {
			delete(a.runs, p)
		}
	}
}

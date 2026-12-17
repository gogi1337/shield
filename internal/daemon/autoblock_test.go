package daemon

import (
	"net/netip"
	"testing"
)

func TestAutoBlocker(t *testing.T) {
	a := newAutoBlocker(3)
	src := netip.MustParsePrefix("198.51.100.7/32")
	other := netip.MustParsePrefix("198.51.100.8/32")
	s := func(sec float64) uint64 { return uint64(sec * 1e9) }

	if a.observe(src, s(100)) || a.observe(src, s(101.05)) {
		t.Fatal("blocked too early")
	}
	if a.observe(other, s(101.5)) {
		t.Fatal("other source blocked")
	}
	if !a.observe(src, s(102.1)) {
		t.Fatal("not blocked after 3 consecutive seconds")
	}
	// A gap resets the run.
	a.observe(src, s(200))
	a.observe(src, s(201))
	if a.observe(src, s(210)) {
		t.Fatal("blocked across a gap")
	}
	// Two events in the same second count once.
	b := newAutoBlocker(2)
	b.observe(src, s(300.1))
	if b.observe(src, s(300.9)) {
		t.Fatal("same second counted twice")
	}
	a.gc(s(1000))
	if len(a.runs) != 0 {
		t.Fatalf("gc left %d runs", len(a.runs))
	}
}

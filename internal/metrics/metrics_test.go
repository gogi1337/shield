package metrics

import (
	"strings"
	"testing"
)

func TestWrite(t *testing.T) {
	c := &Family{Name: "shield_packets_total", Help: "Packets by reason.\nSecond line", Type: Counter}
	c.Add(42, "reason", "pass")
	c.Add(1e12, "reason", `we"ird\name`)
	g := &Family{Name: "shield_up", Help: "1 if running.", Type: Gauge}
	g.Add(1)
	empty := &Family{Name: "shield_empty", Help: "x", Type: Gauge}
	var b strings.Builder
	if err := Write(&b, []*Family{c, g, empty}); err != nil {
		t.Fatal(err)
	}
	want := `# HELP shield_packets_total Packets by reason.\nSecond line
# TYPE shield_packets_total counter
shield_packets_total{reason="pass"} 42
shield_packets_total{reason="we\"ird\\name"} 1e+12
# HELP shield_up 1 if running.
# TYPE shield_up gauge
shield_up 1
`
	if b.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}

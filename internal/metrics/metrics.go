// Package metrics writes the Prometheus text exposition format. shield's
// metric set is small and fixed, so this replaces a client library.
//
// No per-client metrics are exported: they would put client IP addresses on
// an unauthenticated endpoint and explode cardinality. `shield top` has them.
package metrics

import (
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

type Type string

const (
	Counter Type = "counter"
	Gauge   Type = "gauge"
)

type Sample struct {
	Labels []string // name, value, name, value, ...
	Value  float64
}

type Family struct {
	Name    string
	Help    string
	Type    Type
	Samples []Sample
}

// Add appends a sample; labels are name/value pairs.
func (f *Family) Add(v float64, labels ...string) {
	f.Samples = append(f.Samples, Sample{Labels: labels, Value: v})
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
var helpEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`)

// Write writes the families in exposition format 0.0.4.
func Write(w io.Writer, fams []*Family) error {
	var b strings.Builder
	for _, f := range fams {
		if len(f.Samples) == 0 {
			continue
		}
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", f.Name, helpEscaper.Replace(f.Help), f.Name, f.Type)
		for _, s := range f.Samples {
			b.WriteString(f.Name)
			if len(s.Labels) > 0 {
				b.WriteByte('{')
				for i := 0; i+1 < len(s.Labels); i += 2 {
					if i > 0 {
						b.WriteByte(',')
					}
					fmt.Fprintf(&b, `%s="%s"`, s.Labels[i], labelEscaper.Replace(s.Labels[i+1]))
				}
				b.WriteByte('}')
			}
			b.WriteByte(' ')
			b.WriteString(formatValue(s.Value))
			b.WriteByte('\n')
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func formatValue(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

package daemon

import (
	"time"

	"shield/internal/loader"
)

type snapshot struct {
	at       time.Time
	reasons  []loader.Counter
	protoIn  []loader.Counter
	protoOut []loader.Counter // nil without egress
	syn      loader.Counter
	ports    []loader.PortStat
	sources  []loader.Source
}

func (d *Daemon) sample() (*snapshot, error) {
	s := &snapshot{at: time.Now()}
	var err error
	if s.reasons, err = d.objs.Stats(); err != nil {
		return nil, err
	}
	if s.protoIn, err = d.objs.ProtoStats(); err != nil {
		return nil, err
	}
	if s.syn, err = d.objs.SynStats(); err != nil {
		return nil, err
	}
	if d.egressL != nil {
		if s.protoOut, err = d.egress.Stats(); err != nil {
			return nil, err
		}
	}
	if s.ports, err = d.objs.PortStats(); err != nil {
		return nil, err
	}
	if s.sources, err = d.objs.Sources(); err != nil {
		return nil, err
	}
	return s, nil
}

// rate is (cur-prev)/dt; 0 without two samples or after a counter reset.
func rate(cur, prev uint64, dt float64) float64 {
	if dt <= 0 || cur < prev {
		return 0
	}
	return float64(cur-prev) / dt
}

func (d *Daemon) dt() float64 {
	if d.prev == nil || d.cur == nil {
		return 0
	}
	return d.cur.at.Sub(d.prev.at).Seconds()
}

// totals returns pps, bps (bits) and drop pps of the last interval.
func (d *Daemon) totals() (pps, bps, drop float64) {
	if d.prev == nil || d.cur == nil {
		return 0, 0, 0
	}
	dt := d.dt()
	for i := range d.cur.reasons {
		p := rate(d.cur.reasons[i].Packets, d.prev.reasons[i].Packets, dt)
		pps += p
		bps += 8 * rate(d.cur.reasons[i].Bytes, d.prev.reasons[i].Bytes, dt)
		if loader.IsDrop(i) {
			drop += p
		}
	}
	return pps, bps, drop
}

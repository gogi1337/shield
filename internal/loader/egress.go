package loader

import (
	"errors"
	"fmt"
	"net"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// Egress is the TC egress program that counts outgoing traffic.
type Egress struct {
	egressObjects
}

// LoadEgress loads the egress program. Nothing is attached.
func LoadEgress() (*Egress, error) {
	var e Egress
	if err := loadEgressObjects(&e.egressObjects, nil); err != nil {
		return nil, fmt.Errorf("load egress BPF: %w", err)
	}
	return &e, nil
}

// ErrNoTCX means the kernel has no tcx (needs 6.6+): egress stats are unavailable.
var ErrNoTCX = errors.New("tcx not supported (kernel 6.6+ needed); egress stats disabled")

// Attach attaches the egress counter to ifname with tcx. It runs before any
// other tcx egress program and only counts.
func (e *Egress) Attach(ifname string) (link.Link, error) {
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", ifname, err)
	}
	l, err := link.AttachTCX(link.TCXOptions{
		Interface: iface.Index,
		Program:   e.ShieldEgress,
		Attach:    ebpf.AttachTCXEgress,
		Anchor:    link.Head(),
	})
	if errors.Is(err, ebpf.ErrNotSupported) || errors.Is(err, unix.EINVAL) {
		return nil, ErrNoTCX
	}
	return l, err
}

// Stats returns egress counters indexed by protocol.
func (e *Egress) Stats() ([]Counter, error) { return sumPerCPU(e.EgressStats, NumProtos) }

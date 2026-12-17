package loader

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

const (
	ListAllow = uint32(shieldListKindLIST_ALLOW)
	ListProxy = uint32(shieldListKindLIST_PROXY)

	portService   = uint32(shieldPortFlagPORT_SERVICE)
	portProxyOnly = uint32(shieldPortFlagPORT_PROXY_ONLY)
	portSynCookie = uint32(shieldPortFlagPORT_SYNCOOKIE)
)

// MonoNow is CLOCK_MONOTONIC in ns, the clock bpf_ktime_get_ns uses.
func MonoNow() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Nano())
}

// MonoToTime converts a bpf_ktime_get_ns value to wall-clock time.
func MonoToTime(ns uint64) time.Time {
	return time.Now().Add(time.Duration(int64(ns) - int64(MonoNow())))
}

// Port is a service port written to the dataplane.
type Port struct {
	Proto     uint8 // unix.IPPROTO_TCP or unix.IPPROTO_UDP
	Port      uint16
	ProxyOnly bool
	SynCookie bool // TCP only: answer SYNs with XDP SYN cookies when FlagSynCookie is on
}

// Apply writes config c and its service ports into the inactive slot and then
// flips the active index, so the dataplane switches config in one step.
// It returns the slot that became active.
// MaxPorts is how many service ports (proto+port) one config slot holds.
const MaxPorts = 16384

func (o *Objects) Apply(c Config, ports []Port) (uint32, error) {
	if len(ports) > MaxPorts {
		return 0, fmt.Errorf("%d service ports, the dataplane holds %d", len(ports), MaxPorts)
	}
	_, cur, err := o.ActiveConfig()
	if err != nil {
		return 0, err
	}
	next := cur ^ 1
	if err := o.deletePorts(next); err != nil {
		return 0, err
	}
	for _, p := range ports {
		flags := portService
		if p.ProxyOnly {
			flags |= portProxyOnly
		}
		if p.SynCookie {
			flags |= portSynCookie
		}
		k := shieldPortKey{Slot: next, Port: p.Port, Proto: p.Proto}
		if err := o.Ports.Put(k, flags); err != nil {
			return 0, fmt.Errorf("write port %d/%d: %w", p.Proto, p.Port, err)
		}
	}
	if err := o.Cfg.Put(next, c); err != nil {
		return 0, fmt.Errorf("write config slot %d: %w", next, err)
	}
	if err := o.CfgActive.Put(uint32(0), next); err != nil {
		return 0, fmt.Errorf("flip config: %w", err)
	}
	// Old slot is no longer read by the dataplane.
	if err := o.deletePorts(cur); err != nil {
		return next, err
	}
	return next, nil
}

func (o *Objects) deletePorts(slot uint32) error {
	var (
		k     shieldPortKey
		v     uint32
		stale []shieldPortKey
	)
	it := o.Ports.Iterate()
	for it.Next(&k, &v) {
		if k.Slot == slot {
			stale = append(stale, k)
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	for _, k := range stale {
		if err := o.Ports.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	return nil
}

// ActivePorts returns the service ports of the live slot.
func (o *Objects) ActivePorts() ([]Port, error) {
	_, slot, err := o.ActiveConfig()
	if err != nil {
		return nil, err
	}
	var (
		k   shieldPortKey
		v   uint32
		out []Port
	)
	it := o.Ports.Iterate()
	for it.Next(&k, &v) {
		if k.Slot == slot {
			out = append(out, Port{Proto: k.Proto, Port: k.Port, ProxyOnly: v&portProxyOnly != 0, SynCookie: v&portSynCookie != 0})
		}
	}
	return out, it.Err()
}

// pick returns the LPM key for p and the map (IPv4 or IPv6) it belongs in.
func (o *Objects) pick(p netip.Prefix, m4, m6 *ebpf.Map) (any, *ebpf.Map, error) {
	if !p.IsValid() {
		return nil, nil, fmt.Errorf("invalid prefix %v", p)
	}
	if p.Addr().Is4In6() {
		return nil, nil, fmt.Errorf("use plain IPv4 instead of %v", p)
	}
	p = p.Masked()
	if p.Addr().Is4() {
		return shieldLpmV4{Prefixlen: uint32(p.Bits()), Addr: p.Addr().As4()}, m4, nil
	}
	return shieldLpmV6{Prefixlen: uint32(p.Bits()), Addr: p.Addr().As16()}, m6, nil
}

// Allow adds p to the allowlist with kind ListAllow or ListProxy.
func (o *Objects) Allow(p netip.Prefix, kind uint32) error {
	k, m, err := o.pick(p, o.AllowV4, o.AllowV6)
	if err != nil {
		return err
	}
	return m.Put(k, kind)
}

// Unallow removes p from the allowlist. Missing entries are not an error.
func (o *Objects) Unallow(p netip.Prefix) error {
	k, m, err := o.pick(p, o.AllowV4, o.AllowV6)
	if err != nil {
		return err
	}
	if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	return nil
}

// AllowEntries lists the allowlist.
func (o *Objects) AllowEntries() (map[netip.Prefix]uint32, error) {
	out := map[netip.Prefix]uint32{}
	var (
		k4 shieldLpmV4
		k6 shieldLpmV6
		v  uint32
	)
	it := o.AllowV4.Iterate()
	for it.Next(&k4, &v) {
		out[netip.PrefixFrom(netip.AddrFrom4(k4.Addr), int(k4.Prefixlen))] = v
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	it = o.AllowV6.Iterate()
	for it.Next(&k6, &v) {
		out[netip.PrefixFrom(netip.AddrFrom16(k6.Addr), int(k6.Prefixlen))] = v
	}
	return out, it.Err()
}

// Block blocks p for d (0 = until Unblock).
func (o *Objects) Block(p netip.Prefix, d time.Duration) error {
	k, m, err := o.pick(p, o.BlockV4, o.BlockV6)
	if err != nil {
		return err
	}
	var b shieldBlock
	if d > 0 {
		b.ExpiresNs = MonoNow() + uint64(d)
	}
	return m.Put(k, b)
}

// Unblock removes p from the blocklist. Missing entries are not an error.
func (o *Objects) Unblock(p netip.Prefix) error {
	k, m, err := o.pick(p, o.BlockV4, o.BlockV6)
	if err != nil {
		return err
	}
	if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	return nil
}

// BlockEntry is one blocklist entry. Expires is zero for blocks without expiry.
type BlockEntry struct {
	Prefix  netip.Prefix
	Expires time.Time
	expired bool
}

// Blocks lists the blocklist, including entries that expired but were not purged yet.
func (o *Objects) Blocks() ([]BlockEntry, error) {
	now := MonoNow()
	var out []BlockEntry
	add := func(p netip.Prefix, b shieldBlock) {
		e := BlockEntry{Prefix: p}
		if b.ExpiresNs != 0 {
			e.Expires = MonoToTime(b.ExpiresNs)
			e.expired = b.ExpiresNs <= now
		}
		out = append(out, e)
	}
	var (
		k4 shieldLpmV4
		k6 shieldLpmV6
		b  shieldBlock
	)
	it := o.BlockV4.Iterate()
	for it.Next(&k4, &b) {
		add(netip.PrefixFrom(netip.AddrFrom4(k4.Addr), int(k4.Prefixlen)), b)
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	it = o.BlockV6.Iterate()
	for it.Next(&k6, &b) {
		add(netip.PrefixFrom(netip.AddrFrom16(k6.Addr), int(k6.Prefixlen)), b)
	}
	return out, it.Err()
}

// PurgeExpiredBlocks deletes expired blocks. The dataplane already ignores
// them; this only frees map space.
func (o *Objects) PurgeExpiredBlocks() (int, error) {
	bs, err := o.Blocks()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, b := range bs {
		if b.expired {
			if err := o.Unblock(b.Prefix); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// Source is one tracked source (IPv4 /32 or IPv6 /64).
type Source struct {
	Prefix   netip.Prefix
	Packets  uint64
	Bytes    uint64
	Drops    uint64
	LastSeen uint64 // CLOCK_MONOTONIC ns
}

func srcPrefix(k shieldSrcKey) netip.Prefix {
	if k.Family == 4 {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte(k.Addr[:4])), 32)
	}
	return netip.PrefixFrom(netip.AddrFrom16(k.Addr), 64)
}

// Sources returns every tracked source.
func (o *Objects) Sources() ([]Source, error) {
	var (
		k   shieldSrcKey
		v   shieldSrcState
		out []Source
	)
	it := o.RateSrc.Iterate()
	for it.Next(&k, &v) {
		out = append(out, Source{Prefix: srcPrefix(k), Packets: v.Packets, Bytes: v.Bytes, Drops: v.Drops, LastSeen: v.LastSeenNs})
	}
	return out, it.Err()
}

// PortStat is traffic to one service port; Port 0 aggregates unlisted ports.
type PortStat struct {
	Proto uint8
	Port  uint16
	Counter
}

// PortStats returns per-port ingress counters.
func (o *Objects) PortStats() ([]PortStat, error) {
	var (
		k   shieldPortStatKey
		per []Counter
		out []PortStat
	)
	it := o.shieldObjects.PortStats.Iterate()
	for it.Next(&k, &per) {
		s := PortStat{Proto: k.Proto, Port: k.Port}
		for _, c := range per {
			s.Packets += c.Packets
			s.Bytes += c.Bytes
		}
		out = append(out, s)
	}
	return out, it.Err()
}

// Event is a rate-limit event from the dataplane.
type Event struct {
	Time   uint64 // CLOCK_MONOTONIC ns
	Reason int
	Source netip.Prefix
	Drops  uint64
}

// EventReader opens the ring buffer. Close it to stop a blocked Read.
func (o *Objects) EventReader() (*ringbuf.Reader, error) { return ringbuf.NewReader(o.Events) }

// ParseEvent decodes a ring buffer record.
func ParseEvent(raw []byte) (Event, error) {
	var e shieldEvent
	if err := binary.Read(bytes.NewReader(raw), binary.NativeEndian, &e); err != nil {
		return Event{}, fmt.Errorf("decode event: %w", err)
	}
	return Event{Time: e.TsNs, Reason: int(e.Reason), Source: srcPrefix(shieldSrcKey{Family: e.Family, Addr: e.Addr}), Drops: e.Drops}, nil
}

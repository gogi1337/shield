package loader

import (
	"errors"
	"fmt"
	"net"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// Exported names for the bpf2go-generated types.
type (
	Config  = shieldConfig
	Counter = shieldCounter
	Reason  = shieldReason
)

const (
	ModeMonitor = uint32(shieldModeMODE_MONITOR)
	ModeEnforce = uint32(shieldModeMODE_ENFORCE)

	FlagDropFragments = uint32(shieldCfgFlagCFG_DROP_FRAGMENTS)
	FlagDropUnlisted  = uint32(shieldCfgFlagCFG_DROP_UNLISTED)
	FlagSynCookie     = uint32(shieldCfgFlagCFG_SYNCOOKIE)

	NumReasons = int(shieldReasonREASON_MAX)
	NumProtos  = int(shieldProtoIdxPROTO_MAX)
)

// ReasonNames are stable identifiers used in the CLI and metrics.
var ReasonNames = [...]string{
	shieldReasonREASON_PASS:             "pass",
	shieldReasonREASON_PASS_NONIP:       "pass_nonip",
	shieldReasonREASON_ALLOW:            "allowlist",
	shieldReasonREASON_DROP_MALFORMED:   "drop_malformed",
	shieldReasonREASON_DROP_INVALID:     "drop_invalid",
	shieldReasonREASON_DROP_FRAGMENT:    "drop_fragment",
	shieldReasonREASON_DROP_BLOCK:       "drop_blocklist",
	shieldReasonREASON_DROP_PORT:        "drop_port",
	shieldReasonREASON_DROP_PROXY_ONLY:  "drop_proxy_only",
	shieldReasonREASON_DROP_RATE_SRC:    "drop_rate_source",
	shieldReasonREASON_DROP_RATE_SYN:    "drop_rate_syn",
	shieldReasonREASON_DROP_RATE_GLOBAL: "drop_rate_global",
	shieldReasonREASON_SYNCOOKIE_SENT:   "syncookie_sent",
	shieldReasonREASON_DROP_SYNCOOKIE:   "drop_syncookie",
}

// ProtoNames index the per-protocol counters.
var ProtoNames = [...]string{
	shieldProtoIdxPROTO_OTHER: "other",
	shieldProtoIdxPROTO_TCP:   "tcp",
	shieldProtoIdxPROTO_UDP:   "udp",
	shieldProtoIdxPROTO_ICMP:  "icmp",
	shieldProtoIdxPROTO_NONIP: "non_ip",
}

// IsDrop reports whether a reason drops the packet in enforce mode.
func IsDrop(r int) bool {
	return r >= int(shieldReasonREASON_DROP_MALFORMED) && r != int(shieldReasonREASON_SYNCOOKIE_SENT)
}

// Objects are the loaded ingress program and its maps.
type Objects struct {
	shieldObjects
	// SynCookies is true when the loaded program can answer SYNs with XDP
	// SYN cookies (kernel 6.0+). Otherwise the compat program is loaded.
	SynCookies bool
	NoCookies  string // why SynCookies is false
	CookieErr  error  // load error of the SYN-cookie program, if that was the reason
}

// SynCookieSupported reports whether the kernel has the XDP SYN-cookie helpers.
func SynCookieSupported() bool {
	return features.HaveProgramHelper(ebpf.XDP, asm.FnTcpRawGenSyncookieIpv4) == nil
}

// Load loads the ingress program and maps into the kernel. Nothing is
// attached. It picks the SYN-cookie program when the kernel can run it.
func Load() (*Objects, error) { return pickVariant(loadVariant) }

// pickVariant loads the SYN-cookie program, or the compat program when the
// kernel lacks the cookie helpers (< 6.0) or the cookie program does not
// load. It needs the conntrack kfuncs: the nf_conntrack module loaded and,
// because they live in a module, CAP_SYS_ADMIN to resolve them.
func pickVariant(load func(bool) (*Objects, error)) (*Objects, error) {
	if !SynCookieSupported() {
		o, err := load(false)
		if err == nil {
			o.NoCookies = "kernel lacks XDP SYN-cookie helpers (needs 6.0+)"
		}
		return o, err
	}
	o, err := load(true)
	if err == nil {
		return o, nil
	}
	o, err2 := load(false)
	if err2 != nil {
		return nil, err
	}
	o.NoCookies = "conntrack kfuncs unavailable (needs the nf_conntrack module loaded and CAP_SYS_ADMIN)"
	o.CookieErr = err
	return o, nil
}

func loadVariant(synCookies bool) (*Objects, error) {
	spec, err := loadShield()
	if !synCookies {
		spec, err = loadShieldcompat()
	}
	if err != nil {
		return nil, err
	}
	o := Objects{SynCookies: synCookies}
	if err := spec.LoadAndAssign(&o.shieldObjects, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("load BPF: %+v", ve)
		}
		return nil, fmt.Errorf("load BPF: %w", err)
	}
	return &o, nil
}

// Program returns the XDP program.
func (o *Objects) Program() *ebpf.Program { return o.Shield }

// ActiveConfig returns the live config and its slot.
func (o *Objects) ActiveConfig() (Config, uint32, error) {
	var slot uint32
	if err := o.CfgActive.Lookup(uint32(0), &slot); err != nil {
		return Config{}, 0, err
	}
	slot &= 1
	var c Config
	err := o.Cfg.Lookup(slot, &c)
	return c, slot, err
}

func sumPerCPU(m *ebpf.Map, n int) ([]Counter, error) {
	out := make([]Counter, n)
	var per []Counter
	for i := 0; i < n; i++ {
		if err := m.Lookup(uint32(i), &per); err != nil {
			return nil, err
		}
		for _, c := range per {
			out[i].Packets += c.Packets
			out[i].Bytes += c.Bytes
		}
	}
	return out, nil
}

// Stats returns ingress counters indexed by reason.
func (o *Objects) Stats() ([]Counter, error) { return sumPerCPU(o.shieldObjects.Stats, NumReasons) }

// ProtoStats returns ingress counters indexed by protocol.
func (o *Objects) ProtoStats() ([]Counter, error) {
	return sumPerCPU(o.shieldObjects.ProtoStats, NumProtos)
}

// SynStats counts TCP SYNs (SYN without ACK) seen on ingress.
func (o *Objects) SynStats() (Counter, error) {
	all, err := sumPerCPU(o.shieldObjects.ProtoStats, NumProtos+1)
	if err != nil {
		return Counter{}, err
	}
	return all[NumProtos], nil
}

// ErrXDPInUse means the interface already has an XDP program; we never replace it.
var ErrXDPInUse = errors.New("interface already has an XDP program attached; refusing to replace it")

// Attach attaches prog to ifname. mode is "native" or "generic"; with
// allowGeneric a failed native attach falls back to generic mode.
// It returns the mode actually used.
func Attach(prog *ebpf.Program, ifname, mode string, allowGeneric bool) (link.Link, string, error) {
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, "", fmt.Errorf("interface %q: %w", ifname, err)
	}
	try := func(f link.XDPAttachFlags) (link.Link, error) {
		l, err := link.AttachXDP(link.XDPOptions{Program: prog, Interface: iface.Index, Flags: f})
		if errors.Is(err, unix.EBUSY) || errors.Is(err, unix.EEXIST) {
			return nil, ErrXDPInUse
		}
		return l, err
	}
	switch mode {
	case "generic":
		l, err := try(link.XDPGenericMode)
		return l, "generic", err
	case "native", "":
		l, err := try(link.XDPDriverMode)
		if err == nil {
			return l, "native", nil
		}
		if errors.Is(err, ErrXDPInUse) || !allowGeneric {
			return nil, "", err
		}
		l, gerr := try(link.XDPGenericMode)
		if gerr != nil {
			return nil, "", fmt.Errorf("native: %v; generic: %w", err, gerr)
		}
		return l, "generic", nil
	default:
		return nil, "", fmt.Errorf("unknown xdp mode %q", mode)
	}
}

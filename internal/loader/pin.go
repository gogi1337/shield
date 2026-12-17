package loader

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// DefaultPinDir holds the pinned link and maps for fail_mode: keep.
const DefaultPinDir = "/sys/fs/bpf/shield"

const linkPin = "link"

// LoadPinned loads the ingress program with its maps pinned in dir (for
// fail_mode: keep), reusing maps a previous run pinned there, so blocks and
// counters survive a restart or upgrade. If a pinned map no longer matches
// (an upgrade changed it), the pinned maps are removed and recreated and
// reset is true.
func LoadPinned(dir string) (o *Objects, reset bool, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, fmt.Errorf("pin dir: %w (is bpffs mounted at /sys/fs/bpf?)", err)
	}
	o, err = pickVariant(func(c bool) (*Objects, error) { return loadVariantPinned(c, dir) })
	if errors.Is(err, ebpf.ErrMapIncompatible) {
		if err := removeMapPins(dir); err != nil {
			return nil, false, err
		}
		o, err = pickVariant(func(c bool) (*Objects, error) { return loadVariantPinned(c, dir) })
		reset = true
	}
	return o, reset, err
}

func loadVariantPinned(synCookies bool, dir string) (*Objects, error) {
	spec, err := loadShield()
	if !synCookies {
		spec, err = loadShieldcompat()
	}
	if err != nil {
		return nil, err
	}
	for name, m := range spec.Maps {
		if !strings.HasPrefix(name, ".") { // skip .bss/.data sections
			m.Pinning = ebpf.PinByName
		}
	}
	o := Objects{SynCookies: synCookies}
	opts := &ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: dir}}
	if err := spec.LoadAndAssign(&o.shieldObjects, opts); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("load BPF: %+v", ve)
		}
		return nil, fmt.Errorf("load BPF: %w", err)
	}
	return &o, nil
}

func removeMapPins(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.Name() != linkPin {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// AttachPinned is Attach for fail_mode: keep. If dir holds a pinned link from
// a previous run, the new program replaces the old one through the link in
// one step (no moment without filtering) and reused is true. Otherwise it
// attaches and pins the link.
func AttachPinned(prog *ebpf.Program, ifname, mode string, allowGeneric bool, dir string) (l link.Link, actual string, reused bool, err error) {
	path := filepath.Join(dir, linkPin)
	if old, err := link.LoadPinnedLink(path, nil); err == nil {
		iface, err := net.InterfaceByName(ifname)
		if err != nil {
			old.Close()
			return nil, "", false, err
		}
		info, err := old.Info()
		if err != nil || info.XDP() == nil || int(info.XDP().Ifindex) != iface.Index {
			old.Close()
			return nil, "", false, fmt.Errorf("pinned shield link in %s is not on %s; run `shield off` first", dir, ifname)
		}
		if err := old.Update(prog); err != nil {
			old.Close()
			return nil, "", false, fmt.Errorf("update pinned link: %w", err)
		}
		return old, "pinned", true, nil
	}
	l, actual, err = Attach(prog, ifname, mode, allowGeneric)
	if err != nil {
		return nil, "", false, err
	}
	if err := l.Pin(path); err != nil {
		l.Close()
		return nil, "", false, fmt.Errorf("pin link: %w", err)
	}
	return l, actual, false, nil
}

// Unpin removes the pinned link and maps in dir. With no other holder of the
// link, this detaches the program. Used by `shield off`, also when the daemon
// is not running.
func Unpin(dir string) error {
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return nil // nothing pinned
	}
	path := filepath.Join(dir, linkPin)
	if l, err := link.LoadPinnedLink(path, nil); err == nil {
		// Detach now: dropping the pin releases the link only when bpffs
		// evicts the inode, which is asynchronous (seconds on 5.15).
		if err := l.Detach(); err != nil && !errors.Is(err, ebpf.ErrNotSupported) {
			l.Close()
			return err
		}
		if err := l.Unpin(); err != nil {
			l.Close()
			return err
		}
		l.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := removeMapPins(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

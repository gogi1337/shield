#!/bin/sh
# Installs shield. Does NOT enable or start it: review the config first.
set -eu

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
cd "$(dirname "$0")/.."
BIN=${BIN:-bin/shield}
[ -x "$BIN" ] || { echo "$BIN not found; run 'make build' (or 'make docker-build') first" >&2; exit 1; }

warn() { echo "warning: $*" >&2; }

# Requirements.
[ -r /sys/kernel/btf/vmlinux ] || warn "no /sys/kernel/btf/vmlinux: kernel BTF missing"
kmaj=$(uname -r | cut -d. -f1); kmin=$(uname -r | cut -d. -f2)
if [ "$kmaj" -lt 5 ] || { [ "$kmaj" -eq 5 ] && [ "$kmin" -lt 15 ]; }; then
	echo "kernel $(uname -r) is too old: shield needs 5.15+" >&2; exit 1
fi
if [ "$kmaj" -lt 6 ]; then warn "kernel < 6.0: no XDP SYN cookies (kernel SYN cookies are used)"; fi
command -v nft >/dev/null || warn "nft not found: install nftables, or set syn_cookies: off"
mountpoint -q /sys/fs/bpf || warn "/sys/fs/bpf is not mounted: fail_mode keep will not work"

install -m 0755 "$BIN" /usr/sbin/shield
install -d -m 0755 /etc/shield
if [ ! -e /etc/shield/config.yaml ]; then
	install -m 0600 configs/config.example.yaml /etc/shield/config.yaml
	echo "installed /etc/shield/config.yaml (monitor mode; edit interface and management.allow)"
else
	echo "kept existing /etc/shield/config.yaml"
fi
install -m 0644 systemd/shield.service /etc/systemd/system/shield.service
install -d -m 0755 /usr/share/doc/shield
install -m 0644 README.md /usr/share/doc/shield/README.md 2>/dev/null || true
getent group shield >/dev/null || groupadd --system shield

# Kernel SYN cookies are the fallback when XDP cookies are off or unsupported.
# The XDP SYN-cookie program needs nf_conntrack loaded before it loads.
echo nf_conntrack > /etc/modules-load.d/shield.conf
modprobe nf_conntrack || echo "warning: could not load nf_conntrack; XDP SYN cookies will be off" >&2
echo "net.ipv4.tcp_syncookies = 1" > /etc/sysctl.d/90-shield.conf
sysctl -q -p /etc/sysctl.d/90-shield.conf

systemctl daemon-reload
cat <<MSG

shield installed (not started).
  1. edit /etc/shield/config.yaml: interface, management.allow, services
  2. shield config validate
  3. systemctl enable --now shield     (starts in monitor mode)
  4. watch: shield status / shield stats / shield top / journalctl -u shield -f
  5. when the numbers look right: mode: enforce, then systemctl reload shield
Read-only CLI access: usermod -aG shield <user>
MSG

#!/bin/sh
# Removes shield. --purge also removes /etc/shield, /var/lib/shield and the group.
set -eu
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

systemctl disable --now shield 2>/dev/null || true
# Also removes a filter left pinned by fail_mode: keep.
[ -x /usr/sbin/shield ] && /usr/sbin/shield off >/dev/null 2>&1 || true
nft delete table inet shield 2>/dev/null || true

rm -f /usr/sbin/shield /etc/systemd/system/shield.service /etc/sysctl.d/90-shield.conf /etc/modules-load.d/shield.conf
rm -rf /usr/share/doc/shield
systemctl daemon-reload

if [ "${1:-}" = "--purge" ]; then
	rm -rf /etc/shield /var/lib/shield
	getent group shield >/dev/null && groupdel shield
	echo "shield removed (purged)"
else
	echo "shield removed; config kept in /etc/shield (use --purge to remove)"
fi

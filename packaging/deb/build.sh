#!/bin/sh
# Builds dist/shield_<version>_<arch>.deb with dpkg-deb. Run: make docker-deb.
set -eu
cd "$(dirname "$0")/../.."
VERSION=${VERSION:-0.1.0}
ARCH=$(dpkg --print-architecture)
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT

go generate ./internal/loader
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X shield/internal/daemon.Version=$VERSION" \
	-o "$root/usr/sbin/shield" ./cmd/shield
install -Dm644 systemd/shield.service "$root/usr/lib/systemd/system/shield.service"
install -Dm640 configs/config.example.yaml "$root/etc/shield/config.yaml"
install -d "$root/usr/lib/modules-load.d" "$root/usr/lib/sysctl.d"
echo nf_conntrack >"$root/usr/lib/modules-load.d/shield.conf"
echo "net.ipv4.tcp_syncookies = 1" >"$root/usr/lib/sysctl.d/90-shield.conf"
install -Dm644 README.md "$root/usr/share/doc/shield/README.md"
install -Dm644 docs/architecture.md "$root/usr/share/doc/shield/architecture.md"
install -Dm644 docs/pterodactyl.md "$root/usr/share/doc/shield/pterodactyl.md"
install -Dm644 configs/config.example.yaml "$root/usr/share/doc/shield/examples/config.yaml"

install -d "$root/DEBIAN"
size=$(du -sk "$root" | cut -f1)
sed -e "s/@VERSION@/$VERSION/" -e "s/@ARCH@/$ARCH/" -e "s/@SIZE@/$size/" packaging/deb/control >"$root/DEBIAN/control"
install -m755 packaging/deb/postinst packaging/deb/prerm packaging/deb/postrm "$root/DEBIAN/"
echo /etc/shield/config.yaml >"$root/DEBIAN/conffiles"
mkdir -p dist
dpkg-deb --root-owner-group -Zxz --build "$root" "dist/shield_${VERSION}_${ARCH}.deb"

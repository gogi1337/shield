#!/bin/sh
# Runs inside a virtme-ng guest (scripts/kernel-matrix.sh): the kernel under
# test, the dev container's filesystem. Uses the prebuilt test binaries.
set -u
cd /src
log=${1:?log path}
exec >"$log" 2>&1
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
modprobe nf_conntrack 2>/dev/null
sysctl -qw net.netfilter.nf_conntrack_tcp_loose=0 2>/dev/null
sysctl -qw net.ipv4.ip_forward=1 # Docker-published port test
echo "kernel: $(uname -r)"
export SHIELD_REQUIRE_BPF=1 SHIELD_LAB=1 SHIELD_NETNS=1 SHIELD_BPFFS=1 SHIELD_CLI=/src/bin/shield
rc=0
for d in internal/loader internal/daemon tests/integration; do
	echo "--- package $d"
	(cd "$d" && "/src/bin/$(basename $d).test" -test.count=1 -test.v) || rc=1
done
[ $rc = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $rc

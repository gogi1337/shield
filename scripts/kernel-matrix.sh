#!/bin/sh
# Runs the BPF-facing tests on each given kernel in a virtme-ng KVM guest.
# Run through `make kernel-matrix` (dev container, /dev/kvm). Kernels are
# Ubuntu mainline builds (vng -r vX.Y), downloaded once.
set -u
cd "$(dirname "$0")/.."

go generate ./internal/loader >/dev/null || exit 1
go build -o bin/shield ./cmd/shield || exit 1
for p in internal/loader internal/daemon tests/integration; do
	go test -c -o "bin/$(basename $p).test" "./$p" || exit 1
done

results=""
rc=0
for k in "$@"; do
	echo "=== kernel $k"
	rm -f "bin/matrix-$k.log"
	# The guest writes its own log: the console channel loses long output.
	if timeout 1800 vng -r "$k" --user root --memory 2G --cpus 2 --rwdir=/tmp/out=/src/bin \
		--exec "tests/lab/vm-run.sh /tmp/out/matrix-$k.log" >"bin/vng-$k.log" 2>&1 &&
		command grep -q '^ALL PASS' "bin/matrix-$k.log"; then
		r=PASS
	else
		r=FAIL
		rc=1
	fi
	n() { command grep -c "^--- $1:" "bin/matrix-$k.log" 2>/dev/null; }
	results="$results$k $r $(command grep -m1 '^kernel:' "bin/matrix-$k.log" | cut -d' ' -f2) pass=$(n PASS) skip=$(n SKIP) fail=$(n FAIL)
"
	command grep -E '^--- (FAIL|SKIP)' "bin/matrix-$k.log" | sed 's/^/    /'
done
echo
echo "KERNEL  RESULT  DETAILS"
printf '%s' "$results"
exit $rc

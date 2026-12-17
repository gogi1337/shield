# Inside the dev image (or any host with Go + clang + libbpf-dev): make, make test.
# On a host without them: make dev-image, then make docker-build / docker-test.
GO        ?= go
DEV_IMAGE ?= shield-dev
UID       := $(shell id -u)
GID       := $(shell id -g)
# Caches live in a docker volume so the source tree only gets user-owned files.
DOCKER_RUN = docker run --rm -v $(CURDIR):/src -v shield-cache:/cache \
             -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod -e GOFLAGS=-buildvcs=false -e VERSION=$(VERSION) -w /src
# Least privilege for BPF tests; the container keeps its own network namespace,
# so nothing is attached to host interfaces. SHIELD_LAB=1 allows tests to
# create veths/groups (only ever set inside this throwaway container).
TEST_CAPS  = --cap-add BPF --cap-add NET_ADMIN --cap-add PERFMON --cap-add SYS_ADMIN -e SHIELD_LAB=1 \
             --sysctl net.netfilter.nf_conntrack_tcp_loose=0

# Integration tests also need a second network namespace (SYS_ADMIN for
# unshare/nsenter, already in TEST_CAPS) and a private bpffs instance for
# fail_mode keep; docker's AppArmor profile forbids writes under /sys/fs.
INTEG_OPTS = $(TEST_CAPS) --sysctl net.ipv4.ip_forward=1 --security-opt apparmor=unconfined -e SHIELD_NETNS=1 -e SHIELD_BPFFS=1 \
             --mount type=volume,dst=/sys/fs/bpf,volume-driver=local,volume-opt=type=bpf,volume-opt=device=bpf

KERNELS ?= v5.15 v6.1 v6.6 v6.12
VERSION ?= 0.1.0

.PHONY: all generate build test vet clean dev-image docker-build docker-test docker-shell integration docker-integration kernel-matrix bench docker-bench deb docker-deb

all: build

generate:
	$(GO) generate ./internal/loader

build: generate
	$(GO) build -trimpath -ldflags "-X shield/internal/daemon.Version=$(VERSION)" -o bin/shield ./cmd/shield

test: generate
	SHIELD_REQUIRE_BPF=1 $(GO) test -count=1 ./...

integration: generate
	SHIELD_REQUIRE_BPF=1 $(GO) test -count=1 -v -run Integration ./tests/integration/

vet: generate
	$(GO) vet ./...

clean:
	rm -rf bin dist internal/loader/*_bpfel.*

dev-image:
	docker build -t $(DEV_IMAGE) -f build/Dockerfile build

docker-build:
	$(DOCKER_RUN) $(DEV_IMAGE) sh -c 'make build vet; rc=$$?; chown -R $(UID):$(GID) /src; exit $$rc'

docker-test:
	$(DOCKER_RUN) $(TEST_CAPS) $(DEV_IMAGE) sh -c 'make test; rc=$$?; chown -R $(UID):$(GID) /src; exit $$rc'

docker-integration:
	$(DOCKER_RUN) $(INTEG_OPTS) $(DEV_IMAGE) sh -c 'make integration; rc=$$?; chown -R $(UID):$(GID) /src; exit $$rc'

# Boots each kernel (Ubuntu mainline builds, cached in a volume) in a KVM
# guest with virtme-ng and runs the BPF test binaries in it.
kernel-matrix:
	$(DOCKER_RUN) --device /dev/kvm -v shield-kernels:/root/.cache/virtme-ng $(DEV_IMAGE) \
	  sh -c 'scripts/kernel-matrix.sh $(KERNELS); rc=$$?; chown -R $(UID):$(GID) /src; exit $$rc'

bench: generate
	SHIELD_REQUIRE_BPF=1 $(GO) test -count=1 -run '^$$' -bench . -benchtime 2s ./internal/loader/

docker-bench:
	$(DOCKER_RUN) $(TEST_CAPS) $(DEV_IMAGE) sh -c 'make bench; rc=$$?; chown -R $(UID):$(GID) /src; exit $$rc'

deb:
	VERSION=$(VERSION) packaging/deb/build.sh

docker-deb:
	$(DOCKER_RUN) $(DEV_IMAGE) sh -c 'make deb; rc=$$?; chown -R $(UID):$(GID) /src; exit $$rc'

docker-shell:
	docker run --rm -it -v $(CURDIR):/src -v shield-cache:/cache -e GOCACHE=/cache/build \
	  -e GOMODCACHE=/cache/mod -w /src $(TEST_CAPS) $(DEV_IMAGE) bash

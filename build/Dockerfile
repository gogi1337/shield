# Dev/test image: the host has no Go, no libbpf headers and no passwordless sudo.
FROM golang:1.27-trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
      clang llvm libbpf-dev linux-libc-dev bpftool iproute2 ethtool nftables conntrack \
      python3 python3-scapy tcpdump procps iputils-ping netcat-openbsd \
      dpkg-dev \
      qemu-system-x86 virtme-ng busybox-static kmod udev zstd \
    && rm -rf /var/lib/apt/lists/*
# <asm/types.h> lives under the multiarch dir; BPF target needs it on the include path.
RUN ln -s /usr/include/x86_64-linux-gnu/asm /usr/include/asm
WORKDIR /src

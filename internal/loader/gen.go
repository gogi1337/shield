// Package loader loads the shield BPF objects, keeps their maps in sync and
// attaches/detaches the programs.
package loader

// shield: full ingress program (kernel 6.0+, XDP SYN cookies).
//go:generate go tool bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target bpfel -type reason -type proto_idx -type cfg_flag -type mode -type config -type counter -type list_kind -type port_flag -type lpm_v4 -type lpm_v6 -type block -type port_key -type port_stat_key -type bucket -type src_key -type src_state -type event shield ../../bpf/shield.c -- -I../../bpf

// shieldcompat: same program without XDP SYN cookies, for kernels 5.15-5.19.
//go:generate go tool bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -DSHIELD_NO_SYNCOOKIE" -target bpfel shieldcompat ../../bpf/shield.c -- -I../../bpf

// egress: TC egress counters.
//go:generate go tool bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target bpfel egress ../../bpf/egress.c -- -I../../bpf

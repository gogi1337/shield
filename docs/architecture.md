# shield architecture

One Go binary (`shield`) with two roles, `daemon` and the CLI, plus three
BPF programs compiled into it with bpf2go.

```
                    ┌──────────────────────────── kernel ───────────────────────────┐
  NIC ── XDP ──────►│ shield (XDP)          ── XDP_DROP / XDP_TX (SYN-ACK) / PASS ──►│── stack ── nft SYNPROXY ── sockets
                    │   maps: allow / block LPM tries, rate_src LRU, global buckets, │
                    │   ports, cfg[2] + cfg_active, counters, events ring buffer     │
  NIC ◄── tcx egress│ shield_egress (TC)    ── counts only                           │
                    └───────▲───────────────────────────────▲───────────────────────┘
                            │ map updates                   │ ring buffer events, counters
                    ┌───────┴───────────────────────────────┴───────┐
                    │ shield daemon                                 │
                    │  config → policy per state → dataplane config │
                    │  sampler (1 s) → adaptive engine → state      │
                    │  auto-block, prefix limits, history, metrics  │
                    │  nftables SYNPROXY rules, unix socket API     │
                    └───────▲──────────────────────▲────────────────┘
                            │ JSON over unix socket│ HTTP /metrics
                         shield CLI            Prometheus
```

## Dataplane (`bpf/`)

`shield.c` is the XDP program. `shield.h` holds the types shared with Go
(bpf2go generates the Go structs), `parse.h` the parser and `syncookie.h`
the SYN-cookie code.

Order of checks for each frame:

1. **Parse** Ethernet, one VLAN tag, IPv4 or IPv6 (up to 6 extension
   headers), then TCP/UDP/ICMP. Non-IP frames pass. Truncated headers are
   `drop_malformed`. Impossible packets are `drop_invalid`: bad TCP flag
   combinations, port 0, loopback or multicast sources, IPv6 RH0.
2. **Allowlist** (LPM trie): passes before any other check.
3. **Malformed / invalid** drops.
4. **Blocklist** (LPM trie with an expiry time checked in the kernel, so
   expired blocks stop working even if the daemon is down).
5. **Fragments** pass or drop by config.
6. **Ports**:
   - Per-port counters. Unlisted ports are counted together as port 0.
   - With `drop_unlisted_ports` (or HIGH_RISK), new connections and UDP to
     unlisted ports drop.
   - Always allowed: SSH, DHCP client ports, and replies to the server's
     own connections (TCP with ACK, or UDP, to an unlisted port in the
     ephemeral range).
   - Proxy-only ports accept only trusted proxies.
7. **Per-source limits**:
   - Token buckets in an LRU hash keyed by IPv4 /32 or IPv6 /64, one for
     all packets and one for SYNs.
   - Updates are lock-free (atomic add on tokens; races only make a
     bucket slightly more generous).
   - Trusted proxies and replies are counted but not limited.
   - A source over its limit emits at most one ring-buffer event per
     second.
8. **Global limits**: one shared token bucket per protocol.
9. **SYN cookies** (cookie ports, when the state or config turns them on):
   - **SYN:** a SYN-ACK carrying a kernel-compatible cookie is written in
     place and sent with `XDP_TX`.
   - **ACK not known to conntrack:** must carry a valid cookie
     (`drop_syncookie` otherwise). Valid ACKs go to the stack, where nft
     SYNPROXY completes the connection to the real socket.
   - The cookie code is a separate global function, so the verifier
     checks it on its own.
   - It copies the TCP header to the stack for the cookie helper, then
     resizes the frame once to the SYN-ACK size.
10. **Pass.**

Every verdict increments a per-CPU counter per reason. Bytes and packets
are also counted per protocol and per port. In monitor mode the program
counts what it *would* drop and passes everything.

**Config is double-buffered.** The daemon writes the inactive slot of
`cfg` (and the ports keyed by that slot), then flips `cfg_active`. A packet
sees either the old config or the new one, never a mix. With no config
written, the program passes everything (fails open).

**Program variants:**

| Variant | Kernels | Notes |
|---|---|---|
| `shield` | 6.0+ | Has the SYN-cookie path. Needs the conntrack kfuncs: `nf_conntrack` loaded and `CAP_SYS_ADMIN` to resolve module BTF. |
| `shieldcompat` | 5.15–5.19, or when the cookie program can't load | Built with `-DSHIELD_NO_SYNCOOKIE`. Kernel SYN cookies (`tcp_syncookies=1`) protect instead. |
| `shield_egress` | 6.6+ (tcx) | Counts outgoing packets and bytes per protocol. |

## Control plane (`internal/`)

| Package | Role |
|---|---|
| `loader` | Loads the variants and attaches XDP (native first, generic fallback) and tcx. Map helpers, pinning for `fail_mode: keep`. |
| `config` | YAML with unknown-key errors; `Validate` collects every problem. |
| `daemon` | Lifecycle, reload, policy, sampler, auto-block, prefix limits, nftables, socket API, metrics endpoint. |
| `detector` | Adaptive engine: EWMA baselines and the state machine. |
| `history` | 1 s ring (1 h) and 1 min ring (7 d), saved to `/var/lib/shield/state.json`. |
| `api` / `cli` | Socket protocol and the CLI's text/JSON output. |
| `metrics` | Prometheus text format writer. |
| `pterodactyl` | Reads Wings' `config.yml`; Application API client (node by uuid, paginated allocations). |

The daemon also runs the remote API (`remote.go`: HTTPS, bearer token,
panel-only, same command handler as the socket minus `off`) and the
allocation sync (`ptero.go`):

- Synced services are merged into the configured ones and applied with
  rollback.
- They are cached in `pterodactyl.json` next to the state file.

The user side is in [pterodactyl.md](pterodactyl.md).

### Once a second

1. Read every counter, the source table, the port counters and egress.
2. Compute rates and the metric map:
   - pps, bps, drop_pps
   - per-protocol pps, syn_pps
   - active sources, distinct /24 and /48 prefixes
   - per-port pps
3. **Adaptive engine** (if enabled):
   - Compares the metrics with the baselines and moves the state. The
     rules are in the README.
   - The new state is turned into a dataplane config (`policy.go`) and
     applied with the slot flip.
   - A state forced by hand wins until `shield mitigation auto`.
4. **History**: add a point.
5. **In MITIGATING / HIGH_RISK**: sum source rates per /24 and /48, and
   block prefixes that stay over `per_prefix_pps`.

### Events

Ring-buffer events (source over its limit) feed the auto-blocker. A source
reported in `after_seconds_over_limit` consecutive seconds is blocked for
`block_seconds`.

### Reload

`SIGHUP` or `shield reload`:

1. Parse and validate the new config. On any error the old config stays.
2. Recompute lists, ports and policy, and apply them.
3. Interface, XDP mode, fail mode and metrics changes need a restart.

### Socket and auth

The socket is a unix socket at `/run/shield/shield.sock`, mode 0660, group
`shield`.

- The peer is identified with `SO_PEERCRED`.
- Root may run every command.
- Members of group `shield` may run read-only commands only.

### Failure handling

- **`fail_mode: open`:** the XDP link belongs to the daemon process. If the
  daemon dies, the kernel detaches the filter.
- **`fail_mode: keep`:** maps and the link are pinned under
  `/sys/fs/bpf/shield`, so the filter (including blocks with their
  expiry) keeps working without the daemon. A restart reuses the pinned
  link and swaps in the new program with `link.Update`, so there is no
  gap. If a map layout changed, the pins are recreated.
- **`shield off`:** detaches and unpins, through the daemon or directly
  if no daemon is running.

## Mitigation states → dataplane

| State | Per-source limits | Other changes |
|---|---|---|
| NORMAL | as configured | — |
| ELEVATED | ½ | — |
| MITIGATING | ½ | SYN cookies (`auto`), prefix limits |
| HIGH_RISK | ¼ | global UDP/ICMP ¼, unlisted ports dropped, SYN cookies, prefix limits |
| RECOVERY | ½ | after `exit_after_seconds` calm → NORMAL |

## Testing layers

| Layer | Needs | Covers |
|---|---|---|
| Unit | Go only | config, detector, history, metrics |
| BPF (`BPF_PROG_TEST_RUN`) | `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_SYS_ADMIN` | Every verdict path, built from raw packets |
| Daemon lab | a throwaway container | Real daemon on a veth: CLI, auth, reload, adaptive, metrics, scapy traffic |
| Integration | second netns, private bpffs | Real TCP through XDP cookies and SYNPROXY, a spoofed SYN flood with legit clients, kill → fail open, keep mode with pins and zero-gap restart, `shield off` |
| Kernel matrix | KVM | All of the above on Ubuntu mainline kernels in virtme-ng guests |

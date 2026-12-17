# shield

eBPF/XDP DDoS filter for **one Linux server** (game servers, small VPSes,
self-hosted services). Drops attack traffic before the kernel network stack
and adapts its limits when traffic stops looking normal.

```
NIC → XDP: allow/block lists → sanity checks → port filter → per-source limits
            → global limits → SYN cookies → pass to the stack
```

- **Lists:** IPv4/IPv6 allow/block prefixes, temporary blocks with expiry.
- **Packet checks:** malformed/impossible packets, optionally fragments, new
  connections to ports you don't serve.
- **Rate limits:** per source (IPv4, IPv6 /64), per network (/24, /48), global per protocol.
- **SYN floods:** SYN cookies straight from XDP.
- **Auto-block** of sources that stay over their limits.
- **Adaptive engine:** learns normal traffic, tightens limits in steps
  (ELEVATED → MITIGATING → HIGH_RISK) and relaxes them again.
- **Tooling:** CLI, Prometheus metrics, JSON logs.

**Cannot:** help when your uplink is full (only your provider or a scrubbing
service can); stop layer 7 floods over valid connections (HTTP floods,
game logins: use app limits or a proxy). One interface per daemon, no clustering.

## Requirements

| | Minimum | Notes |
|---|---|---|
| Kernel | 5.15 + BTF (`/sys/kernel/btf/vmlinux`) | Tested: 5.15, 6.1, 6.6, 6.12, 7.0 |
| XDP SYN cookies | 6.0 + `nf_conntrack` + `CAP_SYS_ADMIN` | Else kernel SYN cookies (`tcp_syncookies=1`) |
| Egress stats | 6.6 (tcx) | Else `shield traffic` shows inbound only |
| NIC | Any | Native XDP recommended; generic works, slower |
| Userspace | nftables, systemd | x86_64 only |

## Install

```sh
make docker-deb && sudo apt install ./dist/shield_0.1.0_amd64.deb   # Debian/Ubuntu
make docker-build && sudo scripts/install.sh                         # any distro
```

Neither starts shield. Then:

1. In `/etc/shield/config.yaml` set at least `interface`, your admin IP in
   `management.allow`, and your `services` (ports you serve).
2. `shield config validate -c /etc/shield/config.yaml`
3. `sudo systemctl enable --now shield`. Starts in **monitor mode**: counts,
   drops nothing.
4. Watch a few days of normal traffic (`shield stats`, `top`, `traffic`), set
   limits well above your peaks, set `mode: enforce`, `sudo systemctl reload shield`.

Group `shield` gets read-only CLI access; changes need root.

**Locked out?** SSH (`management.ssh_port`) is never port-filtered and
`management.allow` bypasses every check. From a console: `sudo shield off`.

## Packet path

1. **Allowlist** (`management.allow`, `allowlist`, `shield allow`): pass, no more checks.
2. **Malformed**: truncated headers, impossible TCP flags, port 0, spoofed loopback/multicast. Drop.
3. **Blocklist** (`shield block`, auto-block): drop. Expiry checked in kernel.
4. **Fragments**: dropped with `fragments: drop` (UDP floods use them; some games and DNS need them).
5. **Ports**: with `drop_unlisted_ports: true` (always in HIGH_RISK), new
   connections/UDP to ports not in `services` drop. Always allowed: SSH, DHCP,
   replies to the server's own connections (TCP with ACK, or UDP, to an
   unlisted ephemeral port).
6. **Per-source limits**: `per_source_pps`, `per_source_syn_pps` per IPv4 /
   IPv6 /64. Not for trusted proxies or replies.
7. **Global limits** per protocol (`global_*_pps`).
8. **SYN cookies** on TCP service ports.
9. Pass.

Each step has a counter in `shield stats` (`pass`, `drop_*`, `syncookie_sent`, …).

## Commands

```
shield status                      interface, modes, state, warnings
shield stats                       counters per reason (pass/drop)
shield traffic                     in/out per protocol and per service port
shield top [n]                     top sources by packets/s
shield history [5m|1h|24h|7d]      traffic history (default 1h)
shield mitigation                  adaptive state, baselines, current values
shield mitigation set <state>      force NORMAL|ELEVATED|MITIGATING|HIGH_RISK|RECOVERY
shield mitigation auto             let the adaptive engine decide again
shield blocks / block <ip|cidr> [seconds] / unblock <ip|cidr>
shield allowlist / allow <ip|cidr> / unallow <ip|cidr>
shield reload                      re-read the config (the old one stays on error)
shield off                         emergency: detach the filter now and stop
```
All client commands accept `-json`.

## Mitigation states

| State | What changes |
|---|---|
| NORMAL | Your configured limits |
| ELEVATED | Per-source limits ½ |
| MITIGATING | + XDP SYN cookies (`syn_cookies: auto`); a /24 or /48 over `per_prefix_pps` gets blocked |
| HIGH_RISK | Per-source limits ¼, global UDP/ICMP ¼, unlisted ports dropped |
| RECOVERY | Limits halfway back for `exit_after_seconds`, then NORMAL |

- **Learning:** observes for `learning_seconds` (default 1 day), never
  escalates meanwhile. Static limits and auto-block work from the start.
- **Baselines:** average per metric, half-life `baseline_half_life_seconds`
  (pps, bps, SYN/s, drops/s, per-protocol/port rates, active sources/networks).
  Learned only in calm NORMAL seconds, so attacks never become "normal".
- **Escalate** when, for `enter_after_seconds` in a row, total pps reaches the
  level's `absolute_pps`, or **at least two** metrics reach `enter_factor` ×
  baseline. Can jump straight to HIGH_RISK.
- **Leave:** a level holds while traffic stays above half its entry
  thresholds; after `exit_after_seconds` of calm → RECOVERY → NORMAL.
- **Persistence:** baselines and history in `/var/lib/shield/state.json`.

Thresholds are untuned defaults: watch `shield mitigation` during normal peaks
before relying on them. Force a state or set `adaptive.enabled: false`.

## SYN cookies

When active (`syn_cookies: always`, or MITIGATING+ with `auto`), XDP answers a
SYN on a TCP service port with a cookie SYN-ACK and checks the returning ACK.
Valid ACKs reach an nftables **SYNPROXY** rule (managed by shield) that
completes the connection; forged ones drop (`drop_syncookie`); established
connections are recognised via conntrack.

Needs (handled by package and unit): `nf_conntrack` loaded first,
`CAP_SYS_ADMIN`, `nf_conntrack_tcp_loose=0` (set by the daemon). If the XDP
program can't load, kernel SYN cookies are used and `shield status` says why.

- **Docker-published ports work** (`TestIntegrationDockerPublishedPortSynCookies`):
  SYNPROXY's connection goes through Docker's DNAT; the container sees the
  real client. `syn_cookies: false` on a service opts it out.
- SYNs with IPv4 options / IPv6 extension headers, or with no NIC headroom
  for 4 extra bytes, are answered by SYNPROXY in the stack instead (more CPU).

## Proxies

`trusted_proxies`: exempt from per-source limits (shared by many users).
`proxy_only_ports`: port accepts **only** trusted proxies, so the proxy can't
be bypassed. Use exact, current ranges: listed ranges send unlimited traffic.

## Pterodactyl

Runs on each Wings node of a Pterodactyl 2.0 panel: syncs the node's
allocations via the Application API and protects them (Docker publishing
included). The panel extension (`pterodactyl/shield.pteroext`) gives root
admins an all-nodes Shield page, a per-node tab (traffic, top sources,
block/unblock, mitigation level) and a node-settings section.
See [docs/pterodactyl.md](docs/pterodactyl.md).

## Failure modes

| `fail_mode` | Daemon dies | Restart / upgrade |
|---|---|---|
| `open` (default) | Filter removed, traffic unfiltered | Short gap |
| `keep` | Filter keeps working (pinned in `/sys/fs/bpf/shield`) | No gap, replaced in place |

`shield off` works in both, with or without the daemon. A bad config on
reload is rejected; the running one stays.

## Metrics

Prometheus on `metrics.listen` (default `127.0.0.1:9105`). No auth, so no per-IP metrics (use `shield top`).

| Kind | Metrics |
|---|---|
| Status | `shield_up`, `shield_info`, `shield_state{state}`, `shield_state_forced`, `shield_learning`, `shield_enforce`, `shield_syn_cookies_active` |
| Traffic | `shield_packets_total{reason}`, `shield_bytes_total{reason}`, `shield_protocol_{packets,bytes}_total{direction,proto}`, `shield_syn_packets_total`, `shield_port_{packets,bytes}_total{proto,port,service}` |
| Tables | `shield_tracked_sources`, `shield_blocks` |
| Auto-block | `shield_auto_blocks_total{kind}` |
| Adaptive | `shield_baseline{metric}`, `shield_current{metric}` |

## Tuning

- Start in monitor mode: `drop_*` rising on normal traffic means a limit is too low.
- `per_source_pps`: highest legit client pps (`shield top` at peak) × 3–5.
  Players behind one NAT are one IPv4 source.
- `per_source_syn_pps`: clients open a few connections/s; browsers ~10.
- `global_udp_pps`: set it unless you serve heavy UDP. With
  `drop_unlisted_ports`, your main defence against spoofed UDP floods.
- Generic XDP (`xdp mode: generic` in status) costs far more CPU; prefer native.

## Known gaps

- Egress stats need 6.6+ (tcx), no legacy TC fallback.
- IPv6 per-source is per /64: a /48 is 65,536 sources. /48 prefix limits apply only in MITIGATING+.
- Spoofed reply-shaped packets (TCP ACK / UDP to ephemeral ports) skip port
  filter and per-source limits; only global limits catch them.
- Source table is 65,536 entries (LRU); more sources evict entries and spread limits.
- In `fail_mode: open`, a dead daemon means no protection until systemd restarts it (5 s).

## Development

Host needs only Docker (plus KVM for the kernel matrix).

```sh
make dev-image          # tools image: Go, clang, libbpf, nftables, scapy, virtme-ng
make docker-build       # bin/shield
make docker-test        # unit + BPF + daemon lab tests (throwaway container, own netns)
make docker-integration # real TCP via XDP cookies + SYNPROXY, SYN flood, kill/keep modes
make kernel-matrix      # all of the above on 5.15 / 6.1 / 6.6 / 6.12 in KVM guests
make docker-bench       # per-packet cost of each path
make docker-deb         # dist/shield_<version>_<arch>.deb
```

XDP program cost (`make docker-bench`, i5-12450HX, kernel 7.0, one core, no driver):

| Path | ns/pkt | ≈ Mpps/core |
|---|---|---|
| pass (TCP established, UDP service, IPv6) | 84–89 | 11–12 |
| drop: blocklist | 34 | 29 |
| drop: over per-source limit | 91 | 11 |
| drop: malformed | 22 | 45 |
| SYN → XDP SYN-ACK | 177 | 5.6 |

Driver cost comes on top; generic XDP far more. Design: [docs/architecture.md](docs/architecture.md).

## Uninstall

`sudo apt purge shield` or `sudo scripts/uninstall.sh --purge`: removes the
filter (pinned or not), unit, config and state.

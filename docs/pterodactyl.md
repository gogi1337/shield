# shield with Pterodactyl 2.0

Shield runs on every Wings node. The panel controls it through the
`shield` extension, which is for **admins only**.

```
 panel (separate machine)                     Wings node
 ┌──────────────────────────┐   HTTPS :8443   ┌──────────────────────────┐
 │ shield extension         │ ──────────────► │ shield remote API        │
 │  admin pages, node form  │  bearer token,  │  same commands as the    │
 │  activity log            │  panel IP only  │  CLI, except `off`       │
 │                          │                 │                          │
 │ Application API          │ ◄────────────── │ allocation sync (60 s)   │
 │  /api/application/nodes  │  key: Nodes +   │  → protected services    │
 └──────────────────────────┘  Allocations R  └──────────────────────────┘
```

There are two connections, each with its own credential:

| Direction | What for | Credential | Lives in |
|---|---|---|---|
| Node → panel | Reads this node's allocations, so their ports become protected services | Application API key, **read Nodes + read Allocations only** | `/etc/shield/pterodactyl.key` on the node |
| Panel → node | Admin pages: status, stats, top sources, block/unblock, mitigation level | Random token, ≥ 32 characters | `/etc/shield/remote-api.token` on the node, and encrypted in the panel's node settings |

Tested against panel `2.0-develop` (`21303c3`, after `v2.0.0-beta.4`),
using the Application API as documented at
<https://docs.pterodactyl.io/v2/api>.

## Install order

1. **Panel: create the Application API key.** In Admin → API Keys, create
   an Application key with **Nodes: Read** and **Allocations: Read** and
   nothing else. One key can serve every node, or create one per node so
   each can be revoked alone.
2. **Panel: install the extension.** In Admin → Extensions → Install
   extension, upload `shield.pteroext`, then enable it. A **Shield** entry
   appears in the admin sidebar.
3. **Each node: install shield** (`.deb`, see the README) and keep it in
   `mode: monitor` for now.
4. **Each node: write both secrets.** The panel writes neither file.

   ```sh
   install -m600 /dev/null /etc/shield/pterodactyl.key
   $EDITOR /etc/shield/pterodactyl.key          # paste the Application key
   openssl rand -hex 32 | install -m600 /dev/stdin /etc/shield/remote-api.token
   cat /etc/shield/remote-api.token             # you paste this into the panel in step 6
   ```

   Shield refuses either file if group or others can read it.
5. **Each node: turn the integration on** in `/etc/shield/config.yaml`,
   then run `shield config validate` and `systemctl restart shield`:

   ```yaml
   pterodactyl:
     enabled: true
     wings_config: /etc/pterodactyl/config.yml
     api_key_file: /etc/shield/pterodactyl.key
     allocations: assigned      # assigned | all
   remote_api:
     enabled: true
     listen: "0.0.0.0:8443"
     token_file: /etc/shield/remote-api.token
     tls: wings                 # reuse Wings' certificate
   ```

   Check it with `shield status`. It should show the panel, the node, the
   number of allocation ports and a recent last sync, with no error.
6. **Panel: connect the node.** Open Admin → Nodes → the node → Settings.
   In the **Shield** section, turn it on, set the URL
   (`https://<node fqdn>:8443`), paste the token, and keep **Verify TLS
   certificate** on. Save. The node's **Shield** tab now shows live data,
   and the nodes list shows "On".
7. Watch `shield stats` / `shield top` (or the node's Shield tab) for a
   while, then set `mode: enforce`.

## What gets protected

Shield reads Wings' `config.yml` for the node uuid, the panel URL, the
Wings API port and the SFTP port. It never reads Wings' `token_id` or
`token`.

Every `sync_seconds` (default 60), shield asks the panel for this node's
allocations, then adds these services:

- **Wings API** (`api.port`, default 8080) and **SFTP**
  (`system.sftp.bind_port`, default 2022), as TCP.
- **Each allocation port**, as TCP and UDP (`pterodactyl:<port>`). The
  `allocations` setting picks which ones:
  - `assigned` (default): only ports in use by a server.
  - `all`: every port in the node's allocation pool.
- **The remote API port**, if `remote_api` is on.

Docker's port publishing works with SYN cookies: shield sees the host port
before Docker's DNAT, and the SYN-cookie handshake completes through it.
`pterodactyl.syn_cookies: false` turns SYN cookies off for the synced
ports. This is tested; see `TestIntegrationDockerPublishedPortSynCookies`.

The sync also behaves like this:

- The last good list is saved to `/var/lib/shield/pterodactyl.json` and
  restored at boot, so a node that starts while the panel is down still
  protects its ports.
- Nothing changes while the panel can't be reached; the error shows in
  `shield status` and in the panel.
- On `429`, shield waits for the panel's `Retry-After`.
- A node can have at most 16384 protected ports.

With `drop_unlisted_ports: true`, every port that is not a service, SSH, or
from `management.allow` is dropped. A new server's port is open within one
sync.

## The remote API

- `POST /v1/command` with `Authorization: Bearer <token>` and the same JSON
  as the local socket.
- It runs every CLI command except `off`. Shield can only be turned off on
  the node itself.
- Checks, in order:
  1. Source address allowed (else 403).
  2. Path and method (404, 405).
  3. Token, compared in constant time (401).
  4. At most 8 requests at once (429).
  5. Body at most 16 KB, unknown fields rejected (400).
- **Allowed addresses:** the panel's address, resolved from Wings' `remote`
  on every sync, plus `remote_api.allow`.
- The node logs each command with the caller's address (`by: remote <ip>`).

### TLS

| `remote_api.tls` | Certificate |
|---|---|
| `wings` (default) | Wings' `api.ssl.cert` / `api.ssl.key`, reloaded when the files change (certbot renewals). Needs `api.ssl.enabled: true` in Wings. |
| `files` | `cert_file` / `key_file`, also reloaded on change. |
| `off` | Plain HTTP. Only on a private network you trust. The token crosses it in clear text. |

In the panel, keep **Verify TLS certificate** on. Turn it off only for a
self-signed certificate on a trusted network.

### Behind Cloudflare or NAT

The panel's address is found by resolving the hostname in Wings' `remote`.
If that hostname is proxied (for example, the orange cloud in Cloudflare)
or the panel leaves through NAT, the resolved address is **not** where the
panel's requests come from. The remote API then answers 403 to the panel.
List the panel's real outgoing address:

```yaml
remote_api:
  allow: ["203.0.113.10"]   # the panel's egress IP
```

Do not proxy the node's port 8443. Shield must see the panel's own address.

## The panel extension

All of it is for root admins: the panel's `admin-api` middleware and the
`authorize()` on the node fields both require `root_admin`. Application API
keys are refused, and the panel's 2FA requirement applies.

- **Admin → Shield:** every node with state, mode, traffic, drops, blocks
  and allocation ports. An unreachable node shows why: wrong token, TLS
  error, timeout, or not shield.
- **Node → Shield tab:**
  - mitigation level (automatic or forced)
  - block an address or CIDR for a chosen time
  - top sources with one-click block
  - the blocked list with unblock
  - node details: version, interface, fail mode, last sync
- **Node → Settings → Shield:** on/off, URL, token, Verify TLS.
- **Nodes list:** a Shield On/Off column.
- **Extension setting:** request timeout, 1–30 s, default 5.
- **Security:**
  - The token is stored encrypted and shown as `********`. Leaving the
    field empty keeps the saved token.
  - No API response from the panel contains it.
  - Every command an admin runs is logged in the panel's activity log as
    `admin:shield.command`, with the command and its result.
  - Commands go through an allowlist with argument checks; at most 60 a
    minute per admin.

## Troubleshooting

| You see | Cause |
|---|---|
| `shield status`: `401` from the panel | Wrong or deleted Application key |
| `shield status`: `403` from the panel | Key lacks Nodes Read or Allocations Read |
| `shield status`: node not found | The Wings `uuid` is not in this panel |
| Panel: "rejected the token" | Token in the panel ≠ `/etc/shield/remote-api.token` |
| Panel: "TLS error" | Certificate not valid for the URL's host; fix it, or turn off Verify TLS on a trusted network |
| Panel: timeout / connection refused | `remote_api.enabled`, a firewall in front of the node, or the source address isn't allowed (see "Behind Cloudflare or NAT") |
| A new server's port is dropped for a moment | It is open after the next sync (`sync_seconds`, default 60; lower it to 10 if that matters) |

## Development

- `pterodactyl/shield/`: extension source (PHP + React, SDK tests).
- `pterodactyl/dev/`: the panel dev image.
- `pterodactyl/e2e/run.sh`: a real panel plus a real shield node,
  24 checks.
- `pterodactyl/shield/README.md`: building and packing the extension.

# Shield for Pterodactyl 2.0

An admin-only panel extension for [shield](../../README.md), the XDP DDoS
filter, running on your Wings nodes.

## What it adds

All of it is for root administrators only:

- **Admin → Shield** (`/panel/shield`): every node with its shield state,
  incoming and dropped packet rates, blocks and allocation sync. Refreshes
  every 10 s.
- **Shield tab on each node** (`/panel/nodes/{id}/shield`):
  - live state, traffic and drops
  - mitigation level: automatic or forced
  - block an address or CIDR for a chosen time
  - top sources, with a one-click block
  - blocked prefixes, with unblock
  - node details and Pterodactyl sync status

  Refreshes every 5 s.
- **Shield column** on the nodes list.
- **Shield fields** on the node create/edit form: on/off, the node's shield
  URL, the token, and TLS verification.

## How it is kept admin-only

The extension has no client, server or application API surface, and no
server or account screens.

- **Backend:** it has only `routes/admin.php`, which the panel mounts at
  `/api/admin/extensions/shield` behind its `admin-api` middleware. That
  middleware admits **root administrators** only, by session or their
  account API key. Application API keys are refused. 2FA rules and admin
  throttling apply as well.
- **Screens:** both are `area: admin`.
- **Node fields:** `authorize()` also requires a root administrator.

## Where the token lives

- **Encrypted** by the panel: it is the node field `token`, declared in
  `secrets()`.
- **Masked** as `********` everywhere the panel shows the node.
- **Read only by `NodeClient`**, the PHP code that calls the node. The
  browser never sees it.
- **Commands are allowlisted:**
  - read: `status stats traffic top blocks allowlist history mitigation`
  - change: `block unblock allow unallow reload mitigation set|auto`
  - arguments: plain `[A-Za-z0-9.:/_-]`, at most 3 of up to 64
    characters each
  - `off` is not available. Shield also refuses it remotely.
- **Every change goes to the panel's activity log** as
  `admin:shield.command`, with the admin and the node.
- **Failures** (unreachable, TLS, bad token, panel not allowed) come back
  as HTTP 502 with a plain explanation. They never come back as 401/403,
  because those would sign the admin out.

## Node setup

On each Wings node, in `/etc/shield/config.yaml`:

```yaml
remote_api:
  enabled: true
  listen: "0.0.0.0:8443"
  token_file: /etc/shield/remote-api.token   # openssl rand -hex 32 > ...; chmod 600
  tls: wings              # reuse Wings' certificate; or: files + cert_file/key_file
pterodactyl:
  enabled: true           # allocations become protected ports; the panel may call the API
  api_key_file: /etc/shield/pterodactyl.key   # Application API key: Nodes Read, Allocations Read
```

Then in the panel, open **Nodes → node → Settings**:
1. Turn **Shield** on.
2. Set the URL, for example `https://node1.example.com:8443`.
3. Paste the token.

The node admits the panel's address, taken from the `remote` value in
Wings' config. If the panel sits behind a proxy such as Cloudflare, add its
real outgoing address to `remote_api.allow`.

## Install

In the panel, open **Admin → Extensions → Install extension**, upload
`shield.pteroext` and enable it. The full walk-through, covering both node
and panel, is in the shield repository's `docs/pterodactyl.md`.

For a source checkout during development, use
`php artisan p:extension:dev <path> --enable`.

## Development

Requirements are the panel's: PHP 8.3+, Composer, Node 22, **npm 11**.
npm 10 crashes resolving this package's peer set.

`../dev/Dockerfile` has all of them. The commands below assume the panel
checkout (`2.0-develop`) at `/panel` and this directory at `/ext/shield`, so
the `file:` SDK link resolves:

```sh
npm install
npm run typecheck && npm test && npm run build
php artisan p:extension:doctor /ext/shield
php artisan p:extension:dev /ext/shield --enable          # install into the dev panel
php artisan p:extension:pack /ext/shield --output=shield.pteroext
```

### Backend tests

`tests/ShieldAdminTest.php` runs inside the panel's Pest suite, against the
panel's testing database. Mount it into the panel's tests and point
`SHIELD_EXTENSIONS_DIRECTORY` at the directory that holds `shield/`:

```sh
docker run --rm --network <db-network> -e SHIELD_EXTENSIONS_DIRECTORY=/ext \
  -v <panel>:/panel -v <this-dir>/..:/ext:ro \
  -v <this-dir>/tests/ShieldAdminTest.php:/panel/tests/Integration/Extensions/ShieldAdminTest.php:ro \
  shield-panel-dev vendor/bin/pest tests/Integration/Extensions/ShieldAdminTest.php
```

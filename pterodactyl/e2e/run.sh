#!/bin/sh
# End to end: a real Pterodactyl 2.0 panel (php artisan serve, MariaDB,
# Redis) and a real shield daemon (XDP on a veth) with the remote API and
# the allocation sync, talking over the Docker network "shield-ptero".
#
#   PANEL_SRC=/path/to/panel WORK=/tmp/somewhere pterodactyl/e2e/run.sh
#
# Needs: images shield-dev and shield-panel-dev, containers shield-ptero-db
# and shield-ptero-redis, the panel migrated with the extension enabled.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
: "${PANEL_SRC:?path to the panel checkout}" "${WORK:?scratch directory}"
mkdir -p "$WORK"

cleanup() { docker stop shield-ptero-panel shield-node >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM

json() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }
node_status() { docker exec shield-node bin/shield status -s /run/shield.sock -json; }

echo "== panel"
docker run -d --rm --name shield-ptero-panel --network shield-ptero \
    -v "$PANEL_SRC:/panel" -v "$here:/e2e:ro" shield-panel-dev \
    php artisan serve --host=0.0.0.0 --port=8000 >/dev/null
seed=$(docker exec shield-ptero-panel php /e2e/seed.php)
node_id=$(echo "$seed" | json "['node_id']")
node_uuid=$(echo "$seed" | json "['node_uuid']")
echo "node $node_id ($node_uuid)"

echo "== node files"
token=$(openssl rand -hex 32)
printf '%s\n' "$token" >"$WORK/token"
echo "$seed" | json "['app_key']" >"$WORK/ptero.key"
chmod 600 "$WORK/token" "$WORK/ptero.key"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=shield-node \
    -addext subjectAltName=DNS:shield-node -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null
cat >"$WORK/wings.yml" <<YAML
uuid: $node_uuid
token_id: not-read-by-shield
token: not-read-by-shield
remote: http://shield-ptero-panel:8000
api: {host: 0.0.0.0, port: 8080, ssl: {enabled: true, cert: /e2e/cert.pem, key: /e2e/key.pem}}
system: {sftp: {bind_port: 2022}}
YAML
cat >"$WORK/config.yaml" <<YAML
interface: e2e0
mode: enforce
management: {allow: [10.9.9.9]}
drop_unlisted_ports: true
adaptive: {enabled: false}
metrics: {enabled: false}
remote_api: {enabled: true, listen: "0.0.0.0:8443", token_file: /e2e/token, tls: wings}
pterodactyl: {enabled: true, wings_config: /e2e/wings.yml, api_key_file: /e2e/ptero.key, sync_seconds: 10, allocations: all}
YAML

echo "== shield node"
docker run -d --rm --name shield-node --network shield-ptero \
    --cap-add BPF --cap-add NET_ADMIN --cap-add PERFMON --cap-add SYS_ADMIN \
    --sysctl net.netfilter.nf_conntrack_tcp_loose=0 \
    -v "$root:/src" -v "$WORK:/e2e" -v shield-cache:/cache \
    -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod -w /src shield-dev \
    sh -c 'make build >/dev/null && ip link add e2e0 type veth peer name e2e0p && ip link set e2e0 up && ip link set e2e0p up &&
           exec bin/shield daemon -c /e2e/config.yaml -s /run/shield.sock' >/dev/null
i=0
until node_status 2>/dev/null | json "['pterodactyl'].get('last_sync','')" 2>/dev/null | grep -q T; do
    i=$((i + 1)); [ $i -lt 120 ] || { docker logs shield-node | tail -20; exit 1; }
    sleep 1
done
node_status | json "['pterodactyl']"

echo "== panel checks"
docker exec -e PANEL=http://localhost:8000 -e NODE_ID="$node_id" -e TOKEN="$token" \
    -e ROOT_KEY="$(echo "$seed" | json "['root_key']")" -e USER_KEY="$(echo "$seed" | json "['user_key']")" \
    shield-ptero-panel php /e2e/check.php

echo "== node side"
fail=0
docker exec shield-node bin/shield blocks -s /run/shield.sock | grep -q 198.51.100.0/24 &&
    echo "PASS block from the panel is in the node's dataplane" || { echo "FAIL block not on the node"; fail=1; }
docker exec shield-ptero-panel php /e2e/seed.php add-allocation "$node_id" 28015 >/dev/null
i=0
until [ "$(node_status | json "['pterodactyl']['ports']")" = 5 ]; do
    i=$((i + 1)); [ $i -lt 30 ] || { echo "FAIL new allocation not synced"; fail=1; break; }
    sleep 1
done
[ $i -lt 30 ] && echo "PASS allocation added in the panel is protected on the node within one sync"
activity=$(docker exec shield-ptero-panel php /e2e/seed.php activity)
echo "$activity" | grep -q '198.51.100.0' && echo "$activity" | grep -q 'mitigation set elevated' &&
    echo "PASS changes are in the panel's activity log" || { echo "FAIL activity log: $activity"; fail=1; }
docker logs shield-node 2>&1 | grep -c '"by":"remote' | sed 's/^/node logged remote commands: /'
exit $fail

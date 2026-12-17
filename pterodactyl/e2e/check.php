<?php

// Drives the panel's real APIs against a real shield node. Env: PANEL,
// NODE_ID, ROOT_KEY, USER_KEY, TOKEN (shield's remote API token).

require '/panel/vendor/autoload.php';

use GuzzleHttp\Client;

$panel = getenv('PANEL');
$node = (int) getenv('NODE_ID');
$token = getenv('TOKEN');
$failed = 0;
$bodies = [];

function api(string $key): Client
{
    return new Client(['base_uri' => getenv('PANEL'), 'http_errors' => false, 'timeout' => 30, 'headers' => [
        'Authorization' => 'Bearer '.$key,
        'Accept' => 'application/vnd.pterodactyl.v1+json',
    ]]);
}

function call(Client $c, string $method, string $path, ?array $json = null): array
{
    global $bodies;
    $res = $c->request($method, $path, $json === null ? [] : ['json' => $json]);
    $body = (string) $res->getBody();
    $bodies[] = $body;

    return [$res->getStatusCode(), json_decode($body, true)];
}

function check(string $what, bool $ok, mixed $detail = null): void
{
    global $failed;
    echo ($ok ? 'PASS ' : 'FAIL ').$what.($ok || $detail === null ? '' : ': '.json_encode($detail)), "\n";
    $failed += $ok ? 0 : 1;
}

$root = api(getenv('ROOT_KEY'));
$user = api(getenv('USER_KEY'));
$ext = '/api/admin/extensions/shield';

// 1. Save shield's fields on the node through the panel's own admin API.
[$code, $n] = call($root, 'GET', "/api/admin/nodes/{$node}");
check('admin API: read node', $code === 200, $code);
$a = $n['attributes'];
// With no Wings in the lab the panel saves the node, then answers 400
// ConfigurationNotPersistedException because it cannot push config.yml; that counts as saved.
$saved = fn (array $r) => $r[0] === 200 || ($r[0] === 400 && ($r[1]['errors'][0]['code'] ?? '') === 'ConfigurationNotPersistedException');
$put = fn (array $shield) => call($root, 'PUT', "/api/admin/nodes/{$node}", [
    ...array_intersect_key($a, array_flip(['name', 'description', 'location_id', 'fqdn', 'scheme', 'behind_proxy', 'maintenance_mode',
        'memory', 'memory_overallocate', 'disk', 'disk_overallocate', 'upload_size', 'daemon_listen', 'daemon_sftp', 'public'])),
    'extensions' => ['shield' => $shield],
]);
$r = $put(['enabled' => true, 'url' => 'https://shield-node:8443', 'token' => $token, 'verify_tls' => true]);
check('node form: save shield fields', $saved($r), $r[0]);
[$code, $n] = call($root, 'GET', "/api/admin/nodes/{$node}");
$f = $n['attributes']['extensions']['shield'] ?? null;
check('node form: values stored, token masked', ($f['token'] ?? null) === '********' && ($f['url'] ?? null) === 'https://shield-node:8443' && ($f['enabled'] ?? null) === true, $f);
[$code, $n] = $put(['enabled' => true, 'url' => 'not a url', 'verify_tls' => true]);
check('node form: bad URL refused', $code === 422, $code);

// 2. Self-signed certificate with verification on: a clear TLS error.
[$code, $o] = call($root, 'GET', "{$ext}/nodes");
$row = collect($o['data'] ?? [])->firstWhere('id', $node);
check('overview: TLS failure explained', $code === 200 && $row['status'] === null && str_contains((string) $row['error'], 'TLS'), $row);

// 3. Verification off (lab certificate); the stored token is kept when left out.
$r = $put(['enabled' => true, 'url' => 'https://shield-node:8443', 'verify_tls' => false]);
check('node form: turn TLS verification off, keep token', $saved($r), $r[0]);
[$code, $o] = call($root, 'GET', "{$ext}/nodes");
$row = collect($o['data'] ?? [])->firstWhere('id', $node);
$p = $row['status']['pterodactyl'] ?? [];
check('overview: live status from the node', $code === 200 && ($row['status']['interface'] ?? '') === 'e2e0', $row);
check('overview: node synced its own allocations through the v2 API', ($p['node_id'] ?? 0) === $node && ($p['ports'] ?? 0) >= 4 && empty($p['last_error']), $p);
check('overview: stats present', is_numeric($row['stats']['total_pps'] ?? null), $row['stats'] ?? null);

// 4. Commands through the extension.
$cmd = fn (Client $c, string $cmd, array $args = []) => call($c, 'POST', "{$ext}/nodes/{$node}/command", ['cmd' => $cmd, 'args' => $args]);
[$code, $r] = $cmd($root, 'block', ['198.51.100.0/24', '600']);
check('command: block', $code === 200 && $r['ok'] === true, [$code, $r]);
[$code, $r] = $cmd($root, 'blocks');
check('command: blocks shows it', $code === 200 && in_array('198.51.100.0/24', array_column($r['data'] ?? [], 'prefix'), true), $r);
[$code, $r] = $cmd($root, 'block', ['not-an-address']);
check('command: shield\'s own error passed through', $code === 200 && $r['ok'] === false && $r['error'] !== '', $r);
[$code, $r] = $cmd($root, 'mitigation', ['set', 'elevated']);
check('command: force mitigation', $code === 200 && strtolower($r['data']['state'] ?? '') === 'elevated' && ($r['data']['forced'] ?? false), $r);
[$code, $r] = $cmd($root, 'mitigation', ['auto']);
check('command: mitigation back to automatic', $code === 200 && ($r['data']['forced'] ?? true) === false, $r);
[$code] = $cmd($root, 'off');
check('command: off refused by the panel', $code === 422, $code);
[$code, $r] = $cmd($root, 'top', ['5']);
check('command: top', $code === 200 && $r['ok'] === true, $r);

// 5. Admin only.
[$code] = call($user, 'GET', "{$ext}/nodes");
check('non-admin: overview refused', $code === 403, $code);
[$code] = $cmd($user, 'block', ['192.0.2.1']);
check('non-admin: command refused', $code === 403, $code);

// 6. A wrong token on the node: explained, and the admin stays signed in (502).
[$code] = $put(['enabled' => true, 'url' => 'https://shield-node:8443', 'token' => str_repeat('0', 64), 'verify_tls' => false]);
[$code, $r] = $cmd($root, 'status');
check('wrong token: 502 with an explanation', $code === 502 && str_contains($r['errors'][0]['detail'] ?? '', 'rejected the token'), [$code, $r]);
$put(['enabled' => true, 'url' => 'https://shield-node:8443', 'token' => $token, 'verify_tls' => false]);
[$code] = $cmd($root, 'status');
check('right token again', $code === 200, $code);

// 7. The token never reached any response.
check('token absent from every panel response', ! collect($bodies)->contains(fn ($b) => str_contains($b, $token)));

echo $failed === 0 ? "ALL PASS\n" : "{$failed} FAILED\n";
exit($failed === 0 ? 0 : 1);

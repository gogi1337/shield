<?php

// Seeds the dev panel for the end-to-end test (factories: a dev install).
// Prints the ids and keys as JSON. Usage: php seed.php [add-allocation <node> <port>]

require '/panel/vendor/autoload.php';
$app = require '/panel/bootstrap/app.php';
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();

use Pterodactyl\Models\Allocation;
use Pterodactyl\Models\ApiKey;
use Pterodactyl\Models\Location;
use Pterodactyl\Models\Node;
use Pterodactyl\Models\User;

if (($argv[1] ?? '') === 'activity') {
    echo Pterodactyl\Models\ActivityLog::query()->where('event', 'admin:shield.command')->pluck('properties')->toJson(), "\n";
    exit;
}
if (($argv[1] ?? '') === 'admin') { // a root admin to sign in with in a browser
    User::factory()->create(['root_admin' => true, 'email' => $argv[2], 'username' => 'shieldadmin'.random_int(100, 999),
        'password' => Illuminate\Support\Facades\Hash::make($argv[3])]);
    echo "ok\n";
    exit;
}
if (($argv[1] ?? '') === 'add-allocation') {
    Allocation::factory()->create(['node_id' => (int) $argv[2], 'ip' => '203.0.113.10', 'port' => (int) $argv[3]]);
    echo "ok\n";
    exit;
}

$location = Location::factory()->create(['short' => 'e2e-'.bin2hex(random_bytes(3))]);
$node = Node::factory()->for($location)->create([
    'name' => 'shield-e2e-'.bin2hex(random_bytes(2)),
    'fqdn' => 'shield-node',
    'scheme' => 'http',
    'behind_proxy' => false,
    'daemonListen' => 8080,
    'daemonSFTP' => 2022,
]);
foreach ([25565, 25566, 25567, 27015] as $port) {
    Allocation::factory()->create(['node_id' => $node->id, 'ip' => '203.0.113.10', 'port' => $port]);
}

$key = function (User $user, int $type, array $permissions = []): string {
    $k = ApiKey::factory()->create([
        'user_id' => $user->id,
        'key_type' => $type,
        'identifier' => ApiKey::generateTokenIdentifier($type),
        'token' => encrypt(Illuminate\Support\Str::random(ApiKey::KEY_LENGTH)),
        ...$permissions,
    ]);

    return $k->identifier.decrypt($k->token);
};
$root = User::factory()->create(['root_admin' => true]);
$user = User::factory()->create(['root_admin' => false]);

echo json_encode([
    'node_id' => $node->id,
    'node_uuid' => $node->uuid,
    'root_key' => $key($root, ApiKey::TYPE_ACCOUNT),
    'user_key' => $key($user, ApiKey::TYPE_ACCOUNT),
    // What shield on the node uses: Nodes Read + Allocations Read, nothing else.
    'app_key' => $key($root, ApiKey::TYPE_APPLICATION, ['r_nodes' => 1, 'r_allocations' => 1]),
]), "\n";

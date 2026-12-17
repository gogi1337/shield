<?php

declare(strict_types=1);

// Runs inside the panel's test suite (see README: "Backend tests"). The
// extension is loaded from SHIELD_EXTENSIONS_DIRECTORY (default: the
// panel's extensions/ directory, where p:extension:dev puts it).

namespace Pterodactyl\Tests\Pest\Integration\Extensions\ShieldAdminTest;

use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Pterodactyl\Models\ActivityLog;
use Pterodactyl\Models\ApiKey;
use Pterodactyl\Models\Extension;
use Pterodactyl\Models\Location;
use Pterodactyl\Models\Node;
use Pterodactyl\Models\User;
use Pterodactyl\Services\Extensions\ExtensionProviderLoader;
use Pterodactyl\Services\Extensions\ExtensionRepository;
use Pterodactyl\Tests\Integration\IntegrationTestCase;

uses(IntegrationTestCase::class, DatabaseTransactions::class);

beforeEach(function (): void {
    config([
        'extensions.enabled' => true,
        'extensions.directory' => getenv('SHIELD_EXTENSIONS_DIRECTORY') ?: base_path('extensions'),
    ]);
    $this->app->forgetInstance(ExtensionRepository::class);
    $this->app->forgetInstance(ExtensionProviderLoader::class);
    Extension::query()->updateOrCreate(['identifier' => 'shield'], ['version' => '1.0.0', 'enabled' => true]);
    $this->app->make(ExtensionProviderLoader::class)->registerProviders($this->app->make(ExtensionRepository::class)->enabled());
});

const TOKEN = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2';
const BASE = '/api/admin/extensions/shield';

function shieldNode(array $fields = []): Node
{
    $node = Node::factory()->for(Location::factory())->create();
    app(ExtensionRepository::class)->settings('shield')->fields($node)->setManySecrets(
        [...['enabled' => true, 'url' => 'https://node.test:8443', 'token' => TOKEN, 'verify_tls' => true], ...$fields],
        ['token'],
    );

    return $node;
}

function rootAdmin(): User
{
    return User::factory()->create(['root_admin' => true]);
}

$status = ['version' => '0.1.0', 'interface' => 'eth0', 'mode' => 'enforce', 'state' => 'normal', 'blocks' => 0];

test('only root administrators reach the extension', function (): void {
    $node = shieldNode();
    Http::fake();

    $this->actingAs(User::factory()->create(['root_admin' => false]));
    $this->getJson(BASE.'/nodes')->assertForbidden();
    $this->getJson(BASE."/nodes/{$node->id}")->assertForbidden();
    $this->postJson(BASE."/nodes/{$node->id}/command", ['cmd' => 'status'])->assertForbidden();

    // An application API key is refused even with every permission.
    $key = ApiKey::factory()->create(['user_id' => rootAdmin()->id, 'key_type' => ApiKey::TYPE_APPLICATION, 'r_nodes' => 3, 'r_allocations' => 3]);
    $this->withHeader('Authorization', 'Bearer '.$key->identifier.decrypt($key->token))
        ->postJson(BASE."/nodes/{$node->id}/command", ['cmd' => 'status'])->assertForbidden();

    Http::assertNothingSent();
});

test('the overview lists nodes with live status and never the token', function () use ($status): void {
    $on = shieldNode();
    $down = shieldNode(['url' => 'https://down.test:8443']);
    $off = shieldNode(['enabled' => false]);
    Http::fake([
        'node.test:8443/*' => fn (Request $r) => Http::response(['ok' => true, 'data' => $r['cmd'] === 'status' ? $status : ['total_pps' => 1200, 'drop_pps' => 7]]),
        'down.test:8443/*' => fn () => throw new ConnectionException('cURL error 7: Failed to connect'),
    ]);
    $this->actingAs(rootAdmin());

    $res = $this->getJson(BASE.'/nodes')->assertOk();
    $byId = collect($res->json('data'))->keyBy('id');
    expect($byId[$on->id]['status']['state'])->toBe('normal')
        ->and($byId[$on->id]['stats']['total_pps'])->toBe(1200)
        ->and($byId[$on->id]['shield'])->toBe(['enabled' => true, 'url' => 'https://node.test:8443', 'has_token' => true, 'verify_tls' => true])
        ->and($byId[$down->id]['status'])->toBeNull()
        ->and($byId[$down->id]['error'])->toContain('Could not reach shield on the node')
        ->and($byId[$off->id]['shield']['enabled'])->toBeFalse()
        ->and($byId[$off->id]['error'])->toBeNull();
    expect($res->getContent())->not->toContain(TOKEN);
    // status and stats on the node that answers; the unreachable one fails before it is recorded
    Http::assertSentCount(2);
    Http::assertSent(fn (Request $r) => $r->url() === 'https://node.test:8443/v1/command' && $r['cmd'] === 'stats');

    // Settings only: the nodes are not asked.
    $calls = count(Http::recorded());
    $this->getJson(BASE.'/nodes?live=0')->assertOk()->assertJsonPath('data.0.status', null);
    expect(count(Http::recorded()))->toBe($calls);

    // The panel's own node resource masks the token too.
    $node = $this->getJson("/api/admin/nodes/{$on->id}")->assertOk();
    expect($node->json('attributes.extensions.shield.token'))->toBe('********')
        ->and($node->getContent())->not->toContain(TOKEN);
});

test('a command is sent to the node with its token and the answer passed through', function (): void {
    $node = shieldNode();
    Http::fake(['node.test:8443/v1/command' => Http::response(['ok' => true, 'data' => [['source' => '203.0.113.9', 'pps' => 900]]])]);
    $this->actingAs(rootAdmin());

    $this->postJson(BASE."/nodes/{$node->id}/command", ['cmd' => 'top', 'args' => ['20']])
        ->assertOk()
        ->assertExactJson(['ok' => true, 'data' => [['source' => '203.0.113.9', 'pps' => 900]], 'error' => null]);

    Http::assertSent(fn (Request $r) => $r->url() === 'https://node.test:8443/v1/command'
        && $r->method() === 'POST'
        && $r->hasHeader('Authorization', 'Bearer '.TOKEN)
        && $r->data() === ['cmd' => 'top', 'args' => ['20']]);
    expect(ActivityLog::query()->where('event', 'admin:shield.command')->exists())->toBeFalse(); // reads are not logged
});

test('commands that change a node are logged', function (): void {
    $node = shieldNode();
    Http::fake(['*' => Http::response(['ok' => true])]);
    $admin = rootAdmin();
    $this->actingAs($admin);

    $this->postJson(BASE."/nodes/{$node->id}/command", ['cmd' => 'block', 'args' => ['198.51.100.0/24', '3600']])->assertOk();
    $this->postJson(BASE."/nodes/{$node->id}/command", ['cmd' => 'mitigation', 'args' => ['set', 'high_risk']])->assertOk();
    $this->postJson(BASE."/nodes/{$node->id}/command", ['cmd' => 'mitigation'])->assertOk(); // read

    $logs = ActivityLog::query()->where('event', 'admin:shield.command')->orderBy('id')->get();
    expect($logs)->toHaveCount(2)
        ->and($logs[0]->actor_id)->toBe($admin->id)
        ->and($logs[0]->properties['command'])->toBe('block 198.51.100.0/24 3600')
        ->and($logs[1]->properties['command'])->toBe('mitigation set high_risk');
});

test('only known commands with plain arguments are forwarded', function (array $body): void {
    $node = shieldNode();
    Http::fake();
    $this->actingAs(rootAdmin());

    $this->postJson(BASE."/nodes/{$node->id}/command", $body)->assertUnprocessable();
    Http::assertNothingSent();
})->with([
    'off is not available remotely' => [['cmd' => 'off']],
    'unknown command' => [['cmd' => 'shutdown']],
    'shell characters' => [['cmd' => 'block', 'args' => ['1.2.3.4; reboot']]],
    'too many arguments' => [['cmd' => 'block', 'args' => ['a', 'b', 'c', 'd']]],
    'oversized argument' => [['cmd' => 'block', 'args' => [str_repeat('1', 65)]]],
]);

test('node failures become a 502 with a useful message', function (mixed $fake, string $message): void {
    $node = shieldNode();
    Http::fake(['*' => $fake]);
    $this->actingAs(rootAdmin());

    $this->postJson(BASE."/nodes/{$node->id}/command", ['cmd' => 'status'])
        ->assertStatus(502)
        ->assertJsonPath('errors.0.code', 'ShieldNodeUnavailable')
        ->assertJsonPath('errors.0.detail', fn (string $d) => str_contains($d, $message));
})->with([
    'wrong token' => [fn () => Http::response(['ok' => false, 'error' => 'bad token'], 401), 'rejected the token'],
    'panel not allowed' => [fn () => Http::response(['ok' => false, 'error' => 'address not allowed'], 403), 'remote_api.allow'],
    'not shield' => [fn () => Http::response('<html>nginx</html>', 200), 'not a shield response'],
    'unreachable' => [fn () => throw new ConnectionException('cURL error 28: timed out'), 'Could not reach shield'],
]);

test('a node without shield enabled is not contacted', function (): void {
    $node = shieldNode(['enabled' => false]);
    Http::fake();
    $this->actingAs(rootAdmin());

    $this->postJson(BASE."/nodes/{$node->id}/command", ['cmd' => 'status'])
        ->assertStatus(502)
        ->assertJsonPath('errors.0.detail', 'Shield is not enabled for this node.');
    Http::assertNothingSent();
});

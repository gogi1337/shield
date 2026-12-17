<?php

namespace Shield;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Pool;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Pterodactyl\Models\Node;
use Pterodactyl\Services\Extensions\ExtensionSettings;
use Throwable;

/**
 * Calls shield's remote API on a node: POST {url}/v1/command with the
 * node's token. The token is read here and nowhere else; it is never part
 * of a response to the browser.
 */
class NodeClient
{
    /** Commands that only read. */
    public const array READ = ['status', 'stats', 'traffic', 'top', 'blocks', 'allowlist', 'history', 'mitigation'];

    /** Commands that change the node; each is written to the activity log. */
    public const array WRITE = ['block', 'unblock', 'allow', 'unallow', 'reload', 'mitigation'];

    public function __construct(private readonly ExtensionSettings $settings, private readonly int $timeout) {}

    /** @return array{enabled: bool, url: ?string, has_token: bool, verify_tls: bool} */
    public function config(Node $node): array
    {
        $f = $this->settings->fields($node);

        return [
            'enabled' => (bool) $f->get('enabled', false),
            'url' => $f->get('url') ?: null,
            'has_token' => filled($f->get('token')),
            'verify_tls' => (bool) $f->get('verify_tls', true),
        ];
    }

    public static function isWrite(string $cmd, array $args): bool
    {
        // "mitigation" alone reads; with arguments it changes the state.
        return $cmd === 'mitigation' ? $args !== [] : in_array($cmd, self::WRITE, true);
    }

    /**
     * @return array{ok: bool, data: mixed, error: ?string}
     *
     * @throws NodeUnavailable
     */
    public function call(Node $node, string $cmd, array $args = []): array
    {
        [$request, $endpoint] = $this->request($node);
        try {
            $response = $request->post($endpoint, ['cmd' => $cmd, 'args' => array_map('strval', array_values($args))]);
        } catch (ConnectionException $e) {
            throw new NodeUnavailable($this->connectionError($e));
        }

        return $this->decode($response);
    }

    /**
     * Runs one command on many nodes at once. Each result is the call()
     * result, or ['unavailable' => message].
     *
     * @param  iterable<Node>  $nodes
     * @return array<int, array<string, mixed>> keyed by node id
     */
    public function callMany(iterable $nodes, string $cmd): array
    {
        $out = $requests = [];
        foreach ($nodes as $node) {
            try {
                $requests[$node->id] = $this->request($node);
            } catch (NodeUnavailable $e) {
                $out[$node->id] = ['unavailable' => $e->getMessage()];
            }
        }
        if ($requests === []) {
            return $out;
        }
        $responses = Http::pool(function (Pool $pool) use ($requests, $cmd) {
            $calls = [];
            foreach ($requests as $id => [$request, $endpoint]) {
                $calls[] = $pool->as((string) $id)
                    ->withOptions($request->getOptions())
                    ->post($endpoint, ['cmd' => $cmd, 'args' => []]);
            }

            return $calls;
        });
        foreach ($responses as $id => $response) {
            try {
                if ($response instanceof Throwable) {
                    throw $response instanceof ConnectionException
                        ? new NodeUnavailable($this->connectionError($response))
                        : new NodeUnavailable('Request failed: '.$response->getMessage());
                }
                $out[(int) $id] = $this->decode($response);
            } catch (NodeUnavailable $e) {
                $out[(int) $id] = ['unavailable' => $e->getMessage()];
            }
        }

        return $out;
    }

    /**
     * @return array{0: PendingRequest, 1: string} the request and the command URL
     *
     * @throws NodeUnavailable
     */
    private function request(Node $node): array
    {
        $f = $this->settings->fields($node);
        if (! $f->get('enabled')) {
            throw new NodeUnavailable('Shield is not enabled for this node.');
        }
        $url = $f->get('url');
        $token = $f->get('token');
        if (! $url || ! $token) {
            throw new NodeUnavailable('Set the shield URL and token in this node\'s settings.');
        }

        return [Http::withToken($token)
            ->acceptJson()
            ->asJson()
            ->timeout(max(1, $this->timeout))
            ->connectTimeout(min(3, max(1, $this->timeout)))
            ->withOptions(['verify' => (bool) $f->get('verify_tls', true), 'allow_redirects' => false]),
            rtrim($url, '/').'/v1/command'];
    }

    /** @throws NodeUnavailable */
    private function decode(Response $response): array
    {
        $body = $response->json();
        if (! is_array($body) || ! array_key_exists('ok', $body)) {
            throw new NodeUnavailable("The node answered HTTP {$response->status()}, not a shield response. Check the shield URL.");
        }
        if ($response->status() !== 200) {
            throw new NodeUnavailable(match ($response->status()) {
                401 => 'Shield on the node rejected the token. Check the token in this node\'s settings.',
                403 => 'Shield on the node refused the panel: '.($body['error'] ?? 'forbidden').'. Add the panel\'s address to remote_api.allow.',
                429 => 'Shield on the node is busy; try again.',
                default => "Shield answered HTTP {$response->status()}: ".($body['error'] ?? ''),
            });
        }

        return ['ok' => (bool) $body['ok'], 'data' => $body['data'] ?? null, 'error' => $body['error'] ?? null];
    }

    private function connectionError(ConnectionException $e): string
    {
        $msg = $e->getMessage();
        if (str_contains($msg, 'SSL') || str_contains($msg, 'certificate')) {
            return 'TLS error talking to shield on the node: '.$msg;
        }

        return 'Could not reach shield on the node: '.$msg;
    }
}

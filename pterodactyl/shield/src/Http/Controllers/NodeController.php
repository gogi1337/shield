<?php

namespace Shield\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Pterodactyl\Facades\Activity;
use Pterodactyl\Models\Node;
use Shield\NodeClient;
use Shield\NodeUnavailable;

class NodeController
{
    /**
     * Every node with its shield settings and, where enabled, live status.
     * ?live=0 skips the nodes: settings only (the nodes list column).
     */
    public function index(Request $request, NodeClient $client): JsonResponse
    {
        $nodes = Node::query()->orderBy('name')->get(['id', 'uuid', 'name', 'fqdn']);
        $live = $request->boolean('live', true);
        $enabled = $live ? $nodes->filter(fn (Node $n) => $client->config($n)['enabled']) : collect();
        $status = $client->callMany($enabled, 'status');
        $stats = $client->callMany($enabled->filter(fn (Node $n) => ($status[$n->id]['ok'] ?? false)), 'stats');

        return new JsonResponse(['data' => $nodes->map(fn (Node $n) => [
            'id' => $n->id,
            'name' => $n->name,
            'fqdn' => $n->fqdn,
            'shield' => $client->config($n),
            'status' => ($status[$n->id]['ok'] ?? false) ? $status[$n->id]['data'] : null,
            'stats' => ($stats[$n->id]['ok'] ?? false) ? $stats[$n->id]['data'] : null,
            'error' => $status[$n->id]['unavailable'] ?? $status[$n->id]['error'] ?? null,
        ])->values()]);
    }

    /** One node's shield settings (never the token). */
    public function show(Node $node, NodeClient $client): JsonResponse
    {
        return new JsonResponse(['id' => $node->id, 'name' => $node->name, 'shield' => $client->config($node)]);
    }

    /** Runs a shield command on the node, like `shield <cmd> <args>` there. */
    public function command(Request $request, Node $node, NodeClient $client): JsonResponse
    {
        $data = $request->validate([
            'cmd' => ['required', 'string', Rule::in(array_unique([...NodeClient::READ, ...NodeClient::WRITE]))],
            'args' => ['sometimes', 'array', 'max:3'],
            'args.*' => ['string', 'max:64', 'regex:/^[A-Za-z0-9.:\/_-]+$/'],
        ]);
        $cmd = $data['cmd'];
        $args = array_values($data['args'] ?? []);

        try {
            $result = $client->call($node, $cmd, $args);
        } catch (NodeUnavailable $e) {
            return new JsonResponse(['errors' => [[
                'code' => 'ShieldNodeUnavailable',
                'status' => '502',
                'detail' => $e->getMessage(),
            ]]], 502);
        }

        if (NodeClient::isWrite($cmd, $args)) {
            Activity::event('admin:shield.command')
                ->subject($node)
                ->property('command', trim($cmd.' '.implode(' ', $args)))
                ->property('ok', $result['ok'])
                ->log();
        }

        return new JsonResponse($result);
    }
}

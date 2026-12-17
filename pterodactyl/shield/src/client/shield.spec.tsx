import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { http, type ExtensionResourceContext, type ExtensionSetupContext } from '@pterodactyl/sdk';
import { createExtensionTestHost, type ExtensionTestHost } from '@pterodactyl/sdk/testing';
import extension from './index';
import NodeColumn from './NodeColumn';
import NodeForm from './NodeForm';
import Overview from './screens/Overview';
import NodeScreen from './screens/NodeScreen';
import { formatDuration, formatRate, stateLabel, stateTone } from './api';

// The test host cannot declare manifest screens, so PanelLink would not find
// "shield:node"; the panel resolves it to /panel/nodes/{id}/shield.
vi.mock('@pterodactyl/sdk', async (original) => ({
    ...(await original<typeof import('@pterodactyl/sdk')>()),
    PanelLink: ({ destination, children }: { destination: { screen: string; params: { id: string } }; children: React.ReactNode }) => (
        <a data-screen={destination.screen} data-id={destination.params.id}>
            {children}
        </a>
    ),
}));

let host: ExtensionTestHost | undefined;
afterEach(() => {
    cleanup();
    host?.dispose();
    host = undefined;
    vi.restoreAllMocks();
});

function renderIn(ui: React.ReactElement, resource?: ExtensionResourceContext) {
    host = createExtensionTestHost({ extensionId: 'shield', prefix: 'shd', resource });
    return render(ui, { wrapper: host.Wrapper });
}

const node = (id: number, shield: unknown = {}) =>
    ({ object: 'node', attributes: { id, uuid: 'u', name: `node-${id}`, fqdn: 'n.example.com', extensions: { shield } } }) as never;

const status = {
    version: '0.1.0',
    interface: 'eth0',
    mode: 'enforce',
    xdp_mode: 'native',
    fail_mode: 'open',
    state: 'MITIGATING', // as shield sends it
    state_forced: false,
    learning: false,
    uptime_seconds: 7200,
    syn_cookies: 'xdp, auto',
    syn_cookies_active: true,
    egress: 'tcx',
    blocks: 1,
    tracked_sources: 40,
    pterodactyl: { panel: 'https://panel', node_uuid: 'u', node_id: 3, node_name: 'node-3', ports: 12, last_sync: '2026-12-16T10:00:00Z', from_cache: false },
};

test('registers admin screens, the nodes column and the node form only', () => {
    const ctx = {
        meta: { id: 'shield' },
        config: {},
        slots: { register: vi.fn() },
        screens: { register: vi.fn() },
        columns: { register: vi.fn() },
        views: { override: vi.fn() },
        forms: { extend: vi.fn() },
    } satisfies ExtensionSetupContext;
    extension.setup(ctx);
    expect(ctx.screens.register.mock.calls.map((c) => c[0])).toEqual(['overview', 'node']);
    expect(ctx.columns.register).toHaveBeenCalledWith('admin.nodes', expect.objectContaining({ id: 'shield' }));
    expect(ctx.forms.extend).toHaveBeenCalledWith('admin.node', NodeForm);
    expect(ctx.slots.register).not.toHaveBeenCalled();
});

test('nodes column shows whether shield is on, from one settings-only request', async () => {
    const get = vi.spyOn(http, 'get').mockResolvedValue({
        data: { data: [{ id: 1, shield: { enabled: true } }, { id: 2, shield: { enabled: false } }] },
    });
    renderIn(
        <>
            <NodeColumn data={node(1)} />
            <NodeColumn data={node(2)} />
        </>,
    );
    expect(await screen.findByText('On')).toBeTruthy();
    expect(screen.getByText('Off')).toBeTruthy();
    expect(get).toHaveBeenCalledTimes(1);
    expect(get).toHaveBeenCalledWith('/api/admin/extensions/shield/nodes', { params: { live: 0 } });
});

test('node form shows URL and token once enabled', async () => {
    const values: Record<string, unknown> = { enabled: false };
    const field = (name: string) => ({
        id: `f-${name}`,
        name: `extensions.shield.${name}`,
        value: values[name] as never,
        setValue: (v: unknown) => (values[name] = v),
        error: name === 'url' ? 'The shield URL must be a valid URL.' : undefined,
    });
    const props = { form: 'admin.node' as const, mode: 'edit' as const, values, field: field as never };
    const { rerender } = renderIn(<NodeForm {...props} />);
    expect(screen.queryByLabelText('Shield URL')).toBeNull();
    fireEvent.click(await screen.findByRole('switch'));
    expect(values.enabled).toBe(true);
    rerender(<NodeForm {...props} />);
    expect(screen.getByLabelText('Shield URL')).toBeTruthy();
    expect((screen.getByLabelText('Shield token') as HTMLInputElement).type).toBe('password');
    expect(screen.getByText('The shield URL must be a valid URL.')).toBeTruthy();
});

test('overview lists nodes with state, traffic and problems', async () => {
    const get = vi.spyOn(http, 'get').mockResolvedValue({
        data: {
            data: [
                { id: 3, name: 'node-3', fqdn: 'a', shield: { enabled: true }, status, stats: { mode: 'enforce', reasons: [], total_pps: 125000, drop_pps: 90000 }, error: null },
                { id: 4, name: 'node-4', fqdn: 'b', shield: { enabled: true }, status: null, stats: null, error: 'Could not reach shield on the node: timeout' },
                { id: 5, name: 'node-5', fqdn: 'c', shield: { enabled: false }, status: null, stats: null, error: null },
            ],
        },
    });
    renderIn(<Overview />);
    expect(await screen.findByText('125 kpps')).toBeTruthy();
    expect(get).toHaveBeenCalledWith('/api/admin/extensions/shield/nodes');
    expect(screen.getByText('mitigating')).toBeTruthy();
    expect(screen.getByText('90.0 kpps')).toBeTruthy();
    expect(screen.getByText('12 ports')).toBeTruthy();
    expect(screen.getByText('Unreachable')).toBeTruthy();
    expect(screen.getByText('Could not reach shield on the node: timeout')).toBeTruthy();
    expect(screen.getByText('Not enabled')).toBeTruthy();
    const link = screen.getByText('node-3').closest('a')!;
    expect([link.dataset.screen, link.dataset.id]).toEqual(['node', '3']);
});

test('node screen shows live state and blocks a source', async () => {
    vi.spyOn(http, 'get').mockResolvedValue({ data: { id: 3, name: 'node-3', shield: { enabled: true, url: 'https://n:8443', has_token: true, verify_tls: true } } });
    const answers: Record<string, unknown> = {
        status,
        stats: { mode: 'enforce', reasons: [], total_pps: 2000, drop_pps: 0 },
        top: [{ source: '203.0.113.9', pps: 1500, packets: 9000, bytes: 1, drops: 0, last_seen_sec_ago: 0 }],
        blocks: [{ prefix: '198.51.100.0/24', expires: '2026-12-16T11:00:00Z', remaining_seconds: 3000 }],
    };
    const post = vi.spyOn(http, 'post').mockImplementation(async (_url: string, body: unknown) => {
        const { cmd } = body as { cmd: string };
        return { data: { ok: true, data: answers[cmd] ?? null } };
    });
    renderIn(<NodeScreen />, { kind: 'admin.node', resource: node(3) });

    expect(await screen.findByText('203.0.113.9')).toBeTruthy();
    expect(screen.getByText('198.51.100.0/24')).toBeTruthy();
    expect(screen.getByText('50m')).toBeTruthy();
    expect(screen.getByText('mitigating')).toBeTruthy();
    expect(post).toHaveBeenCalledWith('/api/admin/extensions/shield/nodes/3/command', { cmd: 'top', args: ['20'] });

    fireEvent.click(screen.getByText('Block 1h'));
    await waitFor(() =>
        expect(post).toHaveBeenCalledWith('/api/admin/extensions/shield/nodes/3/command', { cmd: 'block', args: ['203.0.113.9', '3600'] }),
    );
    fireEvent.click(screen.getByText('Unblock'));
    await waitFor(() =>
        expect(post).toHaveBeenCalledWith('/api/admin/extensions/shield/nodes/3/command', { cmd: 'unblock', args: ['198.51.100.0/24'] }),
    );
});

test('node screen explains a disabled or unreachable node', async () => {
    vi.spyOn(http, 'get').mockResolvedValue({ data: { id: 3, name: 'node-3', shield: { enabled: false, url: null, has_token: false, verify_tls: true } } });
    renderIn(<NodeScreen />, { kind: 'admin.node', resource: node(3) });
    expect(await screen.findByText('Shield is not enabled for this node')).toBeTruthy();
    cleanup();
    host?.dispose();

    vi.spyOn(http, 'get').mockResolvedValue({ data: { id: 3, name: 'node-3', shield: { enabled: true, url: 'https://n', has_token: true, verify_tls: true } } });
    vi.spyOn(http, 'post').mockRejectedValue(
        Object.assign(new Error('Request failed'), {
            isAxiosError: true,
            response: { status: 502, data: { errors: [{ code: 'ShieldNodeUnavailable', status: '502', detail: 'Shield on the node rejected the token.' }] } },
        }),
    );
    renderIn(<NodeScreen />, { kind: 'admin.node', resource: node(3) });
    expect(await screen.findByText('Shield on this node is unavailable')).toBeTruthy();
    expect(screen.getByText('Shield on the node rejected the token.')).toBeTruthy();
});

test('formatting', () => {
    expect(stateLabel('HIGH_RISK')).toBe('high risk');
    expect(stateTone('ELEVATED')).toBe('warning');
    expect(formatRate(950, 'pps')).toBe('950 pps');
    expect(formatRate(1_250_000, 'pps')).toBe('1.3 Mpps');
    expect(formatRate(8_000_000_000, 'bps')).toBe('8.0 Gbit/s');
    expect(formatRate(undefined, 'pps')).toBe('—');
    expect(formatDuration(90061)).toBe('1d 1h');
    expect(formatDuration(45)).toBe('45s');
});

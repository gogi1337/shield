import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
    Alert,
    Badge,
    Button,
    Input,
    Label,
    Select,
    Spinner,
    Stat,
    Table,
    TitledGreyBox,
    httpErrorToHuman,
    toast,
    useCurrentResource,
    type TableColumn,
} from '@pterodactyl/sdk';
import {
    STATES,
    command,
    formatDuration,
    formatRate,
    getNode,
    stateLabel,
    stateTone,
    type Block,
    type Source,
    type Stats,
    type Status,
} from '../api';

const DURATIONS = [
    { value: '600', label: '10 minutes' },
    { value: '3600', label: '1 hour' },
    { value: '86400', label: '24 hours' },
    { value: '604800', label: '7 days' },
    { value: '0', label: 'Until removed' },
];

function errorText(e: unknown): string {
    return e instanceof Error && !('isAxiosError' in e) ? e.message : httpErrorToHuman(e);
}

export default function NodeScreen() {
    const resource = useCurrentResource();
    const nodeId = resource?.kind === 'admin.node' ? resource.resource.attributes.id : 0;
    const qc = useQueryClient();
    const key = (k: string) => ['shield', 'node', nodeId, k];

    const node = useQuery({ queryKey: key('config'), queryFn: () => getNode(nodeId), enabled: nodeId > 0 });
    const live = node.data?.shield.enabled === true;
    const usePoll = (k: string, cmd: string, args: string[] = [], every = 5_000) =>
        useQuery({
            queryKey: key(k),
            queryFn: () => command(nodeId, cmd, args),
            enabled: live,
            refetchInterval: every,
            retry: false,
        });
    const status = usePoll('status', 'status');
    const stats = usePoll('stats', 'stats');
    const top = usePoll('top', 'top', ['20']);
    const blocks = usePoll('blocks', 'blocks', [], 10_000);

    const run = useMutation({
        mutationFn: ({ cmd, args }: { cmd: string; args: string[]; done: string }) => command(nodeId, cmd, args),
        onSuccess: (_, v) => {
            toast.success(v.done);
            if (v.cmd === 'block') setPrefix('');
            qc.invalidateQueries({ queryKey: ['shield', 'node', nodeId] });
        },
        onError: (e) => toast.error(errorText(e)),
    });

    const [prefix, setPrefix] = useState('');
    const [duration, setDuration] = useState('3600');
    const [state, setState] = useState<string>('auto');

    if (node.isLoading) return <Spinner centered />;
    if (node.error) return <Alert type='danger'>{httpErrorToHuman(node.error)}</Alert>;
    if (!live)
        return (
            <Alert type='info' title='Shield is not enabled for this node'>
                Turn it on in this node&apos;s Settings tab with the shield URL and token from the node (remote_api
                in /etc/shield/config.yaml).
            </Alert>
        );
    if (status.error) return <Alert type='danger' title='Shield on this node is unavailable'>{errorText(status.error)}</Alert>;
    if (!status.data) return <Spinner centered />;

    const s = status.data as Status;
    const st = stats.data as Stats | undefined;
    const p = s.pterodactyl;
    const block = (pfx: string, secs: string) =>
        run.mutate({ cmd: 'block', args: secs === '0' ? [pfx] : [pfx, secs], done: `Blocked ${pfx}` });

    const sourceCols: TableColumn<Source>[] = [
        { id: 'src', label: 'Source', cell: (r) => <code>{r.source}</code> },
        { id: 'pps', label: 'Rate', sortValue: (r) => r.pps, cell: (r) => formatRate(r.pps, 'pps') },
        { id: 'pk', label: 'Packets', sortValue: (r) => r.packets, cell: (r) => r.packets.toLocaleString() },
        { id: 'dr', label: 'Dropped', sortValue: (r) => r.drops, cell: (r) => r.drops.toLocaleString() },
        {
            id: 'act',
            label: '',
            cell: (r) => (
                <Button size='xsmall' color='red' disabled={run.isPending} onClick={() => block(r.source, '3600')}>
                    Block 1h
                </Button>
            ),
        },
    ];
    const blockCols: TableColumn<Block>[] = [
        { id: 'p', label: 'Prefix', cell: (b) => <code>{b.prefix}</code> },
        {
            id: 'left',
            label: 'Expires in',
            sortValue: (b) => b.remaining_seconds,
            cell: (b) => (b.expires ? formatDuration(b.remaining_seconds) : 'Never'),
        },
        {
            id: 'act',
            label: '',
            cell: (b) => (
                <Button
                    size='xsmall'
                    color='grey'
                    disabled={run.isPending}
                    onClick={() => run.mutate({ cmd: 'unblock', args: [b.prefix], done: `Unblocked ${b.prefix}` })}
                >
                    Unblock
                </Button>
            ),
        },
    ];

    return (
        <div className='shd:grid shd:gap-4'>
            {s.mode === 'monitor' && (
                <Alert type='warning' title='Monitor mode'>
                    Shield counts what it would drop but drops nothing. Set mode: enforce on the node to protect it.
                </Alert>
            )}
            {(s.warnings ?? []).map((w) => (
                <Alert key={w} type='warning'>
                    {w}
                </Alert>
            ))}
            <div className='shd:grid shd:gap-4 shd:sm:grid-cols-2 shd:lg:grid-cols-4'>
                <Stat
                    label='State'
                    value={
                        <Badge tone={stateTone(s.state)}>
                            {stateLabel(s.state)}
                            {s.state_forced ? ' (forced)' : s.learning ? ' (learning)' : ''}
                        </Badge>
                    }
                />
                <Stat label='Traffic in' value={formatRate(st?.total_pps, 'pps')} />
                <Stat
                    label={s.mode === 'enforce' ? 'Dropping' : 'Would drop'}
                    value={formatRate(st?.drop_pps, 'pps')}
                    tone={(st?.drop_pps ?? 0) > 0 ? 'warning' : undefined}
                />
                <Stat label='Blocked prefixes' value={s.blocks} />
            </div>

            <TitledGreyBox title='Mitigation'>
                <div className='shd:flex shd:flex-wrap shd:items-end shd:gap-3'>
                    <div className='shd:min-w-48'>
                        <Label htmlFor='shd-state'>Level</Label>
                        <Select
                            id='shd-state'
                            value={state}
                            onChange={(v) => setState(String(v))}
                            options={[
                                { value: 'auto', label: 'Automatic' },
                                ...STATES.map((x) => ({ value: x, label: `Force ${stateLabel(x)}` })),
                            ]}
                        />
                    </div>
                    <Button
                        isLoading={run.isPending}
                        onClick={() =>
                            run.mutate(
                                state === 'auto'
                                    ? { cmd: 'mitigation', args: ['auto'], done: 'Mitigation back to automatic' }
                                    : { cmd: 'mitigation', args: ['set', state], done: `Mitigation forced to ${stateLabel(state)}` },
                            )
                        }
                    >
                        Apply
                    </Button>
                    <p className='shd:text-sm shd:text-muted-foreground'>
                        SYN cookies: {s.syn_cookies}
                        {s.syn_cookies_active ? ' (active now)' : ''}
                    </p>
                </div>
            </TitledGreyBox>

            <TitledGreyBox title='Block an address or range'>
                <form
                    className='shd:flex shd:flex-wrap shd:items-end shd:gap-3'
                    onSubmit={(e) => {
                        e.preventDefault();
                        if (prefix.trim()) block(prefix.trim(), duration);
                    }}
                >
                    <div className='shd:min-w-64'>
                        <Label htmlFor='shd-prefix'>Address or CIDR</Label>
                        <Input id='shd-prefix' value={prefix} onChange={(e) => setPrefix(e.target.value)} placeholder='203.0.113.7 or 198.51.100.0/24' />
                    </div>
                    <div className='shd:min-w-40'>
                        <Label htmlFor='shd-duration'>For</Label>
                        <Select id='shd-duration' value={duration} onChange={(v) => setDuration(String(v))} options={DURATIONS} />
                    </div>
                    <Button type='submit' color='red' isLoading={run.isPending} disabled={!prefix.trim()}>
                        Block
                    </Button>
                </form>
            </TitledGreyBox>

            <TitledGreyBox title='Top sources (last second)'>
                <Table
                    rows={(top.data as Source[] | undefined) ?? []}
                    columns={sourceCols}
                    keyOf={(r) => r.source}
                    isFetching={top.isFetching}
                    emptyState='No traffic right now.'
                />
            </TitledGreyBox>

            <TitledGreyBox title='Blocked'>
                <Table
                    rows={(blocks.data as Block[] | undefined) ?? []}
                    columns={blockCols}
                    keyOf={(b) => b.prefix}
                    isFetching={blocks.isFetching}
                    emptyState='Nothing is blocked.'
                />
            </TitledGreyBox>

            <TitledGreyBox title='Node'>
                <dl className='shd:grid shd:grid-cols-[max-content_1fr] shd:gap-x-6 shd:gap-y-1 shd:text-sm'>
                    <dt>Version</dt>
                    <dd>{s.version}</dd>
                    <dt>Interface</dt>
                    <dd>
                        {s.interface} (XDP {s.xdp_mode})
                    </dd>
                    <dt>If shield stops</dt>
                    <dd>{s.fail_mode === 'open' ? 'traffic passes unfiltered' : 'last rules stay in place'}</dd>
                    <dt>Uptime</dt>
                    <dd>{formatDuration(s.uptime_seconds)}</dd>
                    {p && (
                        <>
                            <dt>Allocation ports</dt>
                            <dd>
                                {p.ports}
                                {p.from_cache ? ' (saved set, waiting for the first sync)' : ''}
                            </dd>
                            <dt>Last sync</dt>
                            <dd>
                                {p.last_sync ? new Date(p.last_sync).toLocaleString() : 'never'}
                                {p.last_error && <span className='shd:block shd:text-destructive'>{p.last_error}</span>}
                            </dd>
                        </>
                    )}
                </dl>
            </TitledGreyBox>
        </div>
    );
}

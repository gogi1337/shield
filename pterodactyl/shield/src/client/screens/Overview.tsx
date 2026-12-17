import { useQuery } from '@tanstack/react-query';
import {
    Alert,
    Badge,
    Empty,
    EmptyDescription,
    EmptyHeader,
    EmptyTitle,
    PageContentBlock,
    PanelLink,
    Table,
    httpErrorToHuman,
    type TableColumn,
} from '@pterodactyl/sdk';
import { formatRate, listNodes, stateLabel, stateTone, type OverviewNode } from '../api';

function ShieldState({ node }: { node: OverviewNode }) {
    if (!node.shield.enabled) return <span className='shd:text-muted-foreground'>Not enabled</span>;
    if (!node.status)
        return (
            <Badge tone='danger' size='sm' title={node.error ?? undefined}>
                Unreachable
            </Badge>
        );
    return (
        <Badge tone={stateTone(node.status.state)} size='sm'>
            {stateLabel(node.status.state)}
            {node.status.state_forced ? ' (forced)' : ''}
        </Badge>
    );
}

const columns: TableColumn<OverviewNode>[] = [
    {
        id: 'node',
        label: 'Node',
        sortValue: (n) => n.name,
        cell: (n) => (
            <PanelLink destination={{ extension: 'shield', screen: 'node', params: { id: String(n.id) } }}>
                <span className='shd:font-medium'>{n.name}</span>
                <span className='shd:block shd:text-xs shd:text-muted-foreground'>{n.fqdn}</span>
            </PanelLink>
        ),
    },
    { id: 'state', label: 'State', cell: (n) => <ShieldState node={n} /> },
    {
        id: 'mode',
        label: 'Mode',
        cell: (n) => (n.status ? (n.status.mode === 'enforce' ? 'Enforcing' : 'Monitor only') : '—'),
    },
    {
        id: 'traffic',
        label: 'Traffic in',
        sortValue: (n) => n.stats?.total_pps ?? -1,
        cell: (n) => formatRate(n.stats?.total_pps, 'pps'),
    },
    {
        id: 'drops',
        label: 'Dropping',
        sortValue: (n) => n.stats?.drop_pps ?? -1,
        cell: (n) => formatRate(n.stats?.drop_pps, 'pps'),
    },
    { id: 'blocks', label: 'Blocks', cell: (n) => (n.status ? n.status.blocks : '—') },
    {
        id: 'sync',
        label: 'Allocations',
        cell: (n) => {
            const p = n.status?.pterodactyl;
            if (!p) return '—';
            return p.last_error ? (
                <Badge tone='warning' size='sm' title={p.last_error}>
                    {p.ports} ports, sync failing
                </Badge>
            ) : (
                `${p.ports} ports`
            );
        },
    },
];

export default function Overview() {
    const { data, error, isFetching } = useQuery({
        queryKey: ['shield', 'nodes'],
        queryFn: listNodes,
        refetchInterval: 10_000,
    });
    const problems = (data ?? []).filter((n) => n.shield.enabled && !n.status);

    return (
        <PageContentBlock title='Shield'>
            <div className='shd:grid shd:gap-4'>
                <p className='shd:text-muted-foreground'>
                    DDoS protection on your Wings nodes. Open a node to see its traffic, block addresses or change
                    the mitigation level. Enable shield for a node in its settings.
                </p>
                {error && <Alert type='danger'>{httpErrorToHuman(error)}</Alert>}
                {problems.map((n) => (
                    <Alert key={n.id} type='warning' title={n.name}>
                        {n.error}
                    </Alert>
                ))}
                <Table
                    rows={data ?? []}
                    columns={columns}
                    keyOf={(n) => String(n.id)}
                    isFetching={isFetching}
                    emptyState={
                        <Empty>
                            <EmptyHeader>
                                <EmptyTitle>No nodes</EmptyTitle>
                                <EmptyDescription>Create a node first, then enable shield in its settings.</EmptyDescription>
                            </EmptyHeader>
                        </Empty>
                    }
                />
            </div>
        </PageContentBlock>
    );
}

import { useQuery } from '@tanstack/react-query';
import { Badge, type ExtensionTableRows } from '@pterodactyl/sdk';
import { listNodeSettings } from './api';

// The panel's node list carries no extension fields (only single nodes do),
// so every row reads one shared, cached query of the extension's own.
export default function NodeColumn({ data }: { data: ExtensionTableRows['admin.nodes'] }) {
    const { data: nodes } = useQuery({ queryKey: ['shield', 'node-settings'], queryFn: listNodeSettings, staleTime: 30_000 });
    const enabled = nodes?.find((n) => n.id === data.attributes.id)?.shield.enabled;
    if (enabled === undefined) return <span className='shd:text-muted-foreground'>…</span>;
    return enabled ? (
        <Badge tone='success' size='sm'>
            On
        </Badge>
    ) : (
        <span className='shd:text-muted-foreground'>Off</span>
    );
}

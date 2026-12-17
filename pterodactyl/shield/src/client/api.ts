import { http } from '@pterodactyl/sdk';

// Admin-only endpoints of this extension (routes/admin.php).
const base = '/api/admin/extensions/shield';

export interface ShieldConfig {
    enabled: boolean;
    url: string | null;
    has_token: boolean;
    verify_tls: boolean;
}

export interface Ptero {
    panel: string;
    node_uuid: string;
    node_id?: number;
    node_name?: string;
    ports: number;
    last_sync?: string;
    last_error?: string;
    from_cache: boolean;
}

export interface Status {
    version: string;
    interface: string;
    mode: 'monitor' | 'enforce';
    xdp_mode: string;
    fail_mode: string;
    state: string;
    state_forced: boolean;
    learning: boolean;
    uptime_seconds: number;
    syn_cookies: string;
    syn_cookies_active: boolean;
    egress: string;
    blocks: number;
    tracked_sources: number;
    warnings?: string[];
    remote_api?: string;
    pterodactyl?: Ptero;
}

export interface Counter {
    name: string;
    packets: number;
    bytes: number;
    pps: number;
    bps: number;
}

export interface Stats {
    mode: string;
    reasons: Counter[];
    total_pps: number;
    drop_pps: number;
}

export interface Traffic {
    in: Counter[];
    out?: Counter[];
    egress_available: boolean;
    ports: (Counter & { proto: string; port: number })[] | null;
}

export interface Source {
    source: string;
    pps: number;
    packets: number;
    bytes: number;
    drops: number;
    last_seen_sec_ago: number;
}

export interface Block {
    prefix: string;
    expires: string;
    remaining_seconds: number;
}

export interface OverviewNode {
    id: number;
    name: string;
    fqdn: string;
    shield: ShieldConfig;
    status: Status | null;
    stats: Stats | null;
    error: string | null;
}

export const STATES = ['normal', 'elevated', 'mitigating', 'high_risk'] as const;

export async function listNodes(): Promise<OverviewNode[]> {
    const { data } = await http.get(`${base}/nodes`);
    return data.data;
}

/** Shield settings of every node, without asking the nodes. */
export async function listNodeSettings(): Promise<OverviewNode[]> {
    const { data } = await http.get(`${base}/nodes`, { params: { live: 0 } });
    return data.data;
}

export async function getNode(id: number): Promise<{ id: number; name: string; shield: ShieldConfig }> {
    const { data } = await http.get(`${base}/nodes/${id}`);
    return data;
}

/** Runs a shield command on a node. Throws with shield's own message when it fails. */
export async function command<T = unknown>(node: number, cmd: string, args: string[] = []): Promise<T> {
    const { data } = await http.post(`${base}/nodes/${node}/command`, { cmd, args });
    if (!data.ok) {
        throw new Error(data.error || `${cmd} failed`);
    }
    return data.data as T;
}

export function formatRate(n: number | undefined, unit: 'pps' | 'bps'): string {
    if (n === undefined || !Number.isFinite(n)) return '—';
    const scale = unit === 'bps' ? ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s', 'Tbit/s'] : ['pps', 'kpps', 'Mpps', 'Gpps'];
    let i = 0;
    while (n >= 1000 && i < scale.length - 1) {
        n /= 1000;
        i++;
    }
    return `${n >= 100 || i === 0 ? Math.round(n) : n.toFixed(1)} ${scale[i]}`;
}

export function formatDuration(seconds: number): string {
    if (seconds <= 0) return '—';
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    if (d) return `${d}d ${h}h`;
    if (h) return `${h}h ${m}m`;
    return m ? `${m}m` : `${Math.floor(seconds)}s`;
}

// shield names states in upper case (NORMAL, HIGH_RISK); compare case-insensitively.
export function stateTone(state: string | undefined): 'neutral' | 'success' | 'warning' | 'danger' | 'info' {
    switch (state?.toLowerCase()) {
        case 'normal':
            return 'success';
        case 'elevated':
            return 'warning';
        case 'mitigating':
        case 'high_risk':
            return 'danger';
        default:
            return 'neutral';
    }
}

export function stateLabel(state: string | undefined): string {
    return state ? state.toLowerCase().replace('_', ' ') : 'unknown';
}

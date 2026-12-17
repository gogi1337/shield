import { Input, Label, Switch, type FormExtensionProps } from '@pterodactyl/sdk';

type Values = {
    enabled: boolean;
    url: string | null;
    token: string | null;
    verify_tls: boolean;
};

function Error({ message }: { message?: string }) {
    return message ? <p className='shd:mt-1 shd:text-sm shd:text-destructive'>{message}</p> : null;
}

/** Shield settings on the node create and edit forms; the panel saves them with the node. */
export default function NodeForm({ field }: FormExtensionProps<Values, 'admin.node'>) {
    const enabled = field('enabled');
    const url = field('url');
    const token = field('token');
    const verify = field('verify_tls');

    return (
        <div className='shd:grid shd:gap-4'>
            <Switch
                id={enabled.id}
                checked={enabled.value === true}
                onChange={(v) => enabled.setValue(v)}
                label='Shield'
                description='Control shield (DDoS protection) on this node from the panel. Needs remote_api enabled in /etc/shield/config.yaml on the node.'
            />
            {enabled.value === true && (
                <>
                    <div>
                        <Label htmlFor={url.id}>Shield URL</Label>
                        <Input
                            id={url.id}
                            value={url.value ?? ''}
                            onChange={(e) => url.setValue(e.target.value)}
                            placeholder='https://node1.example.com:8443'
                            $hasError={!!url.error}
                        />
                        <Error message={url.error} />
                    </div>
                    <div>
                        <Label htmlFor={token.id}>Shield token</Label>
                        <Input
                            id={token.id}
                            type='password'
                            autoComplete='off'
                            value={token.value ?? ''}
                            onChange={(e) => token.setValue(e.target.value)}
                            placeholder='Contents of /etc/shield/remote-api.token'
                            $hasError={!!token.error}
                        />
                        <Error message={token.error} />
                        <p className='shd:mt-1 shd:text-sm shd:text-muted-foreground'>
                            Stored encrypted and never shown again. Leave as is to keep the saved token.
                        </p>
                    </div>
                    <Switch
                        id={verify.id}
                        checked={verify.value !== false}
                        onChange={(v) => verify.setValue(v)}
                        label='Verify TLS certificate'
                        description='Turn off only for a self-signed certificate on a trusted network.'
                    />
                </>
            )}
        </div>
    );
}

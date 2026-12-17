<?php

namespace Shield\Fields;

use Illuminate\Container\Attributes\CurrentUser;
use Pterodactyl\Extensions\Fields;
use Pterodactyl\Models\User;

/**
 * Shield settings on the node create/edit form. Stored by the panel (no
 * values()/save()); read with settings()->fields($node).
 */
class NodeFields extends Fields
{
    public function rules(): array
    {
        return [
            'enabled' => ['sometimes', 'boolean'],
            'url' => ['nullable', 'required_if_accepted:enabled', 'url:https,http', 'max:255'],
            'token' => ['nullable', 'string', 'min:32', 'max:256'],
            'verify_tls' => ['sometimes', 'boolean'],
        ];
    }

    public function secrets(): array
    {
        return ['token'];
    }

    public function authorize(#[CurrentUser] ?User $admin): bool
    {
        return (bool) $admin?->root_admin;
    }

    public function attributes(): array
    {
        return [
            'enabled' => 'shield enabled',
            'url' => 'shield URL',
            'token' => 'shield token',
            'verify_tls' => 'verify TLS',
        ];
    }
}

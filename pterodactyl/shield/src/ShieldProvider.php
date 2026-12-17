<?php

namespace Shield;

use Pterodactyl\Extensions\ExtensionProvider;
use Pterodactyl\Models\Node;
use Pterodactyl\Services\Extensions\ExtensionSettingDefinition;
use Pterodactyl\Services\Extensions\ExtensionSettingsDefinition;
use Pterodactyl\Services\Extensions\ExtensionSettingsRegistry;
use Shield\Fields\NodeFields;

/**
 * Admin-only: the extension has routes/admin.php alone (served at
 * /api/admin/extensions/shield to root administrators) and admin screens
 * alone. No client, server or application API surface.
 */
class ShieldProvider extends ExtensionProvider
{
    public function register(): void
    {
        $this->app->bind(NodeClient::class, fn () => new NodeClient(
            $this->settings(),
            (int) $this->app->make(ExtensionSettingsRegistry::class)->get($this->id())->get('timeout'),
        ));
    }

    public function boot(): void
    {
        $this->registerApiRoutes();

        // Per node: shield's remote API URL and token. The token is a secret:
        // encrypted at rest and never sent to the browser.
        $this->registerFields(Node::class, NodeFields::class);

        $this->registerSettings(new ExtensionSettingsDefinition($this->settings(), [
            ExtensionSettingDefinition::make('timeout', 'timeout', 5, ['required', 'integer', 'min:1', 'max:30'])
                ->label('Node timeout (seconds)')
                ->help('How long the panel waits for shield on a node before reporting it unreachable.')
                ->field('number'),
        ]));
    }
}

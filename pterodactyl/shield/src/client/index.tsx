import './styles.css';
import { definePterodactylExtension } from '@pterodactyl/sdk';
import NodeColumn from './NodeColumn';
import NodeForm from './NodeForm';

// Admin-only: two admin screens (the Shield page and a tab on each node),
// a column on the nodes list and fields on the node form.
export default definePterodactylExtension({
    setup({ screens, columns, forms }) {
        screens.register('overview', () => import('./screens/Overview'));
        screens.register('node', () => import('./screens/NodeScreen'));
        columns.register('admin.nodes', { id: 'shield', label: 'Shield', component: NodeColumn });
        forms.extend('admin.node', NodeForm);
    },
});

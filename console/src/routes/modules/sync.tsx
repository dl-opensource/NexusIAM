import { lazy } from 'react';
import { CloudSyncOutlined, DatabaseOutlined, SyncOutlined } from '@ant-design/icons';
import type { AppRoute } from '../types';

const IdentitySourcesPage = lazy(() => import('@/pages/sync/IdentitySourcesPage'));
const SyncJobsPage = lazy(() => import('@/pages/sync/SyncJobsPage'));

const routes: AppRoute[] = [
  {
    path: '/sync/identity-sources',
    title: '身份源',
    group: '身份同步',
    groupOrder: 30,
    groupIcon: <SyncOutlined />,
    order: 1,
    icon: <DatabaseOutlined />,
    permission: 'idsource:read',
    element: <IdentitySourcesPage />,
  },
  {
    path: '/sync/jobs',
    title: '同步任务',
    group: '身份同步',
    groupOrder: 30,
    groupIcon: <SyncOutlined />,
    order: 2,
    icon: <CloudSyncOutlined />,
    permission: 'sync:read',
    element: <SyncJobsPage />,
  },
];

export default routes;

import { lazy } from 'react';
import { DashboardOutlined } from '@ant-design/icons';
import type { AppRoute } from '../types';

const DashboardPage = lazy(() => import('@/pages/DashboardPage'));

/** 顶层菜单项：不属于任何分组，排在侧边栏最前。 */
const routes: AppRoute[] = [
  {
    path: '/dashboard',
    title: '概览',
    order: 1,
    icon: <DashboardOutlined />,
    element: <DashboardPage />,
  },
];

export default routes;

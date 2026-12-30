import { lazy } from 'react';
import { FileSearchOutlined } from '@ant-design/icons';
import type { AppRoute } from '../types';

const AuditPage = lazy(() => import('@/pages/audit/AuditPage'));

/**
 * 审计与告警分组。
 *
 * 告警相关页面本期不做，因此这一组目前只有审计日志一条，groupOrder 仍按规划占住 90 的位置，
 * 后续新增告警页面时直接沿用同一个 group 名即可归入本组。
 */
const routes: AppRoute[] = [
  {
    path: '/audit/logs',
    title: '审计日志',
    group: '审计与告警',
    groupOrder: 90,
    groupIcon: <FileSearchOutlined />,
    order: 1,
    icon: <FileSearchOutlined />,
    permission: 'audit:read',
    element: <AuditPage />,
  },
];

export default routes;

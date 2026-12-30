import { lazy } from 'react';
import {
  CloudServerOutlined,
  KeyOutlined,
  ProfileOutlined,
  RobotOutlined,
  UserSwitchOutlined,
} from '@ant-design/icons';
import type { AppRoute } from '../types';

const ServiceAccountsPage = lazy(() => import('@/pages/nhi/ServiceAccountsPage'));
const ApiKeysPage = lazy(() => import('@/pages/nhi/ApiKeysPage'));
const AgentsPage = lazy(() => import('@/pages/nhi/AgentsPage'));
const DelegationsPage = lazy(() => import('@/pages/nhi/DelegationsPage'));
const AgentCallLogsPage = lazy(() => import('@/pages/nhi/AgentCallLogsPage'));

/**
 * 非人类身份（NHI）分组。
 *
 * 权限码一律与后端一致： controller 上的 requirePermission：服务账号 / API 密钥 / Agent 各自独立，
 * 调用日志读的是 agent-call-logs 但后端要求的是 agent:read（没有单独的 call-log 权限点），
 * 委派只有 read / grant / revoke 三个动作，没有 write 与 delete。
 */
const routes: AppRoute[] = [
  {
    path: '/nhi/service-accounts',
    title: '服务账号',
    group: '非人类身份',
    groupOrder: 70,
    groupIcon: <RobotOutlined />,
    order: 1,
    icon: <CloudServerOutlined />,
    permission: 'service-account:read',
    element: <ServiceAccountsPage />,
  },
  {
    path: '/nhi/api-keys',
    title: 'API 密钥',
    group: '非人类身份',
    groupOrder: 70,
    groupIcon: <RobotOutlined />,
    order: 2,
    icon: <KeyOutlined />,
    permission: 'api-key:read',
    element: <ApiKeysPage />,
  },
  {
    path: '/nhi/agents',
    title: 'Agent 身份',
    group: '非人类身份',
    groupOrder: 70,
    groupIcon: <RobotOutlined />,
    order: 3,
    icon: <RobotOutlined />,
    permission: 'agent:read',
    element: <AgentsPage />,
  },
  {
    path: '/nhi/delegations',
    title: '权限委派',
    group: '非人类身份',
    groupOrder: 70,
    groupIcon: <RobotOutlined />,
    order: 4,
    icon: <UserSwitchOutlined />,
    // 刻意不挂 permission：这一页现在是双视角的。管理视角（全量检索 + 授予 + 批量撤销）
    // 仍按 delegation:read 在页面内决定页签是否渲染；自助视角「我授予的」走
    // GET /api/v1/delegations/mine，ApiAccessRules 里登记的是 any(...) —— 只要登录就能用。
    // 菜单若按 delegation:read 过滤，会使已借出权限的普通用户无法看到该页，
    // 而他们正是自助视角要服务的人；页面自己会按权限挑首个页签，管理视角不会因此被看见。
    element: <DelegationsPage />,
  },
  {
    path: '/nhi/call-logs',
    title: '调用日志',
    group: '非人类身份',
    groupOrder: 70,
    groupIcon: <RobotOutlined />,
    order: 5,
    icon: <ProfileOutlined />,
    permission: 'agent:read',
    element: <AgentCallLogsPage />,
  },
];

export default routes;

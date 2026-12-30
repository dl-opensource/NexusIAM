import { lazy } from 'react';
import {
  AppstoreOutlined,
  AuditOutlined,
  KeyOutlined,
  SafetyCertificateOutlined,
  SafetyOutlined,
  TeamOutlined,
  UserSwitchOutlined,
} from '@ant-design/icons';
import type { AppRoute } from '../types';

const RolesPage = lazy(() => import('@/pages/authz/RolesPage'));
const PermissionsPage = lazy(() => import('@/pages/authz/PermissionsPage'));
const PoliciesPage = lazy(() => import('@/pages/authz/PoliciesPage'));
const AppGrantsPage = lazy(() => import('@/pages/authz/AppGrantsPage'));
const SubjectRolesPage = lazy(() => import('@/pages/authz/SubjectRolesPage'));
const AuthzDecisionsPage = lazy(() => import('@/pages/authz/AuthzDecisionsPage'));

/**
 * 授权与策略分组：从「谁能做什么」的定义（角色、权限点、策略）到「实际授了什么」（应用授权、主体角色），
 * 最后是「刚才那次判定为什么是这个结果」（决策日志），按运维排查的自然顺序排列。
 *
 * 主体角色复用 role:read 而不是 authz:read —— 后端 ApiAccessRules 把 /api/v1/subject-roles 归到 role 模块；
 * 决策日志的 GET /api/v1/authz/decisions 归到 authz 模块，所以是 authz:read。
 */
const routes: AppRoute[] = [
  {
    path: '/authz/roles',
    title: '角色',
    group: '授权与策略',
    groupOrder: 50,
    groupIcon: <SafetyOutlined />,
    order: 1,
    icon: <TeamOutlined />,
    permission: 'role:read',
    element: <RolesPage />,
  },
  {
    path: '/authz/permissions',
    title: '权限点',
    group: '授权与策略',
    groupOrder: 50,
    groupIcon: <SafetyOutlined />,
    order: 2,
    icon: <KeyOutlined />,
    permission: 'permission:read',
    element: <PermissionsPage />,
  },
  {
    path: '/authz/policies',
    title: '授权策略',
    group: '授权与策略',
    groupOrder: 50,
    groupIcon: <SafetyOutlined />,
    order: 3,
    icon: <SafetyCertificateOutlined />,
    permission: 'policy:read',
    element: <PoliciesPage />,
  },
  {
    path: '/authz/app-grants',
    title: '应用授权',
    group: '授权与策略',
    groupOrder: 50,
    groupIcon: <SafetyOutlined />,
    order: 4,
    icon: <AppstoreOutlined />,
    permission: 'app:read',
    element: <AppGrantsPage />,
  },
  {
    path: '/authz/subject-roles',
    title: '主体角色',
    group: '授权与策略',
    groupOrder: 50,
    groupIcon: <SafetyOutlined />,
    order: 5,
    icon: <UserSwitchOutlined />,
    permission: 'role:read',
    element: <SubjectRolesPage />,
  },
  {
    path: '/authz/decisions',
    title: '决策日志',
    group: '授权与策略',
    groupOrder: 50,
    groupIcon: <SafetyOutlined />,
    order: 6,
    icon: <AuditOutlined />,
    permission: 'authz:read',
    element: <AuthzDecisionsPage />,
  },
];

export default routes;

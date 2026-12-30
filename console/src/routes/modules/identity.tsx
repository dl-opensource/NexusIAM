import { lazy } from 'react';
import {
  ApartmentOutlined,
  ContactsOutlined,
  KeyOutlined,
  MailOutlined,
  TagsOutlined,
  TeamOutlined,
  UserOutlined,
} from '@ant-design/icons';
import type { AppRoute } from '../types';

const OrgsPage = lazy(() => import('@/pages/identity/OrgsPage'));
const UsersPage = lazy(() => import('@/pages/identity/UsersPage'));
const GroupsPage = lazy(() => import('@/pages/identity/GroupsPage'));
const AttrSchemasPage = lazy(() => import('@/pages/identity/AttrSchemasPage'));
const InvitationsPage = lazy(() => import('@/pages/identity/InvitationsPage'));
const PasswordPoliciesPage = lazy(() => import('@/pages/identity/PasswordPoliciesPage'));

/** 口令策略挂在 user 模块下：后端 ApiAccessRules 把 /api/v1/password-policies 映射到 user:read|write|delete。 */
const routes: AppRoute[] = [
  {
    path: '/identity/orgs',
    title: '组织架构',
    group: '身份管理',
    groupOrder: 20,
    groupIcon: <TeamOutlined />,
    order: 1,
    icon: <ApartmentOutlined />,
    permission: 'org:read',
    element: <OrgsPage />,
  },
  {
    path: '/identity/users',
    title: '用户',
    group: '身份管理',
    groupOrder: 20,
    order: 2,
    icon: <UserOutlined />,
    permission: 'user:read',
    element: <UsersPage />,
  },
  {
    path: '/identity/groups',
    title: '用户组',
    group: '身份管理',
    groupOrder: 20,
    order: 3,
    icon: <ContactsOutlined />,
    permission: 'group:read',
    element: <GroupsPage />,
  },
  {
    path: '/identity/attr-schemas',
    title: '自定义属性',
    group: '身份管理',
    groupOrder: 20,
    order: 4,
    icon: <TagsOutlined />,
    permission: 'attr:read',
    element: <AttrSchemasPage />,
  },
  {
    path: '/identity/invitations',
    title: '注册邀请码',
    group: '身份管理',
    groupOrder: 20,
    order: 5,
    icon: <MailOutlined />,
    permission: 'invitation:read',
    element: <InvitationsPage />,
  },
  {
    path: '/identity/password-policies',
    title: '口令策略',
    group: '身份管理',
    groupOrder: 20,
    order: 6,
    icon: <KeyOutlined />,
    permission: 'user:read',
    element: <PasswordPoliciesPage />,
  },
];

export default routes;

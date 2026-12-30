import { lazy } from 'react';
import {
  ApiOutlined,
  BlockOutlined,
  CloudServerOutlined,
  ClusterOutlined,
  CodeOutlined,
  ControlOutlined,
  DatabaseOutlined,
  FolderOpenOutlined,
  SafetyCertificateOutlined,
  SettingOutlined,
  TranslationOutlined,
} from '@ant-design/icons';
import type { AppRoute } from '../types';

const TenantsPage = lazy(() => import('@/pages/platform/TenantsPage'));
const FederationsPage = lazy(() => import('@/pages/platform/FederationsPage'));
const SystemConfigsPage = lazy(() => import('@/pages/platform/SystemConfigsPage'));
const I18nPage = lazy(() => import('@/pages/platform/I18nPage'));
const AssetsPage = lazy(() => import('@/pages/platform/AssetsPage'));
const StoragePage = lazy(() => import('@/pages/platform/StoragePage'));
const OpenApiDocsPage = lazy(() => import('@/pages/platform/OpenApiDocsPage'));
const OpenApiGrantsPage = lazy(() => import('@/pages/platform/OpenApiGrantsPage'));
const OpenApiCustomPage = lazy(() => import('@/pages/platform/OpenApiCustomPage'));
const ExtensionsPage = lazy(() => import('@/pages/platform/ExtensionsPage'));

/** 平台设置：租户与联邦、系统配置、扩展点、多语言词条、文件资产与对象存储、开放 API。 */
const routes: AppRoute[] = [
  {
    path: '/platform/tenants',
    title: '租户',
    group: '平台设置',
    groupOrder: 110,
    groupIcon: <SettingOutlined />,
    order: 1,
    icon: <CloudServerOutlined />,
    permission: 'tenant:read',
    element: <TenantsPage />,
  },
  {
    path: '/platform/federations',
    title: '租户联邦',
    group: '平台设置',
    groupOrder: 110,
    groupIcon: <SettingOutlined />,
    order: 2,
    icon: <ClusterOutlined />,
    permission: 'federation:read',
    element: <FederationsPage />,
  },
  {
    path: '/platform/system-configs',
    title: '系统配置',
    group: '平台设置',
    groupOrder: 110,
    groupIcon: <SettingOutlined />,
    order: 3,
    icon: <ControlOutlined />,
    permission: 'system:read',
    element: <SystemConfigsPage />,
  },
  {
    path: '/platform/extensions',
    title: '扩展点',
    group: '平台设置',
    groupOrder: 110,
    groupIcon: <SettingOutlined />,
    order: 4,
    icon: <BlockOutlined />,
    // 沿用系统配置的权限码：目录讲的是整个部署的插件边界，与系统配置同一类问题，
    // 因此不新播种权限点。租户管理员没有 system:read，也就看不到这一项
    permission: 'system:read',
    element: <ExtensionsPage />,
  },
  {
    path: '/platform/i18n',
    title: '国际化词条',
    group: '平台设置',
    groupOrder: 110,
    groupIcon: <SettingOutlined />,
    order: 5,
    icon: <TranslationOutlined />,
    permission: 'i18n:read',
    element: <I18nPage />,
  },
  {
    path: '/platform/assets',
    title: '文件资产',
    group: '平台设置',
    groupOrder: 110,
    groupIcon: <SettingOutlined />,
    order: 6,
    icon: <FolderOpenOutlined />,
    permission: 'asset:read',
    element: <AssetsPage />,
  },
  {
    path: '/platform/storage',
    title: '对象存储',
    group: '平台设置',
    groupOrder: 110,
    groupIcon: <SettingOutlined />,
    order: 7,
    icon: <DatabaseOutlined />,
    permission: 'storage:read',
    element: <StoragePage />,
  },
  {
    path: '/platform/open-api-docs',
    title: '开放 API 文档',
    group: '平台设置',
    groupOrder: 110,
    groupIcon: <SettingOutlined />,
    order: 8,
    icon: <ApiOutlined />,
    permission: 'openapi:read',
    element: <OpenApiDocsPage />,
  },
  {
    path: '/platform/open-api-grants',
    title: '开放 API 授权',
    group: '平台设置',
    groupOrder: 110,
    groupIcon: <SettingOutlined />,
    order: 9,
    icon: <SafetyCertificateOutlined />,
    permission: 'openapi:read',
    element: <OpenApiGrantsPage />,
  },
  {
    path: '/platform/open-api-custom',
    title: '自定义接口',
    group: '平台设置',
    groupOrder: 110,
    groupIcon: <SettingOutlined />,
    order: 10,
    icon: <CodeOutlined />,
    permission: 'openapi:read',
    element: <OpenApiCustomPage />,
  },
];

export default routes;

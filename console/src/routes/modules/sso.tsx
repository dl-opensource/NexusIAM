import { lazy } from 'react';
import {
  AppstoreOutlined,
  ClusterOutlined,
  GlobalOutlined,
  KeyOutlined,
  LinkOutlined,
  SafetyCertificateOutlined,
  SwapOutlined,
} from '@ant-design/icons';
import type { AppRoute } from '../types';

const AppsPage = lazy(() => import('@/pages/sso/AppsPage'));
const SigningKeysPage = lazy(() => import('@/pages/sso/SigningKeysPage'));
const SamlSpsPage = lazy(() => import('@/pages/sso/SamlSpsPage'));
const CasServicesPage = lazy(() => import('@/pages/sso/CasServicesPage'));
const ProtocolBridgesPage = lazy(() => import('@/pages/sso/ProtocolBridgesPage'));
const ProxyRoutesPage = lazy(() => import('@/pages/sso/ProxyRoutesPage'));
const UpstreamIdpsPage = lazy(() => import('@/pages/sso/UpstreamIdpsPage'));
const UserLinksPage = lazy(() => import('@/pages/sso/UserLinksPage'));
const OidcTokensPage = lazy(() => import('@/pages/sso/OidcTokensPage'));
const AppProvisioningPage = lazy(() => import('@/pages/sso/AppProvisioningPage'));

/**
 * 应用与单点登录。
 *
 * 权限码与后端一致： ApiAccessRules 的模块归属：应用注册表是 app，签名密钥是 key，
 * SAML / CAS / 协议转换 / 反向代理路由四个都归在 sso 模块下，
 * 上游身份提供方与账号关联归在 upstream 模块下，
 * 令牌与授权（台账、全链路追踪、吊销）归在 oidc-token 模块下。
 * 路由的 read/write/delete 由 ApiPermissionAuthorizationManager 按 HTTP 方法自动推导，
 * 前端只需要按 read 决定菜单可见性。
 */
const routes: AppRoute[] = [
  {
    path: '/sso/apps',
    title: '应用',
    group: '应用与单点登录',
    groupOrder: 40,
    groupIcon: <AppstoreOutlined />,
    order: 1,
    icon: <AppstoreOutlined />,
    permission: 'app:read',
    element: <AppsPage />,
  },
  {
    // 出站开通的投递台账从属于单个应用，脱离应用看流水没有意义，
    // 所以做成隐藏路由：入口只在应用详情里，不进侧边栏
    path: '/sso/apps/:id/provisioning',
    title: '开通投递日志',
    group: '应用与单点登录',
    groupOrder: 40,
    groupIcon: <AppstoreOutlined />,
    order: 99,
    permission: 'app:read',
    hideInMenu: true,
    element: <AppProvisioningPage />,
  },
  {
    path: '/sso/signing-keys',
    title: '签名密钥',
    group: '应用与单点登录',
    groupOrder: 40,
    groupIcon: <AppstoreOutlined />,
    order: 2,
    icon: <KeyOutlined />,
    permission: 'key:read',
    element: <SigningKeysPage />,
  },
  {
    path: '/sso/saml-sps',
    title: 'SAML 服务提供方',
    group: '应用与单点登录',
    groupOrder: 40,
    groupIcon: <AppstoreOutlined />,
    order: 3,
    icon: <SafetyCertificateOutlined />,
    permission: 'sso:read',
    element: <SamlSpsPage />,
  },
  {
    path: '/sso/cas-services',
    title: 'CAS 服务',
    group: '应用与单点登录',
    groupOrder: 40,
    groupIcon: <AppstoreOutlined />,
    order: 4,
    icon: <SafetyCertificateOutlined />,
    permission: 'sso:read',
    element: <CasServicesPage />,
  },
  {
    path: '/sso/protocol-bridges',
    title: '协议转换',
    group: '应用与单点登录',
    groupOrder: 40,
    groupIcon: <AppstoreOutlined />,
    order: 5,
    icon: <SwapOutlined />,
    permission: 'sso:read',
    element: <ProtocolBridgesPage />,
  },
  {
    path: '/sso/proxy-routes',
    title: '反向代理路由',
    group: '应用与单点登录',
    groupOrder: 40,
    groupIcon: <AppstoreOutlined />,
    order: 6,
    icon: <ClusterOutlined />,
    permission: 'sso:read',
    element: <ProxyRoutesPage />,
  },
  {
    path: '/sso/upstream-idps',
    title: '上游身份提供方',
    group: '应用与单点登录',
    groupOrder: 40,
    groupIcon: <AppstoreOutlined />,
    order: 7,
    icon: <GlobalOutlined />,
    permission: 'upstream:read',
    element: <UpstreamIdpsPage />,
  },
  {
    path: '/sso/user-links',
    title: '账号关联',
    group: '应用与单点登录',
    groupOrder: 40,
    groupIcon: <AppstoreOutlined />,
    order: 8,
    icon: <LinkOutlined />,
    permission: 'upstream:read',
    element: <UserLinksPage />,
  },
  {
    path: '/sso/tokens',
    title: '令牌与授权',
    group: '应用与单点登录',
    groupOrder: 40,
    groupIcon: <AppstoreOutlined />,
    order: 9,
    icon: <SafetyCertificateOutlined />,
    permission: 'oidc-token:read',
    element: <OidcTokensPage />,
  },
];

export default routes;

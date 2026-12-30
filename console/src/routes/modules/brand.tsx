import { lazy } from 'react';
import { BgColorsOutlined, GlobalOutlined, HighlightOutlined, LayoutOutlined } from '@ant-design/icons';
import type { AppRoute } from '../types';

const BrandPage = lazy(() => import('@/pages/brand/BrandPage'));
const LoginPagesPage = lazy(() => import('@/pages/brand/LoginPagesPage'));
const CustomDomainsPage = lazy(() => import('@/pages/brand/CustomDomainsPage'));

/** 品牌与登录体验：品牌配置、按页面类型的登录页配置、自定义域名。 */
const routes: AppRoute[] = [
  {
    path: '/brand/settings',
    title: '品牌配置',
    group: '品牌与登录体验',
    groupOrder: 105,
    groupIcon: <BgColorsOutlined />,
    order: 1,
    icon: <HighlightOutlined />,
    permission: 'brand:read',
    element: <BrandPage />,
  },
  {
    path: '/brand/login-pages',
    title: '登录页配置',
    group: '品牌与登录体验',
    groupOrder: 105,
    groupIcon: <BgColorsOutlined />,
    order: 2,
    icon: <LayoutOutlined />,
    permission: 'login-page:read',
    element: <LoginPagesPage />,
  },
  {
    path: '/brand/custom-domains',
    title: '自定义域名',
    group: '品牌与登录体验',
    groupOrder: 105,
    groupIcon: <BgColorsOutlined />,
    order: 3,
    icon: <GlobalOutlined />,
    permission: 'custom-domain:read',
    element: <CustomDomainsPage />,
  },
];

export default routes;

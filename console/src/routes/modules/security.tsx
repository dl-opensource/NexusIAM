import { lazy } from 'react';
import {
  AlertOutlined,
  BarChartOutlined,
  ControlOutlined,
  DesktopOutlined,
  FieldTimeOutlined,
  LaptopOutlined,
  LockOutlined,
  RadarChartOutlined,
  SafetyCertificateOutlined,
  SafetyOutlined,
} from '@ant-design/icons';
import type { AppRoute } from '../types';

const SessionsPage = lazy(() => import('@/pages/security/SessionsPage'));
const SessionPoliciesPage = lazy(() => import('@/pages/security/SessionPoliciesPage'));
const DevicesPage = lazy(() => import('@/pages/security/DevicesPage'));
const RiskPage = lazy(() => import('@/pages/security/RiskPage'));
const MfaPoliciesPage = lazy(() => import('@/pages/security/MfaPoliciesPage'));
const AlertsPage = lazy(() => import('@/pages/security/AlertsPage'));
const AlertRulesPage = lazy(() => import('@/pages/security/AlertRulesPage'));
const BaselinesPage = lazy(() => import('@/pages/security/BaselinesPage'));

/**
 * 认证安全：安全管理员每天要盯的一屏 —— 谁在线、哪些会话可疑、哪台设备不合规、哪个 IP 该封，
 * 以及本租户什么时候要求第二因子。
 * MFA 的自助注册与解绑在个人设置的 SecurityTab 里（/api/v1/mfa/**，登录即可访问）；
 * 这里的 MFA 策略是租户级配置（/api/v1/mfa-policies，走 mfa:read/write/delete 门禁），两者不是一回事。
 *
 * 行为分析单独成组而不并进「认证安全」：一是门禁前缀不同（/api/v1/alerts → alert:*，
 * /api/v1/ueba → ueba:*），只持有 alert:* 的处置人员看得见告警、却读不到规则与基线；
 * 二是职责不同 —— 认证安全看的是「现在的状态」，行为分析看的是「检测引擎产出了什么、
 * 它凭什么这么判」。组内顺序即工作顺序：先处置告警，再回头调规则与基线。
 *
 * /security/alerts?id={alertId} 是告警通知里的深链接（UebaConstants.ALERT_LINK_PREFIX），
 * 站内信按当前源解析相对路径，邮件/短信/Webhook 由 TemplateService 拼上控制台地址；
 * 路由表全是扁平列表页，没有带 :id 的详情路由，因此详情抽屉由页面自己读 ?id= 展开。
 */
const routes: AppRoute[] = [
  {
    path: '/security/sessions',
    title: '在线会话',
    group: '认证安全',
    groupOrder: 60,
    groupIcon: <LockOutlined />,
    order: 1,
    icon: <DesktopOutlined />,
    permission: 'session:read',
    element: <SessionsPage />,
  },
  {
    path: '/security/session-policies',
    title: '会话策略',
    group: '认证安全',
    groupOrder: 60,
    groupIcon: <LockOutlined />,
    order: 2,
    icon: <FieldTimeOutlined />,
    permission: 'session:read',
    element: <SessionPoliciesPage />,
  },
  {
    path: '/security/devices',
    title: '设备',
    group: '认证安全',
    groupOrder: 60,
    groupIcon: <LockOutlined />,
    order: 3,
    icon: <LaptopOutlined />,
    permission: 'device:read',
    element: <DevicesPage />,
  },
  {
    path: '/security/risk',
    title: '风险与 IP 信誉',
    group: '认证安全',
    groupOrder: 60,
    groupIcon: <LockOutlined />,
    order: 4,
    icon: <SafetyCertificateOutlined />,
    permission: 'risk:read',
    element: <RiskPage />,
  },
  {
    path: '/security/mfa-policies',
    title: 'MFA 策略',
    group: '认证安全',
    groupOrder: 60,
    groupIcon: <LockOutlined />,
    order: 5,
    icon: <SafetyOutlined />,
    permission: 'mfa:read',
    element: <MfaPoliciesPage />,
  },
  {
    path: '/security/alerts',
    title: '安全告警',
    group: '行为分析',
    groupOrder: 61,
    groupIcon: <RadarChartOutlined />,
    order: 1,
    icon: <AlertOutlined />,
    permission: 'alert:read',
    element: <AlertsPage />,
  },
  {
    path: '/security/alert-rules',
    title: '检测规则',
    group: '行为分析',
    groupOrder: 61,
    groupIcon: <RadarChartOutlined />,
    order: 2,
    icon: <ControlOutlined />,
    permission: 'ueba:read',
    element: <AlertRulesPage />,
  },
  {
    path: '/security/baselines',
    title: '行为基线',
    group: '行为分析',
    groupOrder: 61,
    groupIcon: <RadarChartOutlined />,
    order: 3,
    icon: <BarChartOutlined />,
    permission: 'ueba:read',
    element: <BaselinesPage />,
  },
];

export default routes;

import { lazy } from 'react';
import {
  ApiOutlined,
  BellOutlined,
  FileTextOutlined,
  HistoryOutlined,
  MailOutlined,
  MessageOutlined,
} from '@ant-design/icons';
import type { AppRoute } from '../types';

const MsgTemplatesPage = lazy(() => import('@/pages/notify/MsgTemplatesPage'));
const MsgSendLogsPage = lazy(() => import('@/pages/notify/MsgSendLogsPage'));
const MailConfigsPage = lazy(() => import('@/pages/notify/MailConfigsPage'));
const SmsConfigsPage = lazy(() => import('@/pages/notify/SmsConfigsPage'));
const WebhooksPage = lazy(() => import('@/pages/notify/WebhooksPage'));

/**
 * 通知与集成：消息模板、发送日志、邮件/短信通道、Webhook。
 *
 * 站内信不在此处 —— 它是终端用户自己的收件箱，已经在个人中心（profile/MessagesTab）里，
 * 管理端只需要能发（模板 + 通道）和能查（发送日志）。
 */
const routes: AppRoute[] = [
  {
    path: '/notify/templates',
    title: '消息模板',
    group: '通知与集成',
    groupOrder: 100,
    groupIcon: <BellOutlined />,
    order: 1,
    icon: <FileTextOutlined />,
    permission: 'template:read',
    element: <MsgTemplatesPage />,
  },
  {
    path: '/notify/send-logs',
    title: '发送日志',
    group: '通知与集成',
    groupOrder: 100,
    groupIcon: <BellOutlined />,
    order: 2,
    icon: <HistoryOutlined />,
    permission: 'notify:read',
    element: <MsgSendLogsPage />,
  },
  {
    path: '/notify/mail-configs',
    title: '邮件通道',
    group: '通知与集成',
    groupOrder: 100,
    groupIcon: <BellOutlined />,
    order: 3,
    icon: <MailOutlined />,
    permission: 'mail:read',
    element: <MailConfigsPage />,
  },
  {
    path: '/notify/sms-configs',
    title: '短信通道',
    group: '通知与集成',
    groupOrder: 100,
    groupIcon: <BellOutlined />,
    order: 4,
    icon: <MessageOutlined />,
    permission: 'sms:read',
    element: <SmsConfigsPage />,
  },
  {
    path: '/notify/webhooks',
    title: 'Webhook',
    group: '通知与集成',
    groupOrder: 100,
    groupIcon: <BellOutlined />,
    order: 5,
    icon: <ApiOutlined />,
    permission: 'webhook:read',
    element: <WebhooksPage />,
  },
];

export default routes;

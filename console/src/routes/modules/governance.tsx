import { lazy } from 'react';
import {
  AuditOutlined,
  CarryOutOutlined,
  FieldTimeOutlined,
  FileSearchOutlined,
  PartitionOutlined,
} from '@ant-design/icons';
import type { AppRoute } from '../types';

const ApprovalTasksPage = lazy(() => import('@/pages/governance/ApprovalTasksPage'));
const TempPermissionsPage = lazy(() => import('@/pages/governance/TempPermissionsPage'));
const AccessReviewsPage = lazy(() => import('@/pages/governance/AccessReviewsPage'));
const ApprovalFlowsPage = lazy(() => import('@/pages/governance/ApprovalFlowsPage'));

/**
 * 治理与合规：等保与审计真正看的一组页面。
 *
 * 前三条（审批处置、临时权限、访问审查）都是普通用户的自助入口：任何登录用户都要能看到自己的待办、
 * 自己的工单与自己待复核的条目，因此故意不声明 permission ——
 * 页面内部再按 approval:read / temp-perm:read / review:read 决定是否显示管理视角的页签。
 *
 * 访问审查不能声明 review:read：审查主力是直属主管与应用负责人，他们通常不持有任何 review:*，
 * 声明了会让不持码的审查人进不了页面，看不到自己名下的待复核项。
 * 后端 ApiAccessRules 把 /access-reviews/my-items 与逐条处置列为 any(...) 自助路径，
 * 路由与它对齐：进门不要权限码，能不能看到/处置由服务层按 reviewer_id 收敛。
 * 后一条（审批流定义）面向管理员，按 approval:read 控制。
 */
const routes: AppRoute[] = [
  {
    path: '/governance/approval-tasks',
    title: '审批处置',
    group: '治理与合规',
    groupOrder: 80,
    groupIcon: <AuditOutlined />,
    order: 1,
    icon: <CarryOutOutlined />,
    element: <ApprovalTasksPage />,
  },
  {
    path: '/governance/temp-permissions',
    title: '临时权限',
    group: '治理与合规',
    groupOrder: 80,
    groupIcon: <AuditOutlined />,
    order: 2,
    icon: <FieldTimeOutlined />,
    element: <TempPermissionsPage />,
  },
  {
    path: '/governance/access-reviews',
    title: '访问审查',
    group: '治理与合规',
    groupOrder: 80,
    groupIcon: <AuditOutlined />,
    order: 3,
    icon: <FileSearchOutlined />,
    element: <AccessReviewsPage />,
  },
  {
    path: '/governance/approval-flows',
    title: '审批流定义',
    group: '治理与合规',
    groupOrder: 80,
    groupIcon: <AuditOutlined />,
    order: 4,
    icon: <PartitionOutlined />,
    permission: 'approval:read',
    element: <ApprovalFlowsPage />,
  },
];

export default routes;

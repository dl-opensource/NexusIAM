import { useCallback, useEffect, useState } from 'react';
import {
  Button,
  Col,
  DatePicker,
  Drawer,
  Form,
  Input,
  InputNumber,
  Modal,
  Row,
  Select,
  Space,
  Tabs,
  Typography,
  type TableColumnsType,
} from 'antd';
import type { Dayjs } from 'dayjs';
import { get, post, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { PageContainer } from '@/components/PageContainer';
import { SubjectIdField } from '@/components/SubjectIdField';
import {
  ConfirmAction,
  Hint,
  KeyValue,
  MetricGrid,
  StatusTag,
  Toolbar,
  type MetricItem,
} from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';

/** com.nexusiam.governance.vo.TempPermissionVO */
interface TempPermission {
  id: number;
  ticketNo?: string;
  applicantId?: number;
  applicantName?: string;
  applicantType?: string;
  subjectType?: string;
  subjectId?: number;
  subjectName?: string;
  grantType?: string;
  roleId?: number;
  roleName?: string;
  permissionId?: number;
  permissionName?: string;
  resource?: string;
  action?: string;
  grantRef?: string;
  reason?: string;
  durationMinutes?: number;
  effectiveAt?: string;
  expireAt?: string;
  status?: string;
  approvalFlowId?: number;
  approvalFlowName?: string;
  riskLevel?: string;
  autoApproved?: boolean;
  notifiedBefore?: boolean;
  remainingMinutes?: number;
  expired?: boolean;
  ownGrant?: boolean;
  revokedAt?: string;
  revokeReason?: string;
  createdAt?: string;
  updatedAt?: string;
}

interface TempQuery {
  keyword?: string;
  status?: string;
  grantType?: string;
  subjectType?: string;
  riskLevel?: string;
}

interface ApplyFormValues {
  grantType: string;
  roleId?: number;
  permissionId?: number;
  resource?: string;
  action?: string;
  subjectType: string;
  subjectId?: number;
  durationMinutes: number;
  effectiveAt?: Dayjs;
  reason: string;
}

interface RenewFormValues {
  additionalMinutes: number;
  reason?: string;
}

interface RefOption {
  id: number;
  code?: string;
  name?: string;
}

const STATUS_OPTIONS = [
  { label: '审批中', value: 'PENDING' },
  { label: '已批准', value: 'APPROVED' },
  { label: '已拒绝', value: 'REJECTED' },
  { label: '生效中', value: 'ACTIVE' },
  { label: '已过期', value: 'EXPIRED' },
  { label: '已回收', value: 'REVOKED' },
  { label: '已取消', value: 'CANCELLED' },
];

const GRANT_TYPE_OPTIONS = [
  { label: '角色', value: 'ROLE' },
  { label: '权限点', value: 'PERMISSION' },
  { label: '资源 + 动作', value: 'RESOURCE' },
];

const GRANT_TYPE_TEXT: Record<string, string> = {
  ROLE: '角色',
  PERMISSION: '权限点',
  RESOURCE: '资源',
};

const SUBJECT_TYPE_OPTIONS = [
  { label: '用户', value: 'USER' },
  { label: '用户组', value: 'GROUP' },
  { label: '组织', value: 'ORG' },
  { label: '服务账号', value: 'SERVICE_ACCOUNT' },
  { label: 'Agent', value: 'AGENT' },
];

const SUBJECT_TYPE_TEXT: Record<string, string> = {
  USER: '用户',
  GROUP: '用户组',
  ORG: '组织',
  SERVICE_ACCOUNT: '服务账号',
  AGENT: 'Agent',
};

const RISK_LEVEL_OPTIONS = [
  { label: '低', value: 'LOW' },
  { label: '中', value: 'MEDIUM' },
  { label: '高', value: 'HIGH' },
  { label: '严重', value: 'CRITICAL' },
];

function humanizeMinutes(minutes?: number | null): string {
  if (minutes == null) {
    return '-';
  }
  if (minutes < 60) {
    return `${minutes} 分钟`;
  }
  const hours = minutes / 60;
  if (hours < 24) {
    return `${Number.isInteger(hours) ? hours : hours.toFixed(1)} 小时`;
  }
  const days = hours / 24;
  return `${Number.isInteger(days) ? days : days.toFixed(1)} 天`;
}

/** 一张工单到底申请了什么：三种授权类型的展示字段各不相同。 */
function grantLabel(record: TempPermission): string {
  if (record.grantType === 'ROLE') {
    return record.roleName ?? (record.roleId == null ? '-' : `角色 #${record.roleId}`);
  }
  if (record.grantType === 'PERMISSION') {
    return record.permissionName ?? (record.permissionId == null ? '-' : `权限点 #${record.permissionId}`);
  }
  if (record.grantType === 'RESOURCE') {
    const resource = record.resource ?? '-';
    return record.action ? `${resource} : ${record.action}` : resource;
  }
  return record.grantType ?? '-';
}

/**
 * 临时权限（JIT）：主体是「我的工单」，管理员另有全量检索与强制撤销。
 *
 * <p>申请、续期、撤回在后端是 any(...) 的自助端点 —— JIT 的设计目标是让当前无任何特权的
 * 普通员工能自己申请到时限权限，因此本页路由不挂 permission；全量检索与撤销分别由
 * temp-perm:read / temp-perm:delete 控制页签与按钮的显隐。</p>
 */
export default function TempPermissionsPage() {
  const { hasPermission } = useSession();
  const [tab, setTab] = useState('mine');
  const [applyOpen, setApplyOpen] = useState(false);

  const items = [
    {
      key: 'mine',
      label: '我的临时权限',
      children: <MinePanel onApply={() => setApplyOpen(true)} />,
    },
    ...(hasPermission('temp-perm:read')
      ? [{ key: 'all', label: '全部工单', children: <AdminPanel onApply={() => setApplyOpen(true)} /> }]
      : []),
  ];

  return (
    <PageContainer
      title="临时权限"
      description="按需申请时限授权，到期自动回收；每一次延长都是一张独立工单，谁批的、延长了多久都留在审计里"
      extra={<Button type="primary" onClick={() => setApplyOpen(true)}>新建申请</Button>}
    >
      <Tabs activeKey={tab} onChange={setTab} items={items} />
      <ApplyModal open={applyOpen} onClose={() => setApplyOpen(false)} />
    </PageContainer>
  );
}

function MinePanel({ onApply }: { onApply: () => void }) {
  const [metrics, setMetrics] = useState<{ pending: number | null; active: number | null; expired: number | null }>({
    pending: null,
    active: null,
    expired: null,
  });
  const [detail, setDetail] = useState<TempPermission | null>(null);
  const [renew, setRenew] = useState<TempPermission | null>(null);
  const [keyword, setKeyword] = useState('');

  const table = usePagedTable<TempPermission, TempQuery>(
    (query) => get<PageResult<TempPermission>>('/api/v1/temp-permissions/my', query),
    { pageSize: 20 },
  );

  const loadMetrics = useCallback(async () => {
    const total = async (status: string) => {
      const page = await get<PageResult<TempPermission>>(
        '/api/v1/temp-permissions/my',
        { status, pageNum: 1, pageSize: 1 },
        { silent: true },
      );
      return page?.total ?? 0;
    };
    try {
      const [pending, active, expired] = await Promise.all([total('PENDING'), total('ACTIVE'), total('EXPIRED')]);
      setMetrics({ pending, active, expired });
    } catch {
      setMetrics({ pending: null, active: null, expired: null });
    }
  }, []);

  useEffect(() => {
    void loadMetrics();
  }, [loadMetrics]);

  const { reload: reloadTable } = table;

  const reload = useCallback(async () => {
    await Promise.all([reloadTable(), loadMetrics()]);
  }, [reloadTable, loadMetrics]);

  const columns: TableColumnsType<TempPermission> = [
    {
      title: '工单号',
      dataIndex: 'ticketNo',
      width: 190,
      render: (value: unknown, record) => (
        <Typography.Link style={{ fontSize: 13 }} className="nx-mono" onClick={() => setDetail(record)}>
          {String(value ?? `#${record.id}`)}
        </Typography.Link>
      ),
    },
    { title: '授权内容', dataIndex: 'grantType', width: 200, render: (_: unknown, record) => grantLabel(record) },
    {
      title: '类型',
      dataIndex: 'grantType',
      width: 90,
      render: (value: unknown) => <Hint>{GRANT_TYPE_TEXT[String(value)] ?? String(value ?? '-')}</Hint>,
    },
    {
      title: '被授权主体',
      dataIndex: 'subjectName',
      width: 160,
      render: (value: unknown, record) => (
        <Space size={4}>
          <span>{String(value ?? (record.subjectId == null ? '本人' : `#${record.subjectId}`))}</span>
          <Hint>{SUBJECT_TYPE_TEXT[record.subjectType ?? ''] ?? record.subjectType}</Hint>
        </Space>
      ),
    },
    { title: '状态', dataIndex: 'status', width: 100, render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} /> },
    { title: '风险等级', dataIndex: 'riskLevel', width: 100, render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} /> },
    { title: '时长', dataIndex: 'durationMinutes', width: 100, render: (value: unknown) => humanizeMinutes(value == null ? null : Number(value)) },
    { title: '生效时间', dataIndex: 'effectiveAt', width: 170, render: (value: unknown) => formatTime(value == null ? null : String(value)) },
    {
      title: '到期时间',
      dataIndex: 'expireAt',
      width: 200,
      render: (value: unknown, record) => (
        <Space size={6}>
          <span style={{ whiteSpace: 'nowrap', fontVariantNumeric: 'tabular-nums' }}>
            {value == null ? <span className="nx-faint">-</span> : formatTime(String(value))}
          </span>
          {record.remainingMinutes == null ? null : <Hint>剩 {humanizeMinutes(record.remainingMinutes)}</Hint>}
        </Space>
      ),
    },
    { title: '审批流', dataIndex: 'approvalFlowName', width: 160 },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 200,
      render: (_: unknown, record) => (
        <Space size={2} wrap>
          <Button type="link" size="small" onClick={() => setDetail(record)}>
            详情
          </Button>
          {record.status === 'ACTIVE' || record.status === 'APPROVED' ? (
            <Button type="link" size="small" onClick={() => setRenew(record)}>
              续期
            </Button>
          ) : null}
          {record.status === 'PENDING' ? (
            <ConfirmAction
              title="撤回这张在途工单？"
              description="撤回不计为一次被拒绝的申请，也不会影响你的风险画像。"
              danger={false}
              onConfirm={async () => {
                await post(`/api/v1/temp-permissions/${record.id}/withdraw`, {});
                toastSuccess('已撤回');
                await reload();
              }}
            >
              撤回
            </ConfirmAction>
          ) : null}
        </Space>
      ),
    },
  ];

  const metricItems: MetricItem[] = [
    { label: '审批中', value: metrics.pending, tone: (metrics.pending ?? 0) > 0 ? 'warning' : undefined },
    { label: '生效中', value: metrics.active, hint: '到期后由后台自动回收' },
    { label: '已过期', value: metrics.expired },
  ];

  return (
    <>
      <div style={{ marginBottom: 16 }}>
        <MetricGrid items={metricItems} />
      </div>

      <Toolbar>
        <Input.Search
          allowClear
          placeholder="工单号 / 事由关键字"
          style={{ width: 240 }}
          value={keyword}
          onChange={(event) => setKeyword(event.target.value)}
          onSearch={(value) => table.setQuery({ keyword: value || undefined })}
        />
        <Select
          allowClear
          style={{ width: 130 }}
          placeholder="工单状态"
          value={table.query.status}
          options={STATUS_OPTIONS}
          onChange={(value?: string) => table.setQuery({ status: value })}
        />
        <Select
          allowClear
          style={{ width: 130 }}
          placeholder="授权类型"
          value={table.query.grantType}
          options={GRANT_TYPE_OPTIONS}
          onChange={(value?: string) => table.setQuery({ grantType: value })}
        />
        <div className="nx-toolbar-spacer" />
        <Button onClick={() => void reload()}>刷新</Button>
        <Button type="primary" onClick={onApply}>
          新建申请
        </Button>
      </Toolbar>

      <DataTable<TempPermission> source={table} columns={columns} />

      <DetailDrawer ticket={detail} onClose={() => setDetail(null)} />
      <RenewModal ticket={renew} onClose={() => setRenew(null)} onDone={() => void reload()} />
    </>
  );
}

function AdminPanel({ onApply }: { onApply: () => void }) {
  const [detail, setDetail] = useState<TempPermission | null>(null);
  const [cancel, setCancel] = useState<TempPermission | null>(null);
  const { hasPermission } = useSession();

  const table = usePagedTable<TempPermission, TempQuery>(
    (query) => get<PageResult<TempPermission>>('/api/v1/temp-permissions', query),
    { pageSize: 20 },
  );

  const columns: TableColumnsType<TempPermission> = [
    {
      title: '工单号',
      dataIndex: 'ticketNo',
      width: 190,
      render: (value: unknown, record) => (
        <Typography.Link style={{ fontSize: 13 }} className="nx-mono" onClick={() => setDetail(record)}>
          {String(value ?? `#${record.id}`)}
        </Typography.Link>
      ),
    },
    { title: '申请人', dataIndex: 'applicantName', width: 120 },
    { title: '授权内容', dataIndex: 'grantType', width: 200, render: (_: unknown, record) => grantLabel(record) },
    {
      title: '被授权主体',
      dataIndex: 'subjectName',
      width: 160,
      render: (value: unknown, record) => (
        <Space size={4}>
          <span>{String(value ?? (record.subjectId == null ? '本人' : `#${record.subjectId}`))}</span>
          <Hint>{SUBJECT_TYPE_TEXT[record.subjectType ?? ''] ?? record.subjectType}</Hint>
        </Space>
      ),
    },
    { title: '状态', dataIndex: 'status', width: 100, render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} /> },
    { title: '风险等级', dataIndex: 'riskLevel', width: 100, render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} /> },
    {
      title: '自动通过',
      dataIndex: 'autoApproved',
      width: 90,
      render: (value: unknown) => (value === true ? '是' : <Hint>否</Hint>),
    },
    { title: '生效时间', dataIndex: 'effectiveAt', width: 170, render: (value: unknown) => formatTime(value == null ? null : String(value)) },
    { title: '到期时间', dataIndex: 'expireAt', width: 170, render: (value: unknown) => formatTime(value == null ? null : String(value)) },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 150,
      render: (_: unknown, record) => (
        <Space size={2} wrap>
          <Button type="link" size="small" onClick={() => setDetail(record)}>
            详情
          </Button>
          {hasPermission('temp-perm:delete') && (record.status === 'PENDING' || record.status === 'ACTIVE' || record.status === 'APPROVED') ? (
            <Button type="link" size="small" danger onClick={() => setCancel(record)}>
              撤销
            </Button>
          ) : null}
        </Space>
      ),
    },
  ];

  return (
    <>
      <Toolbar>
        <Input.Search
          allowClear
          placeholder="工单号 / 事由关键字"
          style={{ width: 240 }}
          onSearch={(value) => table.setQuery({ keyword: value || undefined })}
        />
        <Select
          allowClear
          style={{ width: 130 }}
          placeholder="工单状态"
          value={table.query.status}
          options={STATUS_OPTIONS}
          onChange={(value?: string) => table.setQuery({ status: value })}
        />
        <Select
          allowClear
          style={{ width: 130 }}
          placeholder="授权类型"
          value={table.query.grantType}
          options={GRANT_TYPE_OPTIONS}
          onChange={(value?: string) => table.setQuery({ grantType: value })}
        />
        <Select
          allowClear
          style={{ width: 140 }}
          placeholder="主体类型"
          value={table.query.subjectType}
          options={SUBJECT_TYPE_OPTIONS}
          onChange={(value?: string) => table.setQuery({ subjectType: value })}
        />
        <Select
          allowClear
          style={{ width: 120 }}
          placeholder="风险等级"
          value={table.query.riskLevel}
          options={RISK_LEVEL_OPTIONS}
          onChange={(value?: string) => table.setQuery({ riskLevel: value })}
        />
        <div className="nx-toolbar-spacer" />
        <Button onClick={() => void table.reload()}>刷新</Button>
        {hasPermission('temp-perm:write') ? (
          <Button type="primary" onClick={onApply}>
            代客申请
          </Button>
        ) : null}
      </Toolbar>

      <DataTable<TempPermission> source={table} columns={columns} />

      <DetailDrawer ticket={detail} onClose={() => setDetail(null)} />
      <CancelModal
        ticket={cancel}
        onClose={() => setCancel(null)}
        onDone={async () => {
          await table.reload();
        }}
      />
    </>
  );
}

function DetailDrawer({ ticket, onClose }: { ticket: TempPermission | null; onClose: () => void }) {
  return (
    <Drawer title="工单详情" size={720} open={ticket !== null} onClose={onClose} destroyOnHidden>
      {ticket ? (
        <>
          <KeyValue
            columns={2}
            items={[
              { label: '工单号', value: ticket.ticketNo ? <span className="nx-mono">{ticket.ticketNo}</span> : null },
              { label: '状态', value: <StatusTag value={ticket.status} /> },
              { label: '申请人', value: ticket.applicantName },
              { label: '申请人类型', value: ticket.applicantType },
              {
                label: '被授权主体',
                value: `${ticket.subjectName ?? (ticket.subjectId == null ? '本人' : `#${ticket.subjectId}`)}（${
                  SUBJECT_TYPE_TEXT[ticket.subjectType ?? ''] ?? ticket.subjectType ?? '-'
                }）`,
              },
              { label: '授权类型', value: GRANT_TYPE_TEXT[ticket.grantType ?? ''] ?? ticket.grantType },
              { label: '授权内容', value: grantLabel(ticket) },
              { label: '落地位置', value: ticket.grantRef ? <span className="nx-mono">{ticket.grantRef}</span> : null },
              { label: '申请时长', value: humanizeMinutes(ticket.durationMinutes) },
              { label: '风险等级', value: <StatusTag value={ticket.riskLevel} /> },
              { label: '生效时间', value: ticket.effectiveAt ? formatTime(ticket.effectiveAt) : null },
              { label: '到期时间', value: ticket.expireAt ? formatTime(ticket.expireAt) : null },
              {
                label: '剩余时长',
                value: ticket.remainingMinutes == null ? null : humanizeMinutes(ticket.remainingMinutes),
              },
              { label: '审批流', value: ticket.approvalFlowName },
              { label: '自动通过', value: ticket.autoApproved ? '是' : '否' },
              { label: '已发到期提醒', value: ticket.notifiedBefore ? '是' : '否' },
              { label: '回收时间', value: ticket.revokedAt ? formatTime(ticket.revokedAt) : null },
              { label: '回收原因', value: ticket.revokeReason },
              { label: '申请时间', value: ticket.createdAt ? formatTime(ticket.createdAt) : null },
              { label: '最近更新', value: ticket.updatedAt ? formatTime(ticket.updatedAt) : null },
            ]}
          />
          <div style={{ marginTop: 18 }}>
            <Hint>申请事由</Hint>
            <Typography.Paragraph style={{ margin: '6px 0 0', whiteSpace: 'pre-wrap', fontSize: 13 }}>
              {ticket.reason || '-'}
            </Typography.Paragraph>
          </div>
        </>
      ) : null}
    </Drawer>
  );
}

/**
 * 新建 JIT 申请。
 *
 * 三种授权类型的目标字段互斥，提交前按 grantType 只带上对应的那一组 —— antd 默认 preserve
 * 会把切换类型前填过的值留在表单存储里，一并提交会让后端校验到自相矛盾的组合。
 */
function ApplyModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [form] = Form.useForm<ApplyFormValues>();
  const [busy, setBusy] = useState(false);
  const { hasPermission } = useSession();
  // 后端在 TempPermissionService.applyForActor 里对「非本人主体」要求 temp-perm:write。
  // 这里跟着收窄，是为了避免普通员工填完整张表后才收到 403
  const canApplyForOthers = hasPermission('temp-perm:write');
  const grantType = Form.useWatch('grantType', form) ?? 'ROLE';
  const subjectType = Form.useWatch('subjectType', form);

  const submit = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    const body: Record<string, unknown> = {
      grantType: values.grantType,
      subjectType: values.subjectType ?? 'USER',
      subjectId: values.subjectId ?? undefined,
      reason: values.reason.trim(),
      durationMinutes: values.durationMinutes,
      effectiveAt: values.effectiveAt ? values.effectiveAt.format('YYYY-MM-DDTHH:mm:ss') : undefined,
    };
    if (values.grantType === 'ROLE') {
      body.roleId = values.roleId;
    } else if (values.grantType === 'PERMISSION') {
      body.permissionId = values.permissionId;
    } else {
      body.resource = values.resource?.trim();
      body.action = values.action?.trim() || undefined;
    }
    setBusy(true);
    try {
      const created = await post<TempPermission>('/api/v1/temp-permissions', body);
      // 命中自动通过规则时后端会在本次调用内直接完成审批与授权落地，返回的状态未必是 PENDING
      toastSuccess(
        created?.status === 'PENDING'
          ? `已受理，工单号 ${created.ticketNo ?? created.id}`
          : `已受理，工单号 ${created?.ticketNo ?? created?.id}，当前状态 ${created?.status ?? '-'}`,
      );
      onClose();
    } catch {
      // 拦截器已提示，保留表单内容让用户改完重试
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      title="申请临时权限"
      okText="提交申请"
      cancelText="取消"
      confirmLoading={busy}
      onOk={() => void submit()}
      onCancel={onClose}
      width={720}
      destroyOnHidden
      mask={{ closable: false }}
    >
      <Form
        form={form}
        layout="vertical"
        preserve={false}
        initialValues={{ grantType: 'ROLE', subjectType: 'USER', durationMinutes: 480 }}
      >
        <div style={{ marginBottom: 14 }}>
          <Hint>
            风险等级取目标角色 / 权限点自身的等级，审批流按各审批流的命中条件自动匹配，
            两者都不接受申请时指定——否则申请高风险角色时挑一条低风险流程就能绕过审批。
          </Hint>
        </div>
        <Row gutter={16}>
          <Col span={12}>
            <Form.Item
              name="grantType"
              label="授权类型"
              tooltip="角色=直接绑定一个角色；权限点=通过 JIT 载体角色生效的单个权限；资源+动作=通过 PBAC 策略生效"
              rules={[{ required: true, message: '请选择授权类型' }]}
            >
              <Select options={GRANT_TYPE_OPTIONS} />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item
              name="subjectType"
              label="被授权主体类型"
              tooltip={canApplyForOthers
                ? '为自己申请时保持「用户」并留空主体 ID'
                : '代他人 / 用户组 / 服务账号 / Agent 申请属于管理动作，需要「临时权限-编辑」权限点'}
              rules={[{ required: true, message: '请选择主体类型' }]}
            >
              <Select
                disabled={!canApplyForOthers}
                options={canApplyForOthers
                  ? SUBJECT_TYPE_OPTIONS
                  : SUBJECT_TYPE_OPTIONS.filter((option) => option.value === 'USER')}
                onChange={() => form.setFieldValue('subjectId', undefined)}
              />
            </Form.Item>
          </Col>
        </Row>

        {grantType === 'ROLE' ? (
          <Form.Item
            name="roleId"
            label="目标角色"
            rules={[{ required: true, message: '请选择目标角色' }]}
            tooltip="已永久持有该角色、或与该角色存在职责分离冲突的申请会在受理阶段被直接拒绝"
          >
            <RefSelect url="/api/v1/roles" placeholder="选择要临时持有的角色" degradedHint="当前账号没有角色查询权限（role:read），请直接填写角色 ID。" />
          </Form.Item>
        ) : null}

        {grantType === 'PERMISSION' ? (
          <Form.Item name="permissionId" label="目标权限点" rules={[{ required: true, message: '请选择目标权限点' }]}>
            <RefSelect url="/api/v1/permissions" placeholder="选择要临时持有的权限点" degradedHint="当前账号没有权限点查询权限（permission:read），请直接填写权限点 ID。" />
          </Form.Item>
        ) : null}

        {grantType === 'RESOURCE' ? (
          <Row gutter={16}>
            <Col span={16}>
              <Form.Item
                name="resource"
                label="资源标识"
                rules={[{ required: true, message: '请填写资源标识' }, { max: 255, message: '资源标识不能超过 255 字' }]}
              >
                <Input allowClear placeholder="如 db:prod:orders" />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="action" label="动作" tooltip="留空表示全部动作（*）">
                <Input allowClear placeholder="*" />
              </Form.Item>
            </Col>
          </Row>
        ) : null}

        <Row gutter={16}>
          <Col span={12}>
            <Form.Item
              name="durationMinutes"
              label="申请时长（分钟）"
              tooltip="自生效时刻起算，最短 1 分钟、最长 43200 分钟（30 天）；8 小时=480，3 天=4320"
              rules={[{ required: true, message: '请填写申请时长' }]}
            >
              <InputNumber style={{ width: '100%' }} min={1} max={43200} suffix="分钟" />
            </Form.Item>
          </Col>
          <Col span={12}>
            {canApplyForOthers ? (
              <Form.Item name="subjectId" label="被授权主体" tooltip="按名字搜索对应的用户 / 用户组 / 组织 / 服务账号 / Agent。留空表示为当前登录人自己申请；代他人或代其他主体申请时必填">
                <SubjectIdField subjectType={subjectType} placeholder="留空＝本人" />
              </Form.Item>
            ) : (
              <Form.Item label="被授权主体">
                <Hint>只能为自己申请。代他人申请需要「临时权限-编辑」权限点，请找管理员代提。</Hint>
              </Form.Item>
            )}
          </Col>
        </Row>

        <Form.Item name="effectiveAt" label="预约生效时间" tooltip="留空表示审批通过后立即生效">
          <DatePicker style={{ width: '100%' }} showTime format="YYYY-MM-DD HH:mm:ss" placeholder="留空＝通过后立即生效" />
        </Form.Item>

        <Form.Item
          name="reason"
          label="申请理由"
          tooltip="写入审计与审批轨迹，是事后追责的唯一依据"
          rules={[{ required: true, message: '请填写申请理由' }, { max: 512, message: '申请理由不能超过 512 字' }]}
        >
          <Input.TextArea rows={4} maxLength={512} showCount placeholder="为什么需要该权限、要用它做什么、涉及哪个变更单" />
        </Form.Item>
      </Form>
    </Modal>
  );
}

function RenewModal({
  ticket,
  onClose,
  onDone,
}: {
  ticket: TempPermission | null;
  onClose: () => void;
  onDone: () => void;
}) {
  const [form] = Form.useForm<RenewFormValues>();
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    if (!ticket) {
      return;
    }
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setBusy(true);
    try {
      const created = await post<TempPermission>(`/api/v1/temp-permissions/${ticket.id}/renew`, {
        additionalMinutes: values.additionalMinutes,
        reason: values.reason?.trim() || undefined,
      });
      toastSuccess(`续期工单已受理，单号 ${created?.ticketNo ?? created?.id ?? '-'}`);
      onClose();
      onDone();
    } catch {
      // 拦截器已提示
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={ticket !== null}
      title={`续期 · ${ticket?.ticketNo ?? ''}`}
      okText="提交续期"
      cancelText="取消"
      confirmLoading={busy}
      onOk={() => void submit()}
      onCancel={onClose}
      width={520}
      destroyOnHidden
      mask={{ closable: false }}
    >
      <div style={{ marginBottom: 14 }}>
        <Hint>
          续期会另开一张工单重新走审批，新工单的生效时刻接在原到期时刻上，审批期间授权不中断；
          原工单在新授权落地后关闭。
          {ticket?.expireAt ? ` 当前到期时间 ${formatTime(ticket.expireAt)}。` : ''}
        </Hint>
      </div>
      <Form form={form} layout="vertical" preserve={false} initialValues={{ additionalMinutes: 480 }}>
        <Form.Item
          name="additionalMinutes"
          label="续期时长（分钟）"
          tooltip="在当前到期时间基础上追加，最短 1 分钟、最长 43200 分钟（30 天）"
          rules={[{ required: true, message: '请填写续期时长' }]}
        >
          <InputNumber style={{ width: '100%' }} min={1} max={43200} suffix="分钟" />
        </Form.Item>
        <Form.Item name="reason" label="续期理由" rules={[{ max: 512, message: '续期理由不能超过 512 字' }]}>
          <Input.TextArea rows={3} maxLength={512} showCount placeholder="为什么仍需要该权限" />
        </Form.Item>
      </Form>
    </Modal>
  );
}

function CancelModal({
  ticket,
  onClose,
  onDone,
}: {
  ticket: TempPermission | null;
  onClose: () => void;
  onDone: () => Promise<void>;
}) {
  const [form] = Form.useForm<{ reason?: string }>();
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    if (!ticket) {
      return;
    }
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setBusy(true);
    try {
      await post(`/api/v1/temp-permissions/${ticket.id}/cancel`, { comment: values.reason?.trim() || undefined });
      toastSuccess('已撤销');
      onClose();
      await onDone();
    } catch {
      // 拦截器已提示
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={ticket !== null}
      title={`撤销工单 · ${ticket?.ticketNo ?? ''}`}
      okText="确认撤销"
      cancelText="取消"
      confirmLoading={busy}
      okButtonProps={{ danger: true }}
      onOk={() => void submit()}
      onCancel={onClose}
      width={520}
      destroyOnHidden
      mask={{ closable: false }}
    >
      <div style={{ marginBottom: 14 }}>
        <Hint>
          在途工单会连同待办与审批轨迹一起收尾；已生效工单则立即回收授权并置为「已回收」。撤销原因写入审计。
        </Hint>
      </div>
      <Form form={form} layout="vertical" preserve={false}>
        <Form.Item
          name="reason"
          label="撤销原因"
          rules={[{ required: true, message: '请填写撤销原因' }, { max: 512, message: '撤销原因不能超过 512 字' }]}
        >
          <Input.TextArea rows={3} maxLength={512} showCount placeholder="为什么必须立即收回该授权" />
        </Form.Item>
      </Form>
    </Modal>
  );
}

/**
 * 角色 / 权限点 / 审批流的 ID 下拉。
 *
 * 这三个列表分别归 role、permission、approval 模块，申请 JIT 的普通员工一个都没有：
 * 静默拉取，失败就降级成直接填 ID，不能因为拉不到候选项就让申请彻底不可用。
 */
function RefSelect({
  url,
  params,
  value,
  onChange,
  placeholder,
  degradedHint,
}: {
  url: string;
  params?: object;
  value?: number;
  onChange?: (value?: number) => void;
  placeholder?: string;
  degradedHint?: string;
}) {
  const [options, setOptions] = useState<RefOption[]>([]);
  const [loading, setLoading] = useState(false);
  const [degraded, setDegraded] = useState(false);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    get<PageResult<RefOption>>(url, { pageNum: 1, pageSize: 200, ...params }, { silent: true })
      .then((page) => {
        if (alive) {
          setOptions(page?.records ?? []);
          setDegraded(false);
        }
      })
      .catch(() => {
        if (alive) {
          setOptions([]);
          setDegraded(true);
        }
      })
      .finally(() => {
        if (alive) {
          setLoading(false);
        }
      });
    return () => {
      alive = false;
    };
  }, [url, params]);

  if (degraded) {
    return (
      <div>
        <InputNumber
          style={{ width: '100%' }}
          min={1}
          placeholder={placeholder}
          value={value}
          onChange={(next) => onChange?.(next == null ? undefined : Number(next))}
        />
        {degradedHint ? (
          <div style={{ marginTop: 4 }}>
            <Hint>{degradedHint}</Hint>
          </div>
        ) : null}
      </div>
    );
  }

  return (
    <Select
      showSearch
      allowClear
      loading={loading}
      style={{ width: '100%' }}
      placeholder={placeholder}
      optionFilterProp="label"
      value={value}
      onChange={(next) => onChange?.(next == null ? undefined : Number(next))}
      notFoundContent={loading ? '加载中…' : '没有可选项'}
      options={options.map((item) => ({
        value: item.id,
        label: item.code ? `${item.name ?? item.id}（${item.code}）` : String(item.name ?? item.id),
      }))}
    />
  );
}

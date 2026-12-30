import { useCallback, useEffect, useLayoutEffect, useState } from 'react';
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
  Switch,
  Tabs,
  Typography,
  type TableColumnsType,
} from 'antd';
import type { Dayjs } from 'dayjs';
import { emptyPage, get, post, put, del, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { AppMultiSelect, RoleMultiSelect } from '@/components/EntitySelects';
import { OrgMultiTreeSelect, OrgTreeSelect } from '@/components/OrgTreeSelect';
import { PageContainer } from '@/components/PageContainer';
import { PersonMultiSelect } from '@/components/PersonSelect';
import {
  ConfirmAction,
  Hint,
  KeyValue,
  MetricGrid,
  SectionPanel,
  StatusTag,
  TagList,
  Toolbar,
  type MetricItem,
} from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { downloadPostFile } from '@/utils/download';
import { formatTime } from '@/utils/format';

/** com.nexusiam.governance.vo.AccessReviewVO */
interface AccessReview {
  id: number;
  code?: string;
  name?: string;
  scopeType?: string;
  scopeIds?: string;
  scopeNames?: string[];
  reviewerStrategy?: string;
  reviewerIds?: string;
  reviewerNames?: string[];
  durationDays?: number;
  autoRevokeOnTimeout?: boolean;
  status?: string;
  startedAt?: string;
  finishedAt?: string;
  deadline?: string;
  overdue?: boolean;
  totalItems?: number;
  reviewedItems?: number;
  revokedItems?: number;
  completionPercent?: number;
  revokePercent?: number;
  myPendingItems?: number;
  createdBy?: string;
  createdAt?: string;
  updatedAt?: string;
}

/** com.nexusiam.governance.vo.AccessReviewItemVO */
interface AccessReviewItem {
  id: number;
  reviewId?: number;
  subjectType?: string;
  subjectId?: number;
  subjectName?: string;
  grantType?: string;
  grantId?: number;
  grantName?: string;
  orgId?: number;
  appRole?: string;
  grantExpireAt?: string;
  grantStillActive?: boolean;
  reviewerId?: number;
  reviewerName?: string;
  decision?: string;
  decisionLabel?: string;
  comment?: string;
  decidedAt?: string;
  applied?: boolean;
  createdAt?: string;
  updatedAt?: string;
}

/** com.nexusiam.governance.vo.AccessReviewReportVO */
interface ReviewReport {
  reviewId?: number;
  code?: string;
  name?: string;
  scopeType?: string;
  scopeNames?: string[];
  reviewerStrategy?: string;
  status?: string;
  startedAt?: string;
  finishedAt?: string;
  deadline?: string;
  overdue?: boolean;
  durationDays?: number;
  autoRevokeOnTimeout?: boolean;
  totalItems?: number;
  reviewedItems?: number;
  pendingItems?: number;
  keepItems?: number;
  revokeItems?: number;
  modifyItems?: number;
  appliedItems?: number;
  completionPercent?: number;
  revokePercent?: number;
  reviewerProgress?: ReviewerProgress[];
  grantTypeStats?: GrantTypeStat[];
  revokedItemsDetail?: AccessReviewItem[];
  pendingItemsDetail?: AccessReviewItem[];
  generatedAt?: string;
}

interface ReviewerProgress {
  reviewerId?: number;
  reviewerName?: string;
  total?: number;
  decided?: number;
  revoked?: number;
  pending?: number;
  completionPercent?: number;
}

interface GrantTypeStat {
  grantType?: string;
  total?: number;
  revoked?: number;
}

interface ItemQuery {
  keyword?: string;
  decision?: string;
  grantType?: string;
  subjectType?: string;
}

interface ReviewQuery {
  keyword?: string;
  status?: string;
  scopeType?: string;
  reviewerStrategy?: string;
  overdue?: boolean;
}

interface CampaignFormValues {
  code?: string;
  name: string;
  scopeType: string;
  scopeIds?: number[];
  reviewerStrategy: string;
  reviewerIds?: number[];
  durationDays: number;
  autoRevokeOnTimeout?: boolean;
  startImmediately?: boolean;
  snapshotLimit?: number;
  description?: string;
}

interface DecisionFormValues {
  comment?: string;
  modifyExpireAt?: Dayjs;
  modifyOrgId?: number;
}

type Decision = 'KEEP' | 'REVOKE' | 'MODIFY';

const DECISION_OPTIONS = [
  { label: '待处置', value: 'PENDING' },
  { label: '保留', value: 'KEEP' },
  { label: '回收', value: 'REVOKE' },
  { label: '收窄保留', value: 'MODIFY' },
];

const DECISION_MAP = {
  PENDING: { text: '待处置', color: 'warning' },
  KEEP: { text: '保留', color: 'success' },
  REVOKE: { text: '回收', color: 'error' },
  MODIFY: { text: '收窄保留', color: 'processing' },
};

const REVIEW_STATUS_OPTIONS = [
  { label: '草稿', value: 'DRAFT' },
  { label: '进行中', value: 'IN_PROGRESS' },
  { label: '已完成', value: 'COMPLETED' },
  { label: '已作废', value: 'CANCELLED' },
];

const REVIEW_STATUS_MAP = {
  DRAFT: { text: '草稿', color: 'default' },
  IN_PROGRESS: { text: '进行中', color: 'processing' },
  COMPLETED: { text: '已完成', color: 'success' },
  CANCELLED: { text: '已作废', color: 'default' },
};

/** 终态活动后端拒绝修改（AccessReviewService.update 会抛「已结束的活动不可修改」），前端据此隐藏编辑入口。 */
function isFinalStatus(status?: string | null): boolean {
  return status === 'COMPLETED' || status === 'CANCELLED';
}

const SCOPE_TYPE_OPTIONS = [
  { label: '组织（含子组织）', value: 'ORG' },
  { label: '指定角色', value: 'ROLE' },
  { label: '指定应用', value: 'APP' },
  { label: '全租户', value: 'TENANT' },
];

const SCOPE_TYPE_TEXT: Record<string, string> = {
  ORG: '组织（含子组织）',
  ROLE: '指定角色',
  APP: '指定应用',
  TENANT: '全租户',
};

const REVIEWER_STRATEGY_OPTIONS = [
  { label: '主体所属组织负责人', value: 'ORG_LEADER' },
  { label: '角色的组织负责人兜底', value: 'ROLE_OWNER' },
  { label: '应用负责人', value: 'APP_OWNER' },
  { label: '指定审查人', value: 'FIXED_USER' },
];

const REVIEWER_STRATEGY_TEXT: Record<string, string> = {
  ORG_LEADER: '组织负责人',
  ROLE_OWNER: '角色负责人兜底',
  APP_OWNER: '应用负责人',
  FIXED_USER: '指定审查人',
};

const ITEM_GRANT_TYPE_OPTIONS = [
  { label: '角色绑定', value: 'ROLE' },
  { label: '应用授权', value: 'APP' },
];

const ITEM_GRANT_TYPE_TEXT: Record<string, string> = { ROLE: '角色绑定', APP: '应用授权' };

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

/**
 * 打印样式：只保留报告容器可见，否则侧边栏与页签会一起被打出来。
 *
 * <p>打印与 CSV 导出是两条不同的路径：打印是「当场看」的交付物，受页面上「最多 200 条」的限制；
 * 要拿全量名单去归档就用按钮里的「导出明细 CSV」。</p>
 */
const REPORT_PRINT_CSS = `@media print {
  body * { visibility: hidden !important; }
  #nx-review-report, #nx-review-report * { visibility: visible !important; }
  #nx-review-report { position: absolute !important; left: 0; top: 0; width: 100%; }
  .ant-drawer-body { overflow: visible !important; }
}`;

/** 明细里的授权内容：角色绑定看角色名与组织范围，应用授权看应用名与应用内角色。 */
function grantLabel(item: AccessReviewItem): string {
  const name = item.grantName ?? (item.grantId == null ? '-' : `#${item.grantId}`);
  if (item.grantType === 'APP' && item.appRole) {
    return `${name} · ${item.appRole}`;
  }
  return name;
}

function parseIds(raw?: string): number[] {
  return (raw ?? '')
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part !== '')
    .map(Number)
    .filter((id) => Number.isFinite(id));
}

/**
 * 访问审查：两层结构 —— 合规官创建审查活动，活动里的明细按策略分派给审查人处置。
 *
 * <p>「我待复核」与「处置」在后端是 any(...) 的自助端点（审查主力是直属主管与应用负责人，
 * 他们通常不持有任何 review:* 权限点），因此本页路由不挂 permission；活动管理整个页签由
 * review:read 控制显隐，页签内的每个动作再按 review:write / review:delete / review:run 细分。</p>
 */
export default function AccessReviewsPage() {
  const { hasPermission } = useSession();
  const [tab, setTab] = useState('items');

  const items = [
    { key: 'items', label: '我待复核', children: <MyItemsPanel /> },
    ...(hasPermission('review:read')
      ? [{ key: 'campaigns', label: '审查活动', children: <CampaignsPanel /> }]
      : []),
  ];

  return (
    <PageContainer
      title="访问审查"
      description="定期复核「谁持有什么权限」：合规官发起审查活动，审查人逐条给出保留、回收或收窄的结论并留下意见"
    >
      <Tabs activeKey={tab} onChange={setTab} items={items} />
    </PageContainer>
  );
}

function MyItemsPanel() {
  const [metrics, setMetrics] = useState<{ pending: number | null; revoked: number | null; modified: number | null }>({
    pending: null,
    revoked: null,
    modified: null,
  });
  const [detail, setDetail] = useState<AccessReviewItem | null>(null);
  const [target, setTarget] = useState<{ item: AccessReviewItem; decision: Decision } | null>(null);

  const table = usePagedTable<AccessReviewItem, ItemQuery>(
    (query) => get<PageResult<AccessReviewItem>>('/api/v1/access-reviews/my-items', query),
    { pageSize: 20, query: { decision: 'PENDING' } },
  );

  const loadMetrics = useCallback(async () => {
    const total = async (decision: string) => {
      const page = await get<PageResult<AccessReviewItem>>(
        '/api/v1/access-reviews/my-items',
        { decision, pageNum: 1, pageSize: 1 },
        { silent: true },
      );
      return page?.total ?? 0;
    };
    try {
      const [count, revoked, modified] = await Promise.all([
        get<number>('/api/v1/access-reviews/my-items/count'),
        total('REVOKE'),
        total('MODIFY'),
      ]);
      setMetrics({ pending: count ?? 0, revoked, modified });
    } catch {
      setMetrics({ pending: null, revoked: null, modified: null });
    }
  }, []);

  useEffect(() => {
    void loadMetrics();
  }, [loadMetrics]);

  const { reload: reloadTable } = table;

  const reload = useCallback(async () => {
    await Promise.all([reloadTable(), loadMetrics()]);
  }, [reloadTable, loadMetrics]);

  const decide = (item: AccessReviewItem, decision: Decision) => {
    setTarget({ item, decision });
  };

  const columns: TableColumnsType<AccessReviewItem> = [
    {
      title: '持有主体',
      dataIndex: 'subjectName',
      width: 190,
      render: (value: unknown, record) => (
        <Space size={4}>
          <Typography.Link style={{ fontSize: 13 }} onClick={() => setDetail(record)}>
            {String(value ?? (record.subjectId == null ? '-' : `#${record.subjectId}`))}
          </Typography.Link>
          <Hint>{SUBJECT_TYPE_TEXT[record.subjectType ?? ''] ?? record.subjectType}</Hint>
        </Space>
      ),
    },
    {
      title: '授权类型',
      dataIndex: 'grantType',
      width: 100,
      render: (value: unknown) => <Hint>{ITEM_GRANT_TYPE_TEXT[String(value)] ?? String(value ?? '-')}</Hint>,
    },
    { title: '授权内容', dataIndex: 'grantName', width: 220, render: (_: unknown, record) => grantLabel(record) },
    {
      title: '组织范围',
      dataIndex: 'orgId',
      width: 100,
      render: (value: unknown) => (value == null ? <Hint>全租户</Hint> : `#${String(value)}`),
    },
    {
      title: '授权到期',
      dataIndex: 'grantExpireAt',
      width: 170,
      render: (value: unknown) => (value == null ? <Hint>长期</Hint> : formatTime(String(value))),
    },
    {
      title: '当前仍生效',
      dataIndex: 'grantStillActive',
      width: 100,
      render: (value: unknown) =>
        value == null ? (
          <span className="nx-faint">-</span>
        ) : value === true ? (
          <StatusTag value="ACTIVE" />
        ) : (
          <StatusTag value="REVOKED" />
        ),
    },
    { title: '所属活动', dataIndex: 'reviewId', width: 90, render: (value: unknown) => (value == null ? '-' : `#${String(value)}`) },
    {
      title: '结论',
      dataIndex: 'decision',
      width: 100,
      render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={DECISION_MAP} />,
    },
    {
      title: '处置意见',
      dataIndex: 'comment',
      width: 220,
      render: (value: unknown) => (value == null || value === '' ? <span className="nx-faint">-</span> : String(value)),
    },
    { title: '处置时间', dataIndex: 'decidedAt', width: 170, render: (value: unknown) => formatTime(value == null ? null : String(value)) },
    {
      title: '已落地',
      dataIndex: 'applied',
      width: 80,
      render: (value: unknown) => (value === true ? '是' : <Hint>否</Hint>),
    },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 220,
      render: (_: unknown, record) => (
        <Space size={2} wrap>
          <Button type="link" size="small" onClick={() => setDetail(record)}>
            详情
          </Button>
          {record.grantStillActive === false ? (
            <Hint>授权已不在，无需处置</Hint>
          ) : (
            <>
              <Button type="link" size="small" onClick={() => decide(record, 'KEEP')}>
                保留
              </Button>
              <Button type="link" size="small" danger onClick={() => decide(record, 'REVOKE')}>
                回收
              </Button>
              <Button type="link" size="small" onClick={() => decide(record, 'MODIFY')}>
                收窄
              </Button>
            </>
          )}
        </Space>
      ),
    },
  ];

  const metricItems: MetricItem[] = [
    {
      label: '待我复核',
      value: metrics.pending,
      tone: (metrics.pending ?? 0) > 0 ? 'warning' : undefined,
      hint: '仅统计分派给当前登录人、结论仍为待处置的明细',
    },
    { label: '我已回收', value: metrics.revoked, tone: (metrics.revoked ?? 0) > 0 ? 'danger' : undefined },
    { label: '我已收窄', value: metrics.modified },
  ];

  return (
    <>
      <div style={{ marginBottom: 16 }}>
        <MetricGrid items={metricItems} />
      </div>

      <Toolbar>
        <Input.Search
          allowClear
          placeholder="主体名 / 授权名"
          style={{ width: 220 }}
          onSearch={(value) => table.setQuery({ keyword: value || undefined })}
        />
        <Select
          allowClear
          style={{ width: 130 }}
          placeholder="处置结论"
          value={table.query.decision}
          options={DECISION_OPTIONS}
          onChange={(value?: string) => table.setQuery({ decision: value })}
        />
        <Select
          allowClear
          style={{ width: 130 }}
          placeholder="授权类型"
          value={table.query.grantType}
          options={ITEM_GRANT_TYPE_OPTIONS}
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
        <div className="nx-toolbar-spacer" />
        <Hint>结论留空时后端只返回待处置的明细</Hint>
        <Button onClick={() => void reload()}>刷新</Button>
      </Toolbar>

      <DataTable<AccessReviewItem>
        source={table}
        columns={columns}
        // 空列表不等于出错：这一页是所有登录用户都能进的，没有分派给你任何审查条目的人
        // 本来就会一直看到空表。不写清原因，用户会以为是加载失败并反复刷新。
        locale={{
          emptyText: (
            <div className="nx-empty">
              没有待处置的审查条目。这里只列出分派给你本人的明细，
              你不是任何审查活动的审查人时它会一直是空的。
            </div>
          ),
        }}
      />

      <ItemDetailDrawer item={detail} onClose={() => setDetail(null)} />
      <DecisionModal
        target={target}
        onClose={() => setTarget(null)}
        onDone={async () => {
          await reload();
        }}
      />
    </>
  );
}

function ItemDetailDrawer({ item, onClose }: { item: AccessReviewItem | null; onClose: () => void }) {
  return (
    <Drawer title="审查明细详情" size={680} open={item !== null} onClose={onClose} destroyOnHidden>
      {item ? (
        <>
          <KeyValue
            columns={2}
            items={[
              { label: '明细 ID', value: item.id },
              { label: '所属活动', value: item.reviewId == null ? null : `#${item.reviewId}` },
              {
                label: '持有主体',
                value: `${item.subjectName ?? '-'}（${SUBJECT_TYPE_TEXT[item.subjectType ?? ''] ?? item.subjectType ?? '-'}）`,
              },
              { label: '主体 ID', value: item.subjectId },
              { label: '授权类型', value: ITEM_GRANT_TYPE_TEXT[item.grantType ?? ''] ?? item.grantType },
              { label: '授权内容', value: grantLabel(item) },
              { label: '授权行 ID', value: item.grantId },
              { label: '组织生效范围', value: item.orgId == null ? '全租户' : `#${item.orgId}` },
              { label: '应用内角色', value: item.appRole },
              { label: '授权到期', value: item.grantExpireAt ? formatTime(item.grantExpireAt) : '长期' },
              {
                label: '授权当前是否仍生效',
                value:
                  item.grantStillActive == null ? null : item.grantStillActive ? (
                    <StatusTag value="ACTIVE" />
                  ) : (
                    <StatusTag value="REVOKED" />
                  ),
              },
              { label: '审查人', value: item.reviewerName ?? (item.reviewerId == null ? '未分派' : `#${item.reviewerId}`) },
              { label: '处置结论', value: <StatusTag value={item.decision} map={DECISION_MAP} /> },
              { label: '处置时间', value: item.decidedAt ? formatTime(item.decidedAt) : null },
              { label: '处置已落地', value: item.applied ? '是' : '否' },
              { label: '快照时间', value: item.createdAt ? formatTime(item.createdAt) : null },
            ]}
          />
          <div style={{ marginTop: 18 }}>
            <Hint>处置意见</Hint>
            <Typography.Paragraph style={{ margin: '6px 0 0', whiteSpace: 'pre-wrap', fontSize: 13 }}>
              {item.comment || '-'}
            </Typography.Paragraph>
          </div>
        </>
      ) : null}
    </Drawer>
  );
}

/**
 * 处置弹窗：保留 / 回收 / 收窄共用。
 *
 * 回收会真正调用授权模块解绑，收窄会改写授权行的到期时间，两者都不可逆且影响在用权限，
 * 因此一律要求填写意见（保留可留空），MODIFY 还必须给出一个晚于当前时刻的新到期时间。
 */
function DecisionModal({
  target,
  onClose,
  onDone,
}: {
  target: { item: AccessReviewItem; decision: Decision } | null;
  onClose: () => void;
  onDone: () => Promise<void>;
}) {
  const [form] = Form.useForm<DecisionFormValues>();
  const [busy, setBusy] = useState(false);

  const decision = target?.decision;
  const item = target?.item;
  const needExpireAt = decision === 'MODIFY';
  const commentRequired = decision === 'REVOKE' || decision === 'MODIFY';

  const submit = async () => {
    if (!target) {
      return;
    }
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    const body: Record<string, unknown> = {
      decision: target.decision,
      comment: values.comment?.trim() || undefined,
    };
    if (target.decision === 'MODIFY') {
      body.modifyExpireAt = values.modifyExpireAt?.format('YYYY-MM-DDTHH:mm:ss');
      body.modifyOrgId = values.modifyOrgId ?? undefined;
    }
    setBusy(true);
    try {
      await post<AccessReviewItem>(`/api/v1/access-reviews/items/${target.item.id}/decision`, body);
      toastSuccess(`已提交处置：${DECISION_MAP[target.decision].text}`);
      onClose();
      await onDone();
    } catch {
      // 拦截器已提示，保留已填意见让用户改完重试
    } finally {
      setBusy(false);
    }
  };

  const titles: Record<Decision, string> = {
    KEEP: '保留该授权',
    REVOKE: '回收该授权',
    MODIFY: '收窄保留该授权',
  };
  const hints: Record<Decision, string> = {
    KEEP: '结论会写入审查明细并计入报告，明细仍可重复处置以纠正误操作。',
    REVOKE: '回收会立即解除该角色绑定或应用授权，缓存失效、授权审计与领域事件一并触发，操作不可逆。',
    MODIFY: '收窄保留会把授权行的到期时间改写为你给出的新时刻；角色绑定还可以同时收窄组织生效范围。',
  };

  return (
    <Modal
      open={target !== null}
      title={`${decision ? titles[decision] : ''} · ${item ? grantLabel(item) : ''}`}
      okText="提交处置"
      cancelText="取消"
      confirmLoading={busy}
      okButtonProps={{ danger: decision === 'REVOKE' }}
      onOk={() => void submit()}
      onCancel={onClose}
      width={560}
      destroyOnHidden
      mask={{ closable: false }}
    >
      {item ? (
        <div style={{ marginBottom: 14 }}>
          <KeyValue
            columns={2}
            items={[
              { label: '持有主体', value: item.subjectName ?? (item.subjectId == null ? '-' : `#${item.subjectId}`) },
              { label: '授权内容', value: grantLabel(item) },
            ]}
          />
        </div>
      ) : null}
      {decision ? (
        <div style={{ marginBottom: 14 }}>
          <Hint>{hints[decision]}</Hint>
        </div>
      ) : null}
      <Form form={form} layout="vertical" preserve={false}>
        {needExpireAt ? (
          <Row gutter={16}>
            <Col span={14}>
              <Form.Item
                name="modifyExpireAt"
                label="收窄后的到期时间"
                rules={[{ required: true, message: '请选择收窄后的到期时间' }]}
                tooltip="必须晚于当前时刻，到期后由后台自动回收"
              >
                <DatePicker style={{ width: '100%' }} showTime format="YYYY-MM-DD HH:mm:ss" />
              </Form.Item>
            </Col>
            <Col span={10}>
              {item?.grantType === 'ROLE' ? (
                <Form.Item name="modifyOrgId" label="收窄组织范围" tooltip="留空表示不改写组织生效范围">
                  <OrgTreeSelect placeholder="选择组织，可留空" />
                </Form.Item>
              ) : null}
            </Col>
          </Row>
        ) : null}
        <Form.Item
          name="comment"
          label="处置意见"
          rules={[
            ...(commentRequired ? [{ required: true, message: '请填写处置意见' }] : []),
            { max: 512, message: '处置意见不能超过 512 字' },
          ]}
        >
          <Input.TextArea
            rows={4}
            maxLength={512}
            showCount
            placeholder={commentRequired ? '为什么这样处置，是复审报告的合规留痕' : '可留空'}
          />
        </Form.Item>
      </Form>
    </Modal>
  );
}

function CampaignsPanel() {
  const { hasPermission, isPlatformAdmin } = useSession();
  const [metrics, setMetrics] = useState<{ running: number | null; overdue: number | null; done: number | null }>({
    running: null,
    overdue: null,
    done: null,
  });
  const [editing, setEditing] = useState<{ record?: AccessReview } | null>(null);
  const [detailId, setDetailId] = useState<number | null>(null);
  const [itemsOf, setItemsOf] = useState<AccessReview | null>(null);
  const [reportOf, setReportOf] = useState<AccessReview | null>(null);

  const table = usePagedTable<AccessReview, ReviewQuery>(
    (query) => get<PageResult<AccessReview>>('/api/v1/access-reviews', query),
    { pageSize: 20 },
  );

  const loadMetrics = useCallback(async () => {
    const total = async (params: object) => {
      const page = await get<PageResult<AccessReview>>(
        '/api/v1/access-reviews',
        { ...params, pageNum: 1, pageSize: 1 },
        { silent: true },
      );
      return page?.total ?? 0;
    };
    try {
      const [running, overdue, done] = await Promise.all([
        total({ status: 'IN_PROGRESS' }),
        total({ overdue: true }),
        total({ status: 'COMPLETED' }),
      ]);
      setMetrics({ running, overdue, done });
    } catch {
      setMetrics({ running: null, overdue: null, done: null });
    }
  }, []);

  useEffect(() => {
    void loadMetrics();
  }, [loadMetrics]);

  const { reload: reloadTable } = table;

  const reload = useCallback(async () => {
    await Promise.all([reloadTable(), loadMetrics()]);
  }, [reloadTable, loadMetrics]);

  const columns: TableColumnsType<AccessReview> = [
    {
      title: '活动编码',
      dataIndex: 'code',
      width: 170,
      render: (value: unknown, record) => (
        <Typography.Link style={{ fontSize: 13 }} className="nx-mono" onClick={() => setDetailId(record.id)}>
          {String(value ?? `#${record.id}`)}
        </Typography.Link>
      ),
    },
    { title: '活动名称', dataIndex: 'name', width: 200 },
    {
      title: '审查范围',
      dataIndex: 'scopeType',
      width: 220,
      render: (value: unknown, record) => (
        <Space size={4} wrap>
          <Hint>{SCOPE_TYPE_TEXT[String(value)] ?? String(value ?? '-')}</Hint>
          <TagList values={record.scopeNames ?? []} max={2} />
        </Space>
      ),
    },
    {
      title: '审查人策略',
      dataIndex: 'reviewerStrategy',
      width: 130,
      render: (value: unknown) => <Hint>{REVIEWER_STRATEGY_TEXT[String(value)] ?? String(value ?? '-')}</Hint>,
    },
    {
      title: '审查窗口',
      dataIndex: 'durationDays',
      width: 100,
      render: (value: unknown) => (value == null ? '-' : `${String(value)} 天`),
    },
    { title: '审查截止', dataIndex: 'deadline', width: 170, render: (value: unknown) => formatTime(value == null ? null : String(value)) },
    { title: '状态', dataIndex: 'status', width: 100, render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={REVIEW_STATUS_MAP} /> },
    {
      title: '进度',
      dataIndex: 'completionPercent',
      width: 140,
      render: (value: unknown, record) => (
        <Space size={4}>
          <span style={{ fontVariantNumeric: 'tabular-nums' }}>
            {String(record.reviewedItems ?? 0)}/{String(record.totalItems ?? 0)}
          </span>
          <Hint>{value == null ? '-' : `${String(value)}%`}</Hint>
        </Space>
      ),
    },
    {
      title: '回收',
      dataIndex: 'revokedItems',
      width: 120,
      render: (value: unknown, record) => (
        <Space size={4}>
          <span style={{ fontVariantNumeric: 'tabular-nums' }}>{String(value ?? 0)}</span>
          <Hint>{record.revokePercent == null ? '-' : `${String(record.revokePercent)}%`}</Hint>
        </Space>
      ),
    },
    {
      title: '我的待处置',
      dataIndex: 'myPendingItems',
      width: 110,
      render: (value: unknown) =>
        value == null || Number(value) === 0 ? <span className="nx-faint">-</span> : <Hint>{String(value)}</Hint>,
    },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 190,
      render: (_: unknown, record) => (
        <Space size={2} wrap>
          <Button type="link" size="small" onClick={() => setDetailId(record.id)}>
            详情
          </Button>
          <Button type="link" size="small" onClick={() => setItemsOf(record)}>
            条目
          </Button>
          <Button type="link" size="small" onClick={() => setReportOf(record)}>
            报告
          </Button>
        </Space>
      ),
    },
  ];

  const metricItems: MetricItem[] = [
    { label: '进行中', value: metrics.running },
    { label: '已超出审查窗口', value: metrics.overdue, tone: (metrics.overdue ?? 0) > 0 ? 'danger' : undefined },
    { label: '已完成', value: metrics.done },
  ];

  return (
    <>
      <div style={{ marginBottom: 16 }}>
        <MetricGrid items={metricItems} />
      </div>

      <Toolbar>
        <Input.Search
          allowClear
          placeholder="活动名称 / 编码"
          style={{ width: 220 }}
          onSearch={(value) => table.setQuery({ keyword: value || undefined })}
        />
        <Select
          allowClear
          style={{ width: 130 }}
          placeholder="活动状态"
          value={table.query.status}
          options={REVIEW_STATUS_OPTIONS}
          onChange={(value?: string) => table.setQuery({ status: value })}
        />
        <Select
          allowClear
          style={{ width: 160 }}
          placeholder="范围类型"
          value={table.query.scopeType}
          options={SCOPE_TYPE_OPTIONS}
          onChange={(value?: string) => table.setQuery({ scopeType: value })}
        />
        <Select
          allowClear
          style={{ width: 170 }}
          placeholder="审查人策略"
          value={table.query.reviewerStrategy}
          options={REVIEWER_STRATEGY_OPTIONS}
          onChange={(value?: string) => table.setQuery({ reviewerStrategy: value })}
        />
        <div className="nx-toolbar-spacer" />
        {hasPermission('review:run') && isPlatformAdmin ? (
          <ConfirmAction
            type="default"
            title="立即触发一次全量超期扫描？"
            description="跨租户执行，每个活动在自身租户上下文里处置，返回处置了明细的活动数。"
            danger={false}
            onConfirm={async () => {
              const count = await post<number>('/api/v1/access-reviews/overdue-sweep');
              toastSuccess(`扫描完成，处置了 ${count ?? 0} 个活动的逾期明细`);
              await reload();
            }}
          >
            全量超期扫描
          </ConfirmAction>
        ) : null}
        <Button onClick={() => void reload()}>刷新</Button>
        {hasPermission('review:write') ? (
          <Button type="primary" onClick={() => setEditing({})}>
            新建活动
          </Button>
        ) : null}
      </Toolbar>

      <DataTable<AccessReview> source={table} columns={columns} />

      <CampaignFormModal
        editing={editing}
        onClose={() => setEditing(null)}
        onDone={async () => {
          await reload();
        }}
      />
      <CampaignDetailDrawer
        reviewId={detailId}
        onClose={() => setDetailId(null)}
        onEdit={(record) => {
          setDetailId(null);
          setEditing({ record });
        }}
        onChanged={async () => {
          await reload();
        }}
      />
      <CampaignItemsDrawer review={itemsOf} onClose={() => setItemsOf(null)} />
      <ReportDrawer review={reportOf} onClose={() => setReportOf(null)} />
    </>
  );
}

/** 范围与审查人策略在活动开始后不可改：明细是快照时刻的事实，改了报告就失去合规意义。 */
function CampaignFormModal({
  editing,
  onClose,
  onDone,
}: {
  editing: { record?: AccessReview } | null;
  onClose: () => void;
  onDone: () => Promise<void>;
}) {
  const [form] = Form.useForm<CampaignFormValues>();
  const [busy, setBusy] = useState(false);
  const record = editing?.record;
  const scopeType = Form.useWatch('scopeType', form) ?? 'ORG';
  const reviewerStrategy = Form.useWatch('reviewerStrategy', form) ?? 'ORG_LEADER';
  const scopeLocked = record != null && record.status !== 'DRAFT';

  const submit = async () => {
    if (!editing) {
      return;
    }
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    const body: Record<string, unknown> = {
      code: values.code?.trim() || undefined,
      name: values.name.trim(),
      scopeType: values.scopeType,
      scopeIds: values.scopeType === 'TENANT' ? undefined : (values.scopeIds ?? []),
      reviewerStrategy: values.reviewerStrategy,
      reviewerIds: values.reviewerStrategy === 'FIXED_USER' ? (values.reviewerIds ?? []) : undefined,
      durationDays: values.durationDays,
      autoRevokeOnTimeout: values.autoRevokeOnTimeout === true,
      description: values.description?.trim() || undefined,
    };
    if (!record) {
      body.startImmediately = values.startImmediately === true;
      body.snapshotLimit = values.snapshotLimit ?? undefined;
    }
    setBusy(true);
    try {
      if (record) {
        await put<void>(`/api/v1/access-reviews/${record.id}`, body);
        toastSuccess('已保存');
      } else {
        const id = await post<number>('/api/v1/access-reviews', body);
        toastSuccess(
          values.startImmediately === false
            ? `已创建草稿活动 #${id ?? '-'}`
            : `已创建活动 #${id ?? '-'}，授权快照已拍下并通知审查人`,
        );
      }
      onClose();
      await onDone();
    } catch {
      // 拦截器已提示，保留表单内容让用户改完重试
    } finally {
      setBusy(false);
    }
  };

  const initialValues: CampaignFormValues = record
    ? {
        code: record.code,
        name: record.name ?? '',
        scopeType: record.scopeType ?? 'ORG',
        scopeIds: parseIds(record.scopeIds),
        reviewerStrategy: record.reviewerStrategy ?? 'ORG_LEADER',
        reviewerIds: parseIds(record.reviewerIds),
        durationDays: record.durationDays ?? 7,
        autoRevokeOnTimeout: record.autoRevokeOnTimeout === true,
      }
    : {
        name: '',
        scopeType: 'ORG',
        reviewerStrategy: 'ORG_LEADER',
        durationDays: 7,
        autoRevokeOnTimeout: false,
        startImmediately: true,
        snapshotLimit: 20000,
      };

  /**
   * 打开弹窗时把表单 store 对齐到本次应该有的值。
   *
   * <p>不能只靠 {@code <Form initialValues>}。FormStore 由 useForm() 持有、活在本组件里，Modal 的
   * destroyOnHidden 只销毁 {@code <Form>} 而不销毁它，rc-field-form 的 destroyForm 也只清 store、
   * 从不清 initialValues；而 rc-dialog 重开弹窗时 animatedVisible 是由 useEffect 在渲染**之后**才
   * 置位的（DialogWrap 在此之前直接 return null），所以 {@code <Form>} 比本 effect 晚一个 commit
   * 挂载。顺序因此变成：本 effect 先 resetFields()，把 store 填成**上一次**那条活动的 initialValues；
   * 随后 Form 挂载执行 merge(新值, store)，旧 store 会覆盖新值 —— 表现就是「编辑活动 A → 关闭 →
   * 新建活动」时窗口里是 A 的范围、审查人与窗口天数，点保存会把 A 的配置写进一条新活动。</p>
   *
   * <p>{@code preserve={false}} 会让情况更糟而不是更好：字段卸载时 rc-field-form 把它重置成
   * getInitialValue(namePath)（useForm.js:558、566），也就是 FormStore 中**旧**的 initialValues，
   * 等于关窗时主动把上一条活动的数据回填进 store。所以这个表单不挂它。</p>
   *
   * <p>所以让 FormStore 的 initialValues 恒为 {}、本次的值一律用 setFieldsValue 显式写入，结果就与
   * 挂载时序无关了。
   * 用 useLayoutEffect 而非 useEffect：后者在绘制后才跑，会闪一帧旧数据。</p>
   */
  useLayoutEffect(() => {
    if (editing) {
      form.resetFields();
      form.setFieldsValue(initialValues);
    }
  }, [editing, form]);

  return (
    <Modal
      open={editing !== null}
      title={record ? `编辑审查活动 · ${record.name ?? record.id}` : '新建审查活动'}
      okText="保存"
      cancelText="取消"
      confirmLoading={busy}
      onOk={() => void submit()}
      onCancel={onClose}
      width={760}
      destroyOnHidden
      mask={{ closable: false }}
    >
      {scopeLocked ? (
        <div style={{ marginBottom: 14 }}>
          <Hint>
            活动已开始，审查范围与审查人策略不可修改（明细是快照时刻拍下的事实）；这里只能调整审查窗口与超时动作。
          </Hint>
        </div>
      ) : null}
      {/* 不给 initialValues：FormStore 自己会存一份，而 destroyForm 清 store 时不清它，
          留着就会在下次打开时被 merge 回来（详见上面 useLayoutEffect 的说明）。
          值统一由那个 effect 用 setFieldsValue 写入。preserve={false} 与 clearOnDestroy 都不挂：
          两者都在卸载时抹值，而 StrictMode 的模拟卸载正好在回填之后（见 useEditorForm 说明）。 */}
      <Form form={form} layout="vertical">
        <Row gutter={16}>
          <Col span={12}>
            <Form.Item
              name="name"
              label="活动名称"
              rules={[{ required: true, message: '请填写活动名称' }, { max: 128, message: '活动名称不能超过 128 字' }]}
            >
              <Input allowClear placeholder="如 2026 Q3 全租户权限复审" />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="code" label="活动编码" tooltip="租户内唯一；留空按 AR-yyyyMMdd-序号 自动生成">
              <Input allowClear disabled={record != null} placeholder="留空自动生成" />
            </Form.Item>
          </Col>
        </Row>

        <Row gutter={16}>
          <Col span={12}>
            <Form.Item
              name="scopeType"
              label="审查范围类型"
              tooltip="ORG 会连子组织一起拍快照；TENANT 覆盖全租户，注意配合快照上限"
              rules={[{ required: true, message: '请选择审查范围类型' }]}
            >
              <Select
                options={SCOPE_TYPE_OPTIONS}
                disabled={scopeLocked}
                // 切换类型时把已选对象一并清除：组织 ID 被当作角色 ID 提交时快照查询结果为空，
                // 活动详情只显示「暂无明细」，无法看出是范围类型与对象不匹配
                onChange={() => form.setFieldValue('scopeIds', undefined)}
              />
            </Form.Item>
          </Col>
          <Col span={12}>
            {scopeType === 'TENANT' ? (
              <Form.Item label="范围对象">
                <Hint>全租户范围无需指定对象</Hint>
              </Form.Item>
            ) : (
              <Form.Item
                name="scopeIds"
                label={`范围对象（${SCOPE_TYPE_TEXT[scopeType] ?? scopeType}）`}
                // type: 'array' 是必须的：required 对空数组不报错，而后端会指名拒绝空范围
                rules={[{ required: true, type: 'array', min: 1, message: '请选择至少一个范围对象' }]}
                tooltip="按名字搜索后选择，可多选；没有对应查询权限时控件会退回手填 ID 并说明缺哪个权限"
              >
                {scopeType === 'ROLE' ? (
                  <RoleMultiSelect placeholder="选择角色，可多选" disabled={scopeLocked} />
                ) : scopeType === 'APP' ? (
                  <AppMultiSelect placeholder="选择应用，可多选" disabled={scopeLocked} />
                ) : (
                  <OrgMultiTreeSelect placeholder="选择组织，可多选" disabled={scopeLocked} />
                )}
              </Form.Item>
            )}
          </Col>
        </Row>

        <Row gutter={16}>
          <Col span={12}>
            <Form.Item name="reviewerStrategy" label="审查人策略" tooltip="决定每条明细的审查人由谁推导">
              <Select options={REVIEWER_STRATEGY_OPTIONS} disabled={scopeLocked} />
            </Form.Item>
          </Col>
          <Col span={12}>
            {reviewerStrategy === 'FIXED_USER' ? (
              <Form.Item
                name="reviewerIds"
                label="指定审查人"
                // type: 'array'：required 对空数组不报错，空审查人名单会被后端拒绝
                rules={[{ required: true, type: 'array', min: 1, message: '请选择至少一名审查人' }]}
                tooltip="按登录名、姓名或邮箱搜索，可多选；活动开始后审查人已固化在明细上，这里改不动"
              >
                <PersonMultiSelect placeholder="搜索并选择审查人，可多选" disabled={scopeLocked} />
              </Form.Item>
            ) : (
              <Form.Item label="指定审查人">
                <Hint>{REVIEWER_STRATEGY_TEXT[reviewerStrategy] ?? reviewerStrategy}，无需指定</Hint>
              </Form.Item>
            )}
          </Col>
        </Row>

        <Row gutter={16}>
          <Col span={record ? 12 : 8}>
            <Form.Item
              name="durationDays"
              label="审查窗口（天）"
              tooltip="1-365 天；窗口结束仍未决策的明细按下面的超时动作处置"
              rules={[{ required: true, message: '请填写审查窗口' }]}
            >
              <InputNumber style={{ width: '100%' }} min={1} max={365} suffix="天" />
            </Form.Item>
          </Col>
          {record ? null : (
            <Col span={8}>
              <Form.Item
                name="snapshotLimit"
                label="单次快照上限"
                tooltip="避免全租户扫描导致数据库过载；生成明细时可重复调用，只补快照之后新出现的授权"
              >
                <InputNumber style={{ width: '100%' }} min={1} max={200000} />
              </Form.Item>
            </Col>
          )}
          <Col span={record ? 12 : 8}>
            <Form.Item
              name="autoRevokeOnTimeout"
              label="超时按回收处置"
              valuePropName="checked"
              tooltip="开启＝窗口结束时未决策的明细一律回收（fail-closed）；关闭＝按保留收尾"
            >
              <Switch />
            </Form.Item>
          </Col>
        </Row>

        {record ? null : (
          <Form.Item
            name="startImmediately"
            label="创建后立即开始"
            valuePropName="checked"
            tooltip="开启＝创建时立刻拍下当前授权快照、固化审查人并发站内信通知；关闭＝留在草稿，之后在详情里点「生成明细」再开始"
          >
            <Switch />
          </Form.Item>
        )}

        <Form.Item
          name="description"
          label="活动说明"
          tooltip="只拼进发给审查人的通知正文，不落库，因此不会出现在活动详情里"
          rules={[{ max: 512, message: '活动说明不能超过 512 字' }]}
        >
          <Input.TextArea rows={3} maxLength={512} showCount placeholder="本轮复审的背景、要求与截止时间" />
        </Form.Item>
      </Form>
    </Modal>
  );
}

/** 活动驾驶舱：详情 + 全部活动级动作（生成明细、收尾、超期处置、作废、删除、编辑）。 */
function CampaignDetailDrawer({
  reviewId,
  onClose,
  onEdit,
  onChanged,
}: {
  reviewId: number | null;
  onClose: () => void;
  onEdit: (record: AccessReview) => void;
  onChanged: () => Promise<void>;
}) {
  const { hasPermission } = useSession();
  const [review, setReview] = useState<AccessReview | null>(null);
  const [failed, setFailed] = useState(false);
  const [cancelOpen, setCancelOpen] = useState(false);

  useEffect(() => {
    if (reviewId == null) {
      return;
    }
    let alive = true;
    setReview(null);
    setFailed(false);
    get<AccessReview>(`/api/v1/access-reviews/${reviewId}`)
      .then((data) => {
        if (alive) {
          setReview(data ?? null);
        }
      })
      .catch(() => {
        if (alive) {
          setFailed(true);
        }
      });
    return () => {
      alive = false;
    };
  }, [reviewId]);

  const refresh = async () => {
    if (reviewId == null) {
      return;
    }
    const data = await get<AccessReview>(`/api/v1/access-reviews/${reviewId}`);
    setReview(data ?? null);
    await onChanged();
  };

  const run = async (action: () => Promise<unknown>, message: (result: unknown) => string) => {
    const result = await action();
    toastSuccess(message(result));
    await refresh();
  };

  // 后端按状态卡动作：终态不可编辑/生成明细/作废，收尾与超期处置只接受进行中
  const finalStatus = isFinalStatus(review?.status);
  const inProgress = review?.status === 'IN_PROGRESS';

  return (
    <Drawer title="审查活动详情" size={820} open={reviewId !== null} onClose={onClose} destroyOnHidden>
      {failed ? <Hint>无法加载该活动的详情。</Hint> : null}
      {!failed && review == null ? <Hint>加载中…</Hint> : null}
      {review ? (
        <>
          <KeyValue
            columns={2}
            items={[
              { label: '活动编码', value: review.code ? <span className="nx-mono">{review.code}</span> : null },
              { label: '活动名称', value: review.name },
              { label: '状态', value: <StatusTag value={review.status} map={REVIEW_STATUS_MAP} /> },
              { label: '审查范围类型', value: SCOPE_TYPE_TEXT[review.scopeType ?? ''] ?? review.scopeType },
              { label: '范围对象', value: <TagList values={review.scopeNames ?? parseIds(review.scopeIds).map(String)} max={6} /> },
              { label: '审查人策略', value: REVIEWER_STRATEGY_TEXT[review.reviewerStrategy ?? ''] ?? review.reviewerStrategy },
              { label: '审查人', value: <TagList values={review.reviewerNames ?? parseIds(review.reviewerIds).map(String)} max={6} /> },
              { label: '审查窗口', value: review.durationDays == null ? null : `${review.durationDays} 天` },
              { label: '开始时间', value: review.startedAt ? formatTime(review.startedAt) : null },
              { label: '审查截止', value: review.deadline ? formatTime(review.deadline) : null },
              { label: '结束时间', value: review.finishedAt ? formatTime(review.finishedAt) : null },
              {
                label: '是否已超期',
                value: review.overdue ? <StatusTag value="TIMEOUT" map={{ TIMEOUT: { text: '已超期', color: 'error' } }} /> : '未超期',
              },
              { label: '超时动作', value: review.autoRevokeOnTimeout ? '未决策明细一律回收' : '未决策明细按保留收尾' },
              { label: '我的待处置', value: review.myPendingItems },
              { label: '创建人', value: review.createdBy },
              { label: '创建时间', value: review.createdAt ? formatTime(review.createdAt) : null },
            ]}
          />

          <div style={{ marginTop: 20 }}>
            <MetricGrid
              items={[
                { label: '明细总数', value: review.totalItems ?? 0 },
                { label: '已处置', value: review.reviewedItems ?? 0 },
                { label: '已回收', value: review.revokedItems ?? 0 },
                {
                  label: '完成度',
                  value: review.completionPercent == null ? null : `${review.completionPercent}%`,
                },
                {
                  label: '回收率',
                  value: review.revokePercent == null ? null : `${review.revokePercent}%`,
                },
              ]}
              minWidth={120}
            />
          </div>

          <div style={{ marginTop: 20 }}>
            <SectionPanel title="活动操作" description="生成明细可重复调用，只补快照之后新出现的授权，不会覆盖已有决策">
              <Space size={8} wrap>
                {hasPermission('review:write') && !finalStatus ? (
                  <Button size="small" onClick={() => onEdit(review)}>
                    编辑
                  </Button>
                ) : null}
                {hasPermission('review:run') && !finalStatus ? (
                  <ConfirmAction
                    type="default"
                    size="medium"
                    danger={false}
                    title="立即拍下当前授权快照并生成明细？"
                    description="活动会推进到进行中，并向推导出的审查人发送通知。"
                    onConfirm={() =>
                      run(
                        () => post<number>(`/api/v1/access-reviews/${review.id}/items/generate`),
                        (count) => `已生成 ${count ?? 0} 条明细`,
                      )
                    }
                  >
                    生成明细
                  </ConfirmAction>
                ) : null}
                {hasPermission('review:write') && inProgress ? (
                  <ConfirmAction
                    type="default"
                    size="medium"
                    danger={false}
                    title="收尾该审查活动？"
                    description="剩余未决策明细按活动配置的超时动作处置；有明细处置失败时活动会留在进行中。"
                    onConfirm={() =>
                      run(
                        () => post<number>(`/api/v1/access-reviews/${review.id}/close`),
                        (count) => `已收尾，本次自动处置 ${count ?? 0} 条明细`,
                      )
                    }
                  >
                    收尾
                  </ConfirmAction>
                ) : null}
                {hasPermission('review:run') && inProgress ? (
                  <ConfirmAction
                    type="default"
                    size="medium"
                    title="立即执行该活动的超期处置？"
                    description="审查窗口已结束时，把仍未决策的明细按配置的超时动作处置掉；窗口未结束会被拒绝。"
                    onConfirm={() =>
                      run(
                        () => post<number>(`/api/v1/access-reviews/${review.id}/overdue`),
                        (count) => `已处置 ${count ?? 0} 条逾期明细`,
                      )
                    }
                  >
                    超期处置
                  </ConfirmAction>
                ) : null}
                {hasPermission('review:write') && !finalStatus ? (
                  <Button size="small" danger onClick={() => setCancelOpen(true)}>
                    作废
                  </Button>
                ) : null}
                {hasPermission('review:delete') && (review.reviewedItems ?? 0) === 0 ? (
                  <ConfirmAction
                    type="default"
                    size="medium"
                    title="删除该审查活动？"
                    description="未产生任何处置记录时连同明细一起清掉，不留孤儿快照。"
                    onConfirm={async () => {
                      await del<void>(`/api/v1/access-reviews/${review.id}`);
                      toastSuccess('已删除');
                      onClose();
                      await onChanged();
                    }}
                  >
                    删除
                  </ConfirmAction>
                ) : null}
                {finalStatus ? (
                  <Hint>
                    活动已结束，只可回看详情与报告；需要再审一轮请新建活动。
                    {(review.reviewedItems ?? 0) > 0 ? '已产生处置记录属于合规留痕，不可删除。' : ''}
                  </Hint>
                ) : null}
              </Space>
            </SectionPanel>
          </div>
        </>
      ) : null}

      <CancelModal
        open={cancelOpen && review != null}
        review={review}
        onClose={() => setCancelOpen(false)}
        onDone={async () => {
          setCancelOpen(false);
          await refresh();
        }}
      />
    </Drawer>
  );
}

/** 作废保留已做出的处置记录供事后回看，reason 是 @RequestParam 而不是请求体。 */
function CancelModal({
  open,
  review,
  onClose,
  onDone,
}: {
  open: boolean;
  review: AccessReview | null;
  onClose: () => void;
  onDone: () => Promise<void>;
}) {
  const [form] = Form.useForm<{ reason?: string }>();
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    if (!review) {
      return;
    }
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setBusy(true);
    try {
      await post<void>(`/api/v1/access-reviews/${review.id}/cancel`, undefined, {
        params: { reason: values.reason?.trim() || undefined },
      });
      toastSuccess('已作废');
      await onDone();
    } catch {
      // 拦截器已提示
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      title={`作废审查活动 · ${review?.name ?? ''}`}
      okText="确认作废"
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
        <Hint>作废后明细不再可处置，但已做出的处置记录会保留供事后回看。</Hint>
      </div>
      <Form form={form} layout="vertical" preserve={false}>
        <Form.Item
          name="reason"
          label="作废原因"
          rules={[{ required: true, message: '请填写作废原因' }, { max: 512, message: '作废原因不能超过 512 字' }]}
        >
          <Input.TextArea rows={3} maxLength={512} showCount placeholder="为什么中止本轮审查" />
        </Form.Item>
      </Form>
    </Modal>
  );
}

/** 活动下的全部明细（管理视角）：只读，处置请审查人在「我待复核」里做。 */
function CampaignItemsDrawer({ review, onClose }: { review: AccessReview | null; onClose: () => void }) {
  const reviewId = review?.id;

  const table = usePagedTable<AccessReviewItem, ItemQuery>(
    async (query) => {
      if (reviewId == null) {
        return emptyPage<AccessReviewItem>();
      }
      return get<PageResult<AccessReviewItem>>(`/api/v1/access-reviews/${reviewId}/items`, query);
    },
    { manual: true, pageSize: 20, query: { decision: 'PENDING' } },
  );

  // 切换到另一场评审时回到第 1 页，但保留已生效的筛选：setQuery 的空补丁只重置页码，
  // 换 resetQuery 会把 decision=PENDING 之类的条件一并清掉。
  // 请求由 usePagedTable 发出，依赖里不放 reload —— 它的引用随页码变化，加入后翻页会发出两次请求。
  useEffect(() => {
    if (reviewId != null) {
      table.setQuery({});
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reviewId]);

  const columns: TableColumnsType<AccessReviewItem> = [
    {
      title: '持有主体',
      dataIndex: 'subjectName',
      width: 180,
      render: (value: unknown, record) => (
        <Space size={4}>
          <span>{String(value ?? (record.subjectId == null ? '-' : `#${record.subjectId}`))}</span>
          <Hint>{SUBJECT_TYPE_TEXT[record.subjectType ?? ''] ?? record.subjectType}</Hint>
        </Space>
      ),
    },
    {
      title: '授权类型',
      dataIndex: 'grantType',
      width: 100,
      render: (value: unknown) => <Hint>{ITEM_GRANT_TYPE_TEXT[String(value)] ?? String(value ?? '-')}</Hint>,
    },
    { title: '授权内容', dataIndex: 'grantName', width: 200, render: (_: unknown, record) => grantLabel(record) },
    { title: '审查人', dataIndex: 'reviewerName', width: 130, render: (value: unknown) => String(value ?? '未分派') },
    {
      title: '结论',
      dataIndex: 'decision',
      width: 100,
      render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={DECISION_MAP} />,
    },
    {
      title: '处置意见',
      dataIndex: 'comment',
      width: 220,
      render: (value: unknown) => (value == null || value === '' ? <span className="nx-faint">-</span> : String(value)),
    },
    { title: '处置时间', dataIndex: 'decidedAt', width: 170, render: (value: unknown) => formatTime(value == null ? null : String(value)) },
    { title: '已落地', dataIndex: 'applied', width: 80, render: (value: unknown) => (value === true ? '是' : <Hint>否</Hint>) },
  ];

  return (
    <Drawer
      title={review ? `审查明细 · ${review.name ?? review.id}` : '审查明细'}
      size={1080}
      open={review !== null}
      onClose={onClose}
      destroyOnHidden
    >
      <Toolbar>
        <Input.Search
          allowClear
          placeholder="主体名 / 授权名"
          style={{ width: 220 }}
          onSearch={(value) => table.setQuery({ keyword: value || undefined })}
        />
        <Select
          allowClear
          style={{ width: 130 }}
          placeholder="处置结论"
          value={table.query.decision}
          options={DECISION_OPTIONS}
          onChange={(value?: string) => table.setQuery({ decision: value })}
        />
        <Select
          allowClear
          style={{ width: 130 }}
          placeholder="授权类型"
          value={table.query.grantType}
          options={ITEM_GRANT_TYPE_OPTIONS}
          onChange={(value?: string) => table.setQuery({ grantType: value })}
        />
        <div className="nx-toolbar-spacer" />
        <Hint>这里可以看全活动、看别人处置了什么；处置动作请审查人自己在「我待复核」里做</Hint>
      </Toolbar>

      <DataTable<AccessReviewItem> source={table} columns={columns} />
    </Drawer>
  );
}

/**
 * 审查报告：合规交付物。
 *
 * <p>两条交付途径，面向两种场景：<b>导出 CSV</b> 走 {@code POST /{id}/export}，拿的是整场审查的
 * 全量明细（不受下面两张表「最多 200 条」的限制），适合交给外审或归档；<b>打印 / 另存为 PDF</b>
 * 走浏览器打印，靠一段打印样式把侧边栏与页签排除掉，只留报告本体，适合开会时当场展示。</p>
 *
 * <p>导出按钮按 {@code review:export} 控制：可查看进度不等于可导出全租户的权限矩阵。</p>
 */
function ReportDrawer({ review, onClose }: { review: AccessReview | null; onClose: () => void }) {
  const reviewId = review?.id;
  const { hasPermission } = useSession();
  const canExport = hasPermission('review:export');
  const [report, setReport] = useState<ReviewReport | null>(null);
  const [failed, setFailed] = useState(false);
  const [exporting, setExporting] = useState(false);

  const load = useCallback(async () => {
    if (reviewId == null) {
      return;
    }
    setReport(null);
    setFailed(false);
    try {
      const data = await get<ReviewReport>(`/api/v1/access-reviews/${reviewId}/report`);
      setReport(data ?? null);
    } catch {
      setFailed(true);
    }
  }, [reviewId]);

  useEffect(() => {
    void load();
  }, [load]);

  const exportCsv = async () => {
    if (reviewId == null) {
      return;
    }
    setExporting(true);
    try {
      // 该端点返回 text/csv 而不是 R<T> 信封，必须走 blob；用 POST 是为了不让活动编码进访问日志
      await downloadPostFile(`/api/v1/access-reviews/${reviewId}/export`, undefined,
        `access-review-${review?.code ?? reviewId}.csv`);
      toastSuccess('已导出审查明细');
    } catch {
      // 拦截器与 downloadFile 已分别提示（网络错误 / JSON 错误信封）
    } finally {
      setExporting(false);
    }
  };

  const reviewerColumns: TableColumnsType<ReviewerProgress> = [
    { title: '审查人', dataIndex: 'reviewerName', width: 160, render: (value: unknown, record) => String(value ?? (record.reviewerId == null ? '未分派' : `#${record.reviewerId}`)) },
    { title: '分派明细', dataIndex: 'total', width: 100 },
    { title: '已处置', dataIndex: 'decided', width: 100 },
    { title: '待处置', dataIndex: 'pending', width: 100 },
    { title: '已回收', dataIndex: 'revoked', width: 100 },
    { title: '完成度', dataIndex: 'completionPercent', width: 100, render: (value: unknown) => (value == null ? '-' : `${String(value)}%`) },
  ];

  const grantColumns: TableColumnsType<GrantTypeStat> = [
    {
      title: '授权类型',
      dataIndex: 'grantType',
      width: 140,
      render: (value: unknown) => ITEM_GRANT_TYPE_TEXT[String(value)] ?? String(value ?? '-'),
    },
    { title: '明细数', dataIndex: 'total', width: 120 },
    { title: '已回收', dataIndex: 'revoked', width: 120 },
  ];

  const itemColumns: TableColumnsType<AccessReviewItem> = [
    {
      title: '持有主体',
      dataIndex: 'subjectName',
      width: 170,
      render: (value: unknown, record) => (
        <Space size={4}>
          <span>{String(value ?? (record.subjectId == null ? '-' : `#${record.subjectId}`))}</span>
          <Hint>{SUBJECT_TYPE_TEXT[record.subjectType ?? ''] ?? record.subjectType}</Hint>
        </Space>
      ),
    },
    {
      title: '授权类型',
      dataIndex: 'grantType',
      width: 100,
      render: (value: unknown) => <Hint>{ITEM_GRANT_TYPE_TEXT[String(value)] ?? String(value ?? '-')}</Hint>,
    },
    { title: '授权内容', dataIndex: 'grantName', width: 200, render: (_: unknown, record) => grantLabel(record) },
    { title: '审查人', dataIndex: 'reviewerName', width: 130, render: (value: unknown) => String(value ?? '未分派') },
    {
      title: '结论',
      dataIndex: 'decision',
      width: 100,
      render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={DECISION_MAP} />,
    },
    {
      title: '处置意见',
      dataIndex: 'comment',
      width: 200,
      render: (value: unknown) => (value == null || value === '' ? <span className="nx-faint">-</span> : String(value)),
    },
    { title: '处置时间', dataIndex: 'decidedAt', width: 170, render: (value: unknown) => formatTime(value == null ? null : String(value)) },
  ];

  return (
    <Drawer
      title={review ? `审查报告 · ${review.name ?? review.id}` : '审查报告'}
      size={1080}
      open={review !== null}
      onClose={onClose}
      destroyOnHidden
      extra={
        <Space size={8}>
          <Button size="small" onClick={() => void load()}>
            刷新
          </Button>
          <Button
            size="small"
            loading={exporting}
            disabled={reviewId == null || !canExport}
            title={canExport ? undefined : '需要 review:export 权限点'}
            onClick={() => void exportCsv()}
          >
            导出明细 CSV
          </Button>
          <Button size="small" type="primary" disabled={report == null} onClick={() => window.print()}>
            打印 / 另存为 PDF
          </Button>
        </Space>
      }
    >
      <style>{REPORT_PRINT_CSS}</style>
      {failed ? <Hint>无法生成该活动的报告。</Hint> : null}
      {!failed && report == null ? <Hint>报告生成中…</Hint> : null}
      {report ? (
        <div id="nx-review-report">
          <KeyValue
            columns={3}
            items={[
              { label: '活动编码', value: report.code ? <span className="nx-mono">{report.code}</span> : null },
              { label: '活动名称', value: report.name },
              { label: '活动状态', value: <StatusTag value={report.status} map={REVIEW_STATUS_MAP} /> },
              { label: '审查范围', value: SCOPE_TYPE_TEXT[report.scopeType ?? ''] ?? report.scopeType },
              { label: '范围对象', value: <TagList values={report.scopeNames ?? []} max={6} /> },
              { label: '审查人策略', value: REVIEWER_STRATEGY_TEXT[report.reviewerStrategy ?? ''] ?? report.reviewerStrategy },
              { label: '开始时间', value: report.startedAt ? formatTime(report.startedAt) : null },
              { label: '审查截止', value: report.deadline ? formatTime(report.deadline) : null },
              { label: '结束时间', value: report.finishedAt ? formatTime(report.finishedAt) : null },
              { label: '审查窗口', value: report.durationDays == null ? null : `${report.durationDays} 天` },
              { label: '超时动作', value: report.autoRevokeOnTimeout ? '未决策一律回收' : '未决策按保留收尾' },
              { label: '是否超期', value: report.overdue ? '已超出审查窗口' : '未超期' },
              { label: '报告生成时刻', value: report.generatedAt ? formatTime(report.generatedAt) : null },
            ]}
          />

          <div style={{ marginTop: 18 }}>
            <MetricGrid
              items={[
                { label: '明细总数', value: report.totalItems ?? 0 },
                { label: '已处置', value: report.reviewedItems ?? 0 },
                { label: '待处置', value: report.pendingItems ?? 0, tone: (report.pendingItems ?? 0) > 0 ? 'warning' : undefined },
                { label: '保留', value: report.keepItems ?? 0 },
                { label: '回收', value: report.revokeItems ?? 0, tone: (report.revokeItems ?? 0) > 0 ? 'danger' : undefined },
                { label: '收窄保留', value: report.modifyItems ?? 0 },
                { label: '已落地', value: report.appliedItems ?? 0 },
                { label: '完成度', value: `${report.completionPercent ?? 0}%` },
                { label: '回收率', value: report.revokePercent == null ? null : `${report.revokePercent}%` },
              ]}
              minWidth={120}
            />
          </div>

          <div style={{ marginTop: 20 }}>
            <SectionPanel title="按审查人分组的进度" description="谁审了多少、还剩多少、收掉了多少">
              <DataTable<ReviewerProgress>
                rowKey={(record) => String(record.reviewerId ?? record.reviewerName ?? '-')}
                size="small"
                source={{ records: report.reviewerProgress ?? [], loading: false, pagination: false }}
                columns={reviewerColumns}
              />
            </SectionPanel>
          </div>

          <div style={{ marginTop: 16 }}>
            <SectionPanel title="按授权类型分组的处置情况">
              <DataTable<GrantTypeStat>
                rowKey={(record) => String(record.grantType ?? '-')}
                size="small"
                source={{ records: report.grantTypeStats ?? [], loading: false, pagination: false }}
                columns={grantColumns}
              />
            </SectionPanel>
          </div>

          <div style={{ marginTop: 16 }}>
            <SectionPanel title="回收 / 收窄清单" description="本轮审查真正动过的授权">
              <DataTable<AccessReviewItem>
                size="small"
                source={{ records: report.revokedItemsDetail ?? [], loading: false, pagination: false }}
                columns={itemColumns}
              />
            </SectionPanel>
          </div>

          <div style={{ marginTop: 16 }}>
            <SectionPanel title="仍未处置清单" description="最多返回 200 条，可直接用于催办">
              <DataTable<AccessReviewItem>
                size="small"
                source={{ records: report.pendingItemsDetail ?? [], loading: false, pagination: false }}
                columns={itemColumns}
              />
            </SectionPanel>
          </div>
        </div>
      ) : null}
    </Drawer>
  );
}

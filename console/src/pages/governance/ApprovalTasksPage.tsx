import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { MinusCircleOutlined, StopOutlined } from '@ant-design/icons';
import {
  Button,
  Drawer,
  Form,
  Input,
  Modal,
  Select,
  Space,
  Steps,
  Tabs,
  Timeline,
  Typography,
  type TableColumnsType,
} from 'antd';
import { get, post, reasonOf, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { PageContainer } from '@/components/PageContainer';
import { isForbidden } from '@/components/optionSource';
import { PersonSelect } from '@/components/PersonSelect';
import {
  Hint,
  KeyValue,
  MetricGrid,
  StatusTag,
  TagList,
  Toolbar,
  type MetricItem,
} from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';

/** com.nexusiam.governance.vo.ApprovalTodoVO */
interface ApprovalTodo {
  id: number;
  taskId: number;
  step?: number;
  stepName?: string;
  approverId?: number;
  approveMode?: string;
  status?: string;
  dueAt?: string;
  overdue?: boolean;
  createdAt?: string;
  actedAt?: string;
  businessType?: string;
  businessId?: number;
  businessNo?: string;
  title?: string;
  summary?: string;
  applicantId?: number;
  applicantName?: string;
  taskStatus?: string;
  linkUrl?: string;
}

/** com.nexusiam.governance.vo.ApprovalTaskVO */
interface ApprovalTask {
  id: number;
  flowId?: number;
  flowName?: string;
  businessType?: string;
  businessId?: number;
  businessNo?: string;
  applicantId?: number;
  applicantName?: string;
  currentStep?: number;
  totalSteps?: number;
  currentStepName?: string;
  pendingApproverIds?: number[];
  pendingApproverNames?: string[];
  approveMode?: string;
  nodes?: ApprovalNode[];
  status?: string;
  dueAt?: string;
  overdue?: boolean;
  finishedAt?: string;
  createdAt?: string;
  updatedAt?: string;
}

/** com.nexusiam.governance.vo.ApprovalNodeSnapshot */
interface ApprovalNode {
  step?: number;
  name?: string;
  approveMode?: string;
  approverIds?: number[];
  approverNames?: string[];
  dueAt?: string;
  outcome?: string;
}

/** com.nexusiam.governance.vo.ApprovalRecordVO */
interface ApprovalRecord {
  id: number;
  step?: number;
  stepName?: string;
  approverId?: number;
  approverName?: string;
  action?: string;
  actionLabel?: string;
  comment?: string;
  actedAt?: string;
}

interface TodoQuery {
  status?: string;
  businessType?: string;
  overdue?: boolean;
}

interface TaskQuery {
  status?: string;
  businessType?: string;
  overdue?: boolean;
}

const BUSINESS_TYPE_OPTIONS = [
  { label: '临时权限', value: 'TEMP_PERMISSION' },
  { label: '访问审查', value: 'ACCESS_REVIEW' },
  { label: '角色变更', value: 'ROLE_CHANGE' },
];

const BUSINESS_TYPE_TEXT: Record<string, string> = {
  TEMP_PERMISSION: '临时权限',
  ACCESS_REVIEW: '访问审查',
  ROLE_CHANGE: '角色变更',
};

const TODO_STATUS_OPTIONS = [
  { label: '待处理', value: 'PENDING' },
  { label: '已处理', value: 'DONE' },
  { label: '已失效', value: 'EXPIRED' },
];

const TASK_STATUS_OPTIONS = [
  { label: '审批中', value: 'PENDING' },
  { label: '已通过', value: 'APPROVED' },
  { label: '已驳回', value: 'REJECTED' },
  { label: '已超时', value: 'TIMEOUT' },
  { label: '已取消', value: 'CANCELLED' },
];

/** StatusTag 内置映射里没有 TIMEOUT / DONE / 节点结论，用 map 补齐 */
const TASK_STATUS_MAP = { TIMEOUT: { text: '已超时', color: 'error' } };
const TODO_STATUS_MAP = { DONE: { text: '已处理', color: 'success' }, EXPIRED: { text: '已失效', color: 'default' } };
const NODE_OUTCOME_MAP = {
  SKIPPED: { text: '已跳过', color: 'default' },
  AUTO_APPROVED: { text: '自动通过', color: 'success' },
  TIMEOUT: { text: '已超时', color: 'error' },
};

const APPROVE_MODE_TEXT: Record<string, string> = { ANY: '或签', ALL: '会签' };

/**
 * 节点 outcome → Steps 状态。
 *
 * PENDING 刻意不在表内：它由「是否为当前级」的判断决定，而不是渲染为固定的等待态。
 * 同一个 PENDING 快照中既有正在等待处理的那一级，也有尚未轮到的后续几级。
 */
const NODE_STEP_STATUS: Record<string, 'finish' | 'error' | 'wait'> = {
  APPROVED: 'finish',
  AUTO_APPROVED: 'finish',
  REJECTED: 'error',
  TIMEOUT: 'error',
  SKIPPED: 'wait',
  CANCELLED: 'wait',
};

/**
 * 跳过与取消都落到灰色 wait，而灰圈本身在 Steps 里的意思是「还没轮到」。
 * 换一枚图标把「这一级不审了」和「这一级还没到」分开 —— 审批链上这两件事的后果完全不同。
 */
const NODE_STEP_ICON: Record<string, ReactNode> = {
  SKIPPED: <MinusCircleOutlined />,
  CANCELLED: <StopOutlined />,
};

const RECORD_COLOR: Record<string, string> = {
  APPROVE: 'green',
  REJECT: 'red',
  TIMEOUT: 'red',
  TRANSFER: 'gray',
  COMMENT: 'gray',
  AUTO: 'gray',
};

const OVERDUE_OPTIONS = [
  { label: '仅看超时', value: 'true' },
  { label: '排除超时', value: 'false' },
];

/**
 * 审批处置：主体是「我的待办」，管理员另有一个全量实例检索页签。
 *
 * <p>待办与决策端点在后端 ApiAccessRules 里是 any(...)，任何登录用户都能处理分派给自己的单据，
 * 因此本页路由刻意不挂 permission；而 /api/v1/approval-tasks 的列表、详情与轨迹在控制器里
 * 要求 approval:read，全量页签与轨迹时间线都按这个口径降级。</p>
 */
export default function ApprovalTasksPage() {
  const { hasPermission } = useSession();
  const [tab, setTab] = useState('todos');

  const items = [
    { key: 'todos', label: '我的待办', children: <TodosPanel /> },
    ...(hasPermission('approval:read')
      ? [{ key: 'all', label: '全部审批实例', children: <TasksPanel /> }]
      : []),
  ];

  return (
    <PageContainer
      title="审批处置"
      description="处理分派给自己的审批待办；通过、驳回、转办、加签都会写入不可变更的审批轨迹"
    >
      <Tabs activeKey={tab} onChange={setTab} items={items} />
    </PageContainer>
  );
}

function TodosPanel() {
  const [metrics, setMetrics] = useState<{ pending: number | null; overdue: number | null }>({
    pending: null,
    overdue: null,
  });
  const [overdueFilter, setOverdueFilter] = useState<string | undefined>();
  const [detail, setDetail] = useState<ApprovalTodo | null>(null);
  const [decision, setDecision] = useState<{ kind: 'approve' | 'reject'; todo: ApprovalTodo } | null>(null);
  const [transfer, setTransfer] = useState<{ kind: 'delegate' | 'add-approver'; todo: ApprovalTodo } | null>(null);

  const table = usePagedTable<ApprovalTodo, TodoQuery>(
    (query) => get<PageResult<ApprovalTodo>>('/api/v1/approval-tasks/todos', query),
    { pageSize: 20, query: { status: 'PENDING' } },
  );

  const loadMetrics = useCallback(async () => {
    try {
      setMetrics((previous) => ({ ...previous, pending: null }));
      const count = await get<number>('/api/v1/approval-tasks/todos/count');
      const overduePage = await get<PageResult<ApprovalTodo>>('/api/v1/approval-tasks/todos', {
        status: 'PENDING',
        overdue: true,
        pageNum: 1,
        pageSize: 1,
      });
      setMetrics({ pending: count ?? 0, overdue: overduePage?.total ?? 0 });
    } catch {
      // 指标取不到时渲染成破折号，不影响下面的待办列表
      setMetrics({ pending: null, overdue: null });
    }
  }, []);

  useEffect(() => {
    void loadMetrics();
  }, [loadMetrics]);

  const act = async (kind: 'approve' | 'reject' | 'delegate' | 'add-approver' | 'withdraw', todo: ApprovalTodo, body: unknown) => {
    await post(`/api/v1/approval-tasks/${todo.taskId}/${kind}`, body);
    await Promise.all([table.reload(), loadMetrics()]);
  };

  const columns: TableColumnsType<ApprovalTodo> = [
    {
      title: '待办',
      dataIndex: 'title',
      render: (value: unknown, record) => (
        <Space size={6} align="center" wrap>
          <Typography.Link style={{ fontSize: 13 }} onClick={() => setDetail(record)}>
            {String(value ?? record.businessNo ?? `单据 #${record.taskId}`)}
          </Typography.Link>
          {record.overdue ? <StatusTag value="TIMEOUT" map={TASK_STATUS_MAP} /> : null}
        </Space>
      ),
    },
    {
      title: '单号',
      dataIndex: 'businessNo',
      width: 180,
      render: (value: unknown) =>
        value == null || value === '' ? (
          <span className="nx-faint">-</span>
        ) : (
          <span className="nx-mono">{String(value)}</span>
        ),
    },
    {
      title: '业务类型',
      dataIndex: 'businessType',
      width: 100,
      render: (value: unknown) => <Hint>{BUSINESS_TYPE_TEXT[String(value)] ?? String(value ?? '-')}</Hint>,
    },
    { title: '申请人', dataIndex: 'applicantName', width: 120 },
    {
      title: '当前节点',
      dataIndex: 'stepName',
      width: 150,
      render: (value: unknown, record) => (
        <span>
          {record.step == null ? '' : `第 ${record.step} 级 · `}
          {String(value ?? '-')}
        </span>
      ),
    },
    {
      title: '签署方式',
      dataIndex: 'approveMode',
      width: 90,
      render: (value: unknown) => <Hint>{APPROVE_MODE_TEXT[String(value)] ?? String(value ?? '-')}</Hint>,
    },
    { title: '截止时间', dataIndex: 'dueAt', width: 170, render: (value: unknown) => formatTime(value == null ? null : String(value)) },
    { title: '待办状态', dataIndex: 'status', width: 100, render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={TODO_STATUS_MAP} /> },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 280,
      render: (_: unknown, record) =>
        record.status === 'PENDING' ? (
          <Space size={2} wrap>
            <Button type="link" size="small" onClick={() => setDetail(record)}>
              详情
            </Button>
            <Button type="link" size="small" onClick={() => setDecision({ kind: 'approve', todo: record })}>
              通过
            </Button>
            <Button type="link" size="small" danger onClick={() => setDecision({ kind: 'reject', todo: record })}>
              驳回
            </Button>
            <Button type="link" size="small" onClick={() => setTransfer({ kind: 'delegate', todo: record })}>
              转办
            </Button>
            <Button type="link" size="small" onClick={() => setTransfer({ kind: 'add-approver', todo: record })}>
              加签
            </Button>
          </Space>
        ) : (
          <Button type="link" size="small" onClick={() => setDetail(record)}>
            详情
          </Button>
        ),
    },
  ];

  const metricItems: MetricItem[] = [
    {
      label: '待我审批',
      value: metrics.pending,
      tone: (metrics.pending ?? 0) > 0 ? 'warning' : undefined,
      hint: '仅统计当前登录人名下未处理的待办',
    },
    {
      label: '其中已超时',
      value: metrics.overdue,
      tone: (metrics.overdue ?? 0) > 0 ? 'danger' : undefined,
      hint: '超过节点截止时间仍未处理',
    },
  ];

  return (
    <>
      <div style={{ marginBottom: 16 }}>
        <MetricGrid items={metricItems} />
      </div>

      <Toolbar>
        <Select
          allowClear
          style={{ width: 130 }}
          placeholder="待办状态"
          value={table.query.status}
          options={TODO_STATUS_OPTIONS}
          onChange={(value?: string) => table.setQuery({ status: value })}
        />
        <Select
          allowClear
          style={{ width: 140 }}
          placeholder="业务类型"
          value={table.query.businessType}
          options={BUSINESS_TYPE_OPTIONS}
          onChange={(value?: string) => table.setQuery({ businessType: value })}
        />
        <Select
          allowClear
          style={{ width: 130 }}
          placeholder="超时情况"
          value={overdueFilter}
          options={OVERDUE_OPTIONS}
          onChange={(value?: string) => {
            setOverdueFilter(value);
            table.setQuery({ overdue: value == null ? undefined : value === 'true' });
          }}
        />
        <div className="nx-toolbar-spacer" />
        {/* 列表和指标一起刷：只刷指标的话，数字变了而下面那几行待办还是旧的 */}
        <Button loading={table.loading} onClick={() => void Promise.all([table.reload(), loadMetrics()])}>
          刷新
        </Button>
      </Toolbar>

      <DataTable<ApprovalTodo> source={table} columns={columns} />

      <Drawer title="待办详情" size={720} open={detail !== null} onClose={() => setDetail(null)} destroyOnHidden>
        {detail ? (
          <>
            <KeyValue
              columns={2}
              items={[
                { label: '待办标题', value: detail.title },
                { label: '业务单号', value: detail.businessNo ? <span className="nx-mono">{detail.businessNo}</span> : null },
                { label: '业务类型', value: BUSINESS_TYPE_TEXT[detail.businessType ?? ''] ?? detail.businessType },
                { label: '申请人', value: detail.applicantName },
                { label: '当前节点', value: detail.step == null ? detail.stepName : `第 ${detail.step} 级 · ${detail.stepName ?? '-'}` },
                { label: '签署方式', value: APPROVE_MODE_TEXT[detail.approveMode ?? ''] ?? detail.approveMode },
                { label: '待办状态', value: <StatusTag value={detail.status} map={TODO_STATUS_MAP} /> },
                { label: '实例状态', value: <StatusTag value={detail.taskStatus} map={TASK_STATUS_MAP} /> },
                { label: '截止时间', value: detail.dueAt ? formatTime(detail.dueAt) : null },
                { label: '处理时间', value: detail.actedAt ? formatTime(detail.actedAt) : null },
                { label: '创建时间', value: detail.createdAt ? formatTime(detail.createdAt) : null },
                {
                  label: '单据链接',
                  value: detail.linkUrl ? <Typography.Link href={detail.linkUrl}>{detail.linkUrl}</Typography.Link> : null,
                },
              ]}
            />
            {detail.summary ? (
              <div style={{ marginTop: 16 }}>
                <Hint>申请事由摘要</Hint>
                <Typography.Paragraph style={{ margin: '6px 0 0', whiteSpace: 'pre-wrap', fontSize: 13 }}>
                  {detail.summary}
                </Typography.Paragraph>
              </div>
            ) : null}
            <div style={{ marginTop: 20 }}>
              <Hint>审批流转记录</Hint>
              <div style={{ marginTop: 10 }}>
                <RecordsTimeline taskId={detail.taskId} />
              </div>
            </div>
          </>
        ) : null}
      </Drawer>

      <CommentModal
        open={decision !== null}
        title={
          decision?.kind === 'approve'
            ? `通过审批 · ${decision.todo.title ?? decision.todo.businessNo ?? ''}`
            : `驳回审批 · ${decision?.todo.title ?? decision?.todo.businessNo ?? ''}`
        }
        label="审批意见"
        okText={decision?.kind === 'approve' ? '确认通过' : '确认驳回'}
        danger={decision?.kind === 'reject'}
        required
        placeholder="意见会写入不可变更的审批记录，是合规追责的依据"
        onCancel={() => setDecision(null)}
        onOk={async (comment) => {
          if (!decision) {
            return;
          }
          await act(decision.kind, decision.todo, { comment });
          toastSuccess(decision.kind === 'approve' ? '已通过该节点' : '已驳回整单');
          setDecision(null);
        }}
      />

      <TransferModal
        open={transfer !== null}
        title={transfer?.kind === 'delegate' ? '转办待办' : '加签审批人'}
        hint={
          transfer?.kind === 'delegate'
            ? '转办后本条待办置为已失效，由受让人处理；不能转给自己，也不能转给申请人。'
            : '加签会在当前节点追加一名审批人，你自己的待办仍然保留。'
        }
        onCancel={() => setTransfer(null)}
        onOk={async (payload) => {
          if (!transfer) {
            return;
          }
          await act(transfer.kind, transfer.todo, payload);
          toastSuccess(transfer.kind === 'delegate' ? '已转办' : '已加签');
          setTransfer(null);
        }}
      />
    </>
  );
}

function TasksPanel() {
  const [overdueFilter, setOverdueFilter] = useState<string | undefined>();
  const [detailId, setDetailId] = useState<number | null>(null);
  const [withdraw, setWithdraw] = useState<ApprovalTask | null>(null);

  const table = usePagedTable<ApprovalTask, TaskQuery>(
    (query) => get<PageResult<ApprovalTask>>('/api/v1/approval-tasks', query),
    { pageSize: 20 },
  );

  const columns: TableColumnsType<ApprovalTask> = [
    {
      title: '单号',
      dataIndex: 'businessNo',
      width: 180,
      render: (value: unknown) =>
        value == null || value === '' ? (
          <span className="nx-faint">-</span>
        ) : (
          <span className="nx-mono">{String(value)}</span>
        ),
    },
    {
      title: '业务类型',
      dataIndex: 'businessType',
      width: 100,
      render: (value: unknown) => <Hint>{BUSINESS_TYPE_TEXT[String(value)] ?? String(value ?? '-')}</Hint>,
    },
    { title: '审批流', dataIndex: 'flowName', width: 160 },
    { title: '申请人', dataIndex: 'applicantName', width: 120 },
    {
      title: '当前节点',
      dataIndex: 'currentStepName',
      width: 170,
      render: (value: unknown, record) => (
        <span>
          {record.currentStep == null ? '' : `${record.currentStep}/${record.totalSteps ?? '-'} · `}
          {String(value ?? '-')}
        </span>
      ),
    },
    {
      title: '待处理审批人',
      dataIndex: 'pendingApproverNames',
      width: 200,
      render: (value: unknown) => <TagList values={Array.isArray(value) ? value.map((item) => String(item)) : []} max={3} />,
    },
    { title: '状态', dataIndex: 'status', width: 100, render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={TASK_STATUS_MAP} /> },
    { title: '发起时间', dataIndex: 'createdAt', width: 170, render: (value: unknown) => formatTime(value == null ? null : String(value)) },
    { title: '结单时间', dataIndex: 'finishedAt', width: 170, render: (value: unknown) => formatTime(value == null ? null : String(value)) },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 150,
      render: (_: unknown, record) => (
        <Space size={2} wrap>
          <Button type="link" size="small" onClick={() => setDetailId(record.id)}>
            详情
          </Button>
          {record.status === 'PENDING' ? (
            <Button type="link" size="small" danger onClick={() => setWithdraw(record)}>
              撤回
            </Button>
          ) : null}
        </Space>
      ),
    },
  ];

  return (
    <>
      <Toolbar>
        <Select
          allowClear
          style={{ width: 130 }}
          placeholder="实例状态"
          value={table.query.status}
          options={TASK_STATUS_OPTIONS}
          onChange={(value?: string) => table.setQuery({ status: value })}
        />
        <Select
          allowClear
          style={{ width: 140 }}
          placeholder="业务类型"
          value={table.query.businessType}
          options={BUSINESS_TYPE_OPTIONS}
          onChange={(value?: string) => table.setQuery({ businessType: value })}
        />
        <Select
          allowClear
          style={{ width: 130 }}
          placeholder="超时情况"
          value={overdueFilter}
          options={OVERDUE_OPTIONS}
          onChange={(value?: string) => {
            setOverdueFilter(value);
            table.setQuery({ overdue: value == null ? undefined : value === 'true' });
          }}
        />
        <div className="nx-toolbar-spacer" />
        <Button onClick={() => void table.reload()}>刷新</Button>
      </Toolbar>

      <DataTable<ApprovalTask> source={table} columns={columns} />

      <Drawer title="审批实例详情" size={760} open={detailId !== null} onClose={() => setDetailId(null)} destroyOnHidden>
        {detailId == null ? null : <TaskDetail taskId={detailId} />}
      </Drawer>

      <CommentModal
        open={withdraw !== null}
        title={`撤回在途单据 · ${withdraw?.businessNo ?? ''}`}
        label="撤回原因"
        okText="确认撤回"
        danger
        required
        placeholder="撤回与驳回分开记录，不会计入申请人的风险画像"
        onCancel={() => setWithdraw(null)}
        onOk={async (comment) => {
          if (!withdraw) {
            return;
          }
          await post(`/api/v1/approval-tasks/${withdraw.id}/withdraw`, { comment });
          toastSuccess('已撤回');
          setWithdraw(null);
          await table.reload();
        }}
      />
    </>
  );
}

/** 详情接口会额外回填节点快照，列表行里没有，因此抽屉打开时单独取一次。 */
function TaskDetail({ taskId }: { taskId: number }) {
  const [task, setTask] = useState<ApprovalTask | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let alive = true;
    get<ApprovalTask>(`/api/v1/approval-tasks/${taskId}`)
      .then((data) => {
        if (alive) {
          setTask(data ?? null);
          setFailed(false);
        }
      })
      .catch(() => {
        if (alive) {
          setTask(null);
          setFailed(true);
        }
      });
    return () => {
      alive = false;
    };
  }, [taskId]);

  if (failed) {
    return <Hint>无法加载该实例的详情。</Hint>;
  }
  if (task == null) {
    return <Hint>加载中…</Hint>;
  }

  /*
   * 列宽合计 694，抽屉内容区 702 —— 刻意压在它以内。超出后最右边的「处置结果」
   * 会被截在视口外，而那正是这张表最该先看到的一列。
   */
  const nodeColumns: TableColumnsType<ApprovalNode> = [
    { title: '节点', dataIndex: 'step', width: 64, render: (value: unknown) => (value == null ? '-' : `第 ${String(value)} 级`) },
    { title: '名称', dataIndex: 'name', width: 140 },
    { title: '签署方式', dataIndex: 'approveMode', width: 80, render: (value: unknown) => <Hint>{APPROVE_MODE_TEXT[String(value)] ?? String(value ?? '-')}</Hint> },
    {
      title: '审批人',
      dataIndex: 'approverNames',
      width: 150,
      render: (value: unknown) => <TagList values={Array.isArray(value) ? value.map((item) => String(item)) : []} max={3} />,
    },
    { title: '节点截止', dataIndex: 'dueAt', width: 160, render: (value: unknown) => formatTime(value == null ? null : String(value)) },
    { title: '处置结果', dataIndex: 'outcome', width: 100, render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={NODE_OUTCOME_MAP} /> },
  ];

  return (
    <>
      <KeyValue
        columns={2}
        items={[
          { label: '业务单号', value: task.businessNo ? <span className="nx-mono">{task.businessNo}</span> : null },
          { label: '业务类型', value: BUSINESS_TYPE_TEXT[task.businessType ?? ''] ?? task.businessType },
          { label: '审批流', value: task.flowName },
          { label: '申请人', value: task.applicantName },
          { label: '实例状态', value: <StatusTag value={task.status} map={TASK_STATUS_MAP} /> },
          {
            label: '当前节点',
            value: task.currentStep == null ? task.currentStepName : `${task.currentStep}/${task.totalSteps ?? '-'} · ${task.currentStepName ?? '-'}`,
          },
          {
            label: '待处理审批人',
            value: <TagList values={(task.pendingApproverNames ?? []).map((name) => String(name))} max={5} />,
          },
          { label: '签署方式', value: APPROVE_MODE_TEXT[task.approveMode ?? ''] ?? task.approveMode },
          { label: '节点截止', value: task.dueAt ? formatTime(task.dueAt) : null },
          { label: '发起时间', value: task.createdAt ? formatTime(task.createdAt) : null },
          { label: '结单时间', value: task.finishedAt ? formatTime(task.finishedAt) : null },
          { label: '最近更新', value: task.updatedAt ? formatTime(task.updatedAt) : null },
        ]}
      />
      <div style={{ marginTop: 20 }}>
        <Hint>节点快照（发起时刻的事实，不随审批流后续修改而变化）</Hint>
        <NodeChain nodes={task.nodes ?? []} currentStep={task.currentStep} />
        <div style={{ marginTop: 8 }}>
          <DataTable<ApprovalNode>
            rowKey="step"
            size="small"
            source={{ records: task.nodes ?? [], loading: false, pagination: false }}
            columns={nodeColumns}
          />
        </div>
      </div>
      <div style={{ marginTop: 20 }}>
        <Hint>审批流转记录</Hint>
        <div style={{ marginTop: 10 }}>
          <RecordsTimeline taskId={task.id} />
        </div>
      </div>
    </>
  );
}

/**
 * 审批链概览。
 *
 * <p>下方节点表已列出每一级的审批人、签署方式与截止时间，但「当前停在第几级、后续还剩几级」
 * 需逐行计数。Steps 直接呈现顺序：已通过打勾、已拒绝打叉、当前级实心、后续留灰，
 * 审批人打开详情即可判断当前待办节点。</p>
 *
 * <p>每一级的状态一律取其自身的 outcome，不由 Steps 按 current 推导。实例会跳级、会自动通过、
 * 会整单取消，「小于 current 即完成」的推导会把被跳过的级显示为已通过，
 * 即在审批链上把「未审」显示为「已审」，比不渲染该链更差。</p>
 *
 * <p>超过四级改竖排：抽屉内容区约七百像素，横排到第五级时每格只剩一百四，
 * 「安全负责人审批」这类节点名会被压成两行，反而降低可读性。</p>
 */
function NodeChain({ nodes, currentStep }: { nodes: ApprovalNode[]; currentStep?: number }) {
  if (nodes.length === 0) {
    return null;
  }
  const activeIndex = nodes.findIndex((node) => node.step != null && node.step === currentStep);
  return (
    <Steps
      size="small"
      style={{ marginTop: 12 }}
      orientation={nodes.length > 4 ? 'vertical' : 'horizontal'}
      current={activeIndex < 0 ? nodes.length : activeIndex}
      items={nodes.map((node, index) => ({
        title: node.name || `第 ${node.step ?? index + 1} 级`,
        subTitle: APPROVE_MODE_TEXT[node.approveMode ?? ''],
        content: approverLine(node.approverNames),
        icon: NODE_STEP_ICON[node.outcome ?? ''],
        status:
          NODE_STEP_STATUS[node.outcome ?? ''] ??
          (node.step != null && node.step === currentStep ? 'process' : 'wait'),
      }))}
    />
  );
}

/** 节点上挂的人可能是一整个角色，展开成十几个人名会把 Steps 撑高；只留前两个，其余折成人数。 */
function approverLine(names?: string[]): string | undefined {
  const list = (names ?? []).filter(Boolean).map((name) => String(name));
  if (list.length === 0) {
    return undefined;
  }
  return list.length <= 2 ? list.join('、') : `${list.slice(0, 2).join('、')} 等 ${list.length} 人`;
}

/**
 * 审批轨迹。
 *
 * GET /{id}/records 在控制器里要求 approval:read，而处理待办的直属主管通常没有这个权限点，
 * 所以静默拉取并在被拒时给出说明，避免全局拦截器返回用户无法理解和处理的 403。
 */
function RecordsTimeline({ taskId }: { taskId?: number }) {
  const [records, setRecords] = useState<ApprovalRecord[] | null>(null);
  const [denied, setDenied] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  useEffect(() => {
    if (taskId == null) {
      return;
    }
    let alive = true;
    setRecords(null);
    setFailure(null);
    get<ApprovalRecord[]>(`/api/v1/approval-tasks/${taskId}/records`, undefined, { silent: true })
      .then((list) => {
        if (alive) {
          setRecords(list ?? []);
          setDenied(false);
        }
      })
      .catch((error: unknown) => {
        if (alive) {
          setRecords([]);
          // 只有 403 才是权限问题。500、超时、网络中断都说成「没有 approval:read」，
          // 主管会去找管理员申请一个自己本来就有的权限，而真正的故障没人去看
          setDenied(isForbidden(error));
          setFailure(isForbidden(error) ? null : reasonOf(error));
        }
      });
    return () => {
      alive = false;
    };
  }, [taskId]);

  if (denied) {
    return <Hint>查看审批轨迹需要 approval:read 权限，当前账号不可见。</Hint>;
  }
  if (failure) {
    return <Hint>审批轨迹读取失败：{failure}</Hint>;
  }
  if (records == null) {
    return <Hint>加载中…</Hint>;
  }
  if (records.length === 0) {
    return <Hint>暂无流转记录。</Hint>;
  }
  return (
    <Timeline
      items={records.map((record) => ({
        key: record.id,
        color: RECORD_COLOR[record.action ?? ''] ?? 'gray',
        content: (
          <div>
            <Space size={6} wrap>
              <span style={{ fontWeight: 600, fontSize: 13 }}>{record.actionLabel ?? record.action ?? '-'}</span>
              <Hint>
                {record.step == null ? '' : `第 ${record.step} 级`}
                {record.stepName ? ` · ${record.stepName}` : ''}
              </Hint>
              <Hint>{record.approverName ?? '系统'}</Hint>
              <Hint>{record.actedAt ? formatTime(record.actedAt) : ''}</Hint>
            </Space>
            {record.comment ? (
              <div style={{ marginTop: 4, fontSize: 13, whiteSpace: 'pre-wrap' }}>{record.comment}</div>
            ) : null}
          </div>
        ),
      }))}
    />
  );
}

/**
 * 意见输入弹窗：通过、驳回、撤回共用。
 *
 * 审批意见属合规留痕的一部分，因此这些动作均不提供直接执行入口。
 */
function CommentModal({
  open,
  title,
  label,
  okText,
  placeholder,
  required = false,
  danger = false,
  onCancel,
  onOk,
}: {
  open: boolean;
  title: string;
  label: string;
  okText: string;
  placeholder?: string;
  required?: boolean;
  danger?: boolean;
  onCancel: () => void;
  onOk: (comment: string) => Promise<void>;
}) {
  const [form] = Form.useForm<{ comment?: string }>();
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setBusy(true);
    try {
      await onOk((values.comment ?? '').trim());
    } catch {
      // 拦截器已弹出错误提示，保留已填意见让用户改完重试
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      title={title}
      okText={okText}
      cancelText="取消"
      confirmLoading={busy}
      okButtonProps={{ danger }}
      onOk={() => void submit()}
      onCancel={onCancel}
      width={520}
      destroyOnHidden
      mask={{ closable: false }}
    >
      <Form form={form} layout="vertical" preserve={false}>
        <Form.Item
          name="comment"
          label={label}
          rules={[
            ...(required ? [{ required: true, message: `请填写${label}` }] : []),
            { max: 512, message: `${label}不能超过 512 字` },
          ]}
        >
          <Input.TextArea rows={4} maxLength={512} showCount placeholder={placeholder} />
        </Form.Item>
      </Form>
    </Modal>
  );
}

function TransferModal({
  open,
  title,
  hint,
  onCancel,
  onOk,
}: {
  open: boolean;
  title: string;
  hint?: string;
  onCancel: () => void;
  onOk: (payload: { targetUserId: number; comment?: string }) => Promise<void>;
}) {
  const [form] = Form.useForm<{ targetUserId?: number; comment?: string }>();
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values || values.targetUserId == null) {
      return;
    }
    setBusy(true);
    try {
      await onOk({ targetUserId: values.targetUserId, comment: values.comment?.trim() || undefined });
    } catch {
      // 拦截器已提示
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      title={title}
      okText="提交"
      cancelText="取消"
      confirmLoading={busy}
      onOk={() => void submit()}
      onCancel={onCancel}
      width={520}
      destroyOnHidden
      mask={{ closable: false }}
    >
      {hint ? (
        <div style={{ marginBottom: 14 }}>
          <Hint>{hint}</Hint>
        </div>
      ) : null}
      <Form form={form} layout="vertical" preserve={false}>
        <Form.Item name="targetUserId" label="目标审批人" rules={[{ required: true, message: '请选择目标审批人' }]}>
          <PersonSelect placeholder="搜索登录名 / 姓名 / 邮箱后选择审批人" />
        </Form.Item>
        <Form.Item name="comment" label="说明" rules={[{ max: 512, message: '说明不能超过 512 字' }]}>
          <Input.TextArea rows={3} maxLength={512} showCount placeholder="为什么转办 / 为什么需要这位审批人" />
        </Form.Item>
      </Form>
    </Modal>
  );
}


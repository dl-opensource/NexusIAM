import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { Alert, Button, Drawer, Input, Modal, Select, Space, type TableColumnsType } from 'antd';
import { ApiError, ErrorCode, emptyPage, get, post, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { PageContainer } from '@/components/PageContainer';
import {
  CompositionBar,
  ConfirmAction,
  Hint,
  JsonBlock,
  KeyValue,
  MetricGrid,
  SectionPanel,
  StatusTag,
  Toolbar,
} from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastError, toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';

interface SyncJobRow {
  id: number;
  idSourceId?: number;
  sourceCode?: string;
  sourceName?: string;
  sourceType?: string;
  direction?: string;
  mode?: string;
  triggerType?: string;
  status?: string;
  running?: boolean;
  totalCount?: number | null;
  createdCount?: number | null;
  updatedCount?: number | null;
  disabledCount?: number | null;
  deletedCount?: number | null;
  skippedCount?: number | null;
  failedCount?: number | null;
  logCount?: number | null;
  startedAt?: string | null;
  finishedAt?: string | null;
  durationMs?: number | null;
  errorMessage?: string | null;
  triggeredBy?: string;
}

/** 后端 SyncLogVO：diff 已在服务端解析成对象，前端不必二次 JSON.parse。 */
interface SyncLogRow {
  id: number;
  syncJobId?: number;
  idSourceId?: number;
  action?: string;
  objectType?: string;
  objectId?: number | null;
  externalId?: string;
  objectName?: string;
  reason?: string;
  diff?: Record<string, unknown> | null;
  createdAt?: string;
}

interface ScheduledJobRow {
  id: number;
  jobKey?: string;
  jobName?: string;
  jobType?: string;
  targetId?: number;
  sourceCode?: string;
  sourceName?: string;
  cronExpression?: string | null;
  fixedDelayMs?: number | null;
  concurrentAllowed?: boolean;
  lastRunAt?: string | null;
  lastRunStatus?: string | null;
  lastRunMessage?: string | null;
  nextRunAt?: string | null;
  runCount?: number | null;
  failCount?: number | null;
  enabled: boolean;
  armed: boolean;
}

/** 后端 SyncDryRunVO。 */
interface DryRunResult {
  sourceId?: number;
  sourceType?: string;
  mode?: string;
  readCount: number;
  wouldCreate: number;
  wouldUpdate: number;
  wouldSkip: number;
  wouldFail: number;
  orgCount: number;
  warnings?: string[];
  samples?: Record<string, unknown>[];
  executedAt?: string;
}

/**
 * 手动发起同步时用到的身份源投影。
 *
 * <p>只取这几项：{@code GET /api/v1/identity-sources} 返回完整的 IdentitySourceVO，
 * 但本页只关心「能否推送、推送前是否需先开启开关」，复制整个 VO 的形状
 * 只会增加此处永不读取的字段。</p>
 */
interface SourceOption {
  id: number;
  code?: string;
  name?: string;
  type?: string;
  /** 身份源自身配置的方向；手动触发时「跟随身份源配置」即取该值 */
  direction?: string;
  /** 反向推送开关。方向含出站而开关没开时，后端 requirePushCapability 会拒绝这次触发 */
  reversePushEnabled?: boolean;
  status?: string;
  syncing?: boolean;
  /** 连接器能力里这里只用得着 push 一项：没有它就不该让运维选出站或双向 */
  capabilities?: { push?: boolean } | null;
}

/**
 * 身份源列表的四种结局必须分开表达：
 * 「没权限」「请求失败」「租户里确实一个都没配」在界面上都会呈现为空下拉，
 * 但只有最后一种是正常状态，前两种要告诉用户去找谁、补什么。
 */
type SourceListState = 'loading' | 'ready' | 'denied' | 'error';

interface JobQuery {
  keyword?: string;
  idSourceId?: number;
  status?: string;
  mode?: string;
  /** 后端 SyncJobQuery 一直支持这一项，只是界面从没暴露过；双向源一次触发会产生两条不同方向的任务 */
  direction?: string;
  triggerType?: string;
  hasFailure?: boolean;
}

interface LogQuery {
  keyword?: string;
  action?: string;
  objectType?: string;
  externalId?: string;
}

const JOB_STATUS_OPTIONS = [
  { label: '执行中', value: 'RUNNING' },
  { label: '成功', value: 'SUCCESS' },
  { label: '部分成功', value: 'PARTIAL' },
  { label: '失败', value: 'FAILED' },
  { label: '已取消', value: 'CANCELLED' },
];

const MODE_OPTIONS = [
  { label: '全量（FULL）', value: 'FULL' },
  { label: '增量（INCREMENTAL）', value: 'INCREMENTAL' },
];

const TRIGGER_OPTIONS = [
  { label: '手动触发', value: 'MANUAL' },
  { label: '定时触发', value: 'SCHEDULE' },
  { label: '回调触发', value: 'WEBHOOK' },
];

const LOG_ACTION_OPTIONS = [
  { label: '新建', value: 'CREATE' },
  { label: '更新', value: 'UPDATE' },
  { label: '停用', value: 'DISABLE' },
  { label: '删除', value: 'DELETE' },
  { label: '跳过', value: 'SKIP' },
  { label: '失败', value: 'FAIL' },
];

const OBJECT_TYPE_OPTIONS = [
  { label: '用户', value: 'USER' },
  { label: '组织', value: 'ORG' },
  { label: '角色', value: 'ROLE' },
  { label: '权限点', value: 'PERMISSION' },
  { label: '角色权限关系', value: 'ROLE_PERMISSION' },
];

/**
 * 与 {@link OBJECT_TYPE_OPTIONS} 同一份词表的 code → 中文映射，供「对象类型」列使用。
 *
 * 值来自后端 {@code SyncConstants.OBJECT_*}；不在映射中的码原样显示，
 * 因此后端增加新的对象类型时界面最多显示英文原码，不会显示为空白而被误认为未记录日志。
 */
const OBJECT_TYPE_TEXT: Record<string, string> = OBJECT_TYPE_OPTIONS.reduce(
  (map, option) => ({ ...map, [option.value]: option.label }),
  {} as Record<string, string>,
);

/** PARTIAL / FAIL / CREATE 这些码不在 StatusTag 的内置映射中，不补充则列表显示英文原码。 */
const JOB_STATUS_MAP = { PARTIAL: { text: '部分成功', color: 'warning' } };

const LOG_ACTION_MAP: Record<string, { text: string; color?: string }> = {
  CREATE: { text: '新建', color: 'success' },
  UPDATE: { text: '更新', color: 'processing' },
  DISABLE: { text: '停用', color: 'warning' },
  DELETE: { text: '删除', color: 'error' },
  SKIP: { text: '跳过', color: 'default' },
  FAIL: { text: '失败', color: 'error' },
};

const TRIGGER_TEXT: Record<string, string> = {
  MANUAL: '手动',
  SCHEDULE: '定时',
  WEBHOOK: '回调',
};

const START_MODE_OPTIONS = [{ label: '跟随身份源配置', value: '' }, ...MODE_OPTIONS];

const DIRECTION_OPTIONS = [
  { label: '入站拉取（源 → IAM）', value: 'INBOUND' },
  { label: '出站推送（IAM → 源）', value: 'OUTBOUND' },
  { label: '双向', value: 'BIDIRECTIONAL' },
];

/** 方向列用它翻译；直接渲染 INBOUND / BIDIRECTIONAL 等于把内部枚举摊给运维看。 */
const DIRECTION_TEXT: Record<string, string> = {
  INBOUND: '入站拉取',
  OUTBOUND: '出站推送',
  BIDIRECTIONAL: '双向',
};

/**
 * 手动触发时的方向候选，{@code ''} 表示跟随身份源自己配置的方向。
 *
 * <p>与 {@code START_MODE_OPTIONS} 同构：留空把决定权交回配置，
 * 而不是由这一页替身份源猜一个方向 —— 猜错的后果是配成双向的源永远只拉不推。</p>
 */
const START_DIRECTION_OPTIONS = [
  { label: '跟随身份源配置', value: '' },
  ...DIRECTION_OPTIONS.map((option) =>
    option.value === 'BIDIRECTIONAL' ? { ...option, label: '双向（先拉后推，两条任务）' } : option,
  ),
];

/**
 * 这次触发会不会包含出站那一半。
 *
 * <p>{@code direction} 为空表示「跟随身份源配置」，所以判定必须把配置值一起看：
 * 只看下拉框会漏掉最常见的情况 —— 运维什么都不改就点发起，而那个源配的是双向。</p>
 */
function wantsOutbound(direction: string, configured?: string): boolean {
  const effective = direction === '' ? String(configured ?? '').toUpperCase() : direction;
  return effective === 'OUTBOUND' || effective === 'BIDIRECTIONAL';
}

/**
 * 纯出站（没有入站那一半）。
 *
 * <p>此时 {@code SyncEngine.startSync} 会把模式钉成 FULL 并忽略请求里的 mode ——
 * 出站推送的是 IAM 侧当前状态，「增量」对它没有意义。界面上还让人选模式，
 * 就是让他填一个必然被丢掉的值。</p>
 */
function outboundOnly(direction: string, configured?: string): boolean {
  const effective = direction === '' ? String(configured ?? '').toUpperCase() : direction;
  return effective === 'OUTBOUND';
}

function counter(value: unknown): ReactNode {
  if (value == null) {
    return <span className="nx-faint">-</span>;
  }
  return Number(value);
}

/**
 * 一次同步的六种处置，按「先增量、后回收、再异常」排。
 *
 * <p>删除取 --nx-text（亮色近黑 / 暗色近白）而不是第二种红：失败已经占了 danger，
 * 两段红色相邻时无法区分，而近黑与跳过那档灰在明暗两套预设下都靠亮度拉开。
 * 「删除成功」和「处理失败」在运维上是相反的两件事，不能共用一个颜色。</p>
 *
 * <p>失败也进条：只画前五种的话，条的分母是「有处置结果的记录」而不是整次读取量，
 * 一次跑挂一半的任务会显示成一条饱满的正常条。</p>
 */
function outcomeSegments(row: SyncJobRow) {
  return [
    { label: '新建', value: row.createdCount, color: 'var(--nx-success)' },
    { label: '更新', value: row.updatedCount, color: 'var(--nx-info)' },
    { label: '停用', value: row.disabledCount, color: 'var(--nx-warn)' },
    { label: '删除', value: row.deletedCount, color: 'var(--nx-text)' },
    { label: '跳过', value: row.skippedCount, color: 'var(--nx-faint)' },
    { label: '失败', value: row.failedCount, color: 'var(--nx-danger)' },
  ];
}

function failedCell(value: unknown): ReactNode {
  const count = Number(value ?? 0);
  return count > 0 ? (
    <span style={{ color: 'var(--nx-danger)', fontVariantNumeric: 'tabular-nums' }}>{count}</span>
  ) : (
    counter(value)
  );
}

function timeCell(value: unknown): ReactNode {
  if (value == null || value === '') {
    return <span className="nx-faint">-</span>;
  }
  return (
    <span style={{ whiteSpace: 'nowrap', fontVariantNumeric: 'tabular-nums' }}>{formatTime(String(value))}</span>
  );
}

/**
 * 同步任务：入站拉取与出站推送的触发、试跑、取消与历史明细。
 *
 * 这里不用 CrudPage —— 后端只有触发（POST /）与取消（POST /{id}/cancel），没有 PUT / DELETE，
 * 通用组件会渲染出两个必然 405 的「编辑 / 删除」按钮。
 */
export default function SyncJobsPage() {
  const { hasPermission } = useSession();
  const [sources, setSources] = useState<SourceOption[]>([]);
  const [sourceState, setSourceState] = useState<SourceListState>('loading');
  const [sourceError, setSourceError] = useState('');
  /** null 表示这一项没读到（接口失败或无权限），与「确实一个都没在跑」区分开 */
  const [runningJobs, setRunningJobs] = useState<SyncJobRow[] | null>(null);
  const [jobDraft, setJobDraft] = useState<JobQuery>({});
  const [logDraft, setLogDraft] = useState<LogQuery>({});
  const [logsFor, setLogsFor] = useState<SyncJobRow | null>(null);
  const [detail, setDetail] = useState<SyncJobRow | null>(null);
  const [startOpen, setStartOpen] = useState(false);
  const [startSourceId, setStartSourceId] = useState<number>();
  const [startMode, setStartMode] = useState('');
  /** '' = 跟随身份源自己配置的方向，与 startMode 的空值语义一致 */
  const [startDirection, setStartDirection] = useState('');
  const [starting, setStarting] = useState(false);
  const [dryOpen, setDryOpen] = useState(false);
  const [drySourceId, setDrySourceId] = useState<number>();
  const [drying, setDrying] = useState(false);
  const [dryResult, setDryResult] = useState<DryRunResult | null>(null);

  const jobsTable = usePagedTable<SyncJobRow, JobQuery>(
    (query) => get<PageResult<SyncJobRow>>('/api/v1/sync-jobs', query),
    { pageSize: 20 },
  );

  const schedulesTable = usePagedTable<ScheduledJobRow>(
    (query) => get<PageResult<ScheduledJobRow>>('/api/v1/sync-jobs/schedules', query),
    { pageSize: 10 },
  );

  const logsTable = usePagedTable<SyncLogRow, LogQuery>(
    async (query) => {
      if (!logsFor) {
        return emptyPage<SyncLogRow>();
      }
      return get<PageResult<SyncLogRow>>(`/api/v1/sync-jobs/${logsFor.id}/logs`, query);
    },
    { manual: true, pageSize: 20 },
  );

  const loadRunning = useCallback(() => {
    // silent：这个请求在挂载后每次触发/取消都会跑一遍，失败时弹全局提示太吵，
    // 原因由下面的「正在运行的任务」指标自己讲清楚
    get<SyncJobRow[]>('/api/v1/sync-jobs/running', undefined, { silent: true })
      .then((list) => setRunningJobs(list ?? []))
      .catch(() => setRunningJobs(null));
  }, []);

  useEffect(() => {
    loadRunning();
  }, [loadRunning]);

  const loadSources = useCallback(() => {
    setSourceState('loading');
    // 身份源列表归 idsource:read 管，只有 sync:* 的运维账号会拿到 403；
    // silent 是因为全局拦截器已经会弹一次，这里要做的是把原因留在页面上而不是再弹一遍
    get<PageResult<SourceOption>>('/api/v1/identity-sources', { pageNum: 1, pageSize: 200 }, { silent: true })
      .then((page) => {
        setSources(page?.records ?? []);
        setSourceError('');
        setSourceState('ready');
      })
      .catch((error: unknown) => {
        setSources([]);
        const denied = error instanceof ApiError && (error.code === ErrorCode.FORBIDDEN || error.status === 403);
        setSourceError(error instanceof Error ? error.message : '接口没有返回可用的错误说明');
        setSourceState(denied ? 'denied' : 'error');
      });
  }, []);

  useEffect(() => {
    loadSources();
  }, [loadSources]);

  // 切换任务时回到第 1 页并重新拉取：hook 看不到 logsFor（它在 fetcher 闭包里），只能靠这个 effect。
  // 用 resetQuery 而不是 reload —— 只 reload 会携带上一个任务的页码发起请求；
  // 筛选条件变化则由 hook 自己重拉，不能再放入依赖，否则一次改动发出两次请求。
  useEffect(() => {
    if (logsFor) {
      logsTable.resetQuery();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [logsFor?.id]);

  const sourceOptions = useMemo(
    () =>
      sources.map((item) => ({
        label: `${item.name ?? item.code ?? `#${item.id}`}（${item.type ?? '-'}${
          item.status === 'DISABLED' ? '，已停用' : ''
        }）`,
        value: item.id,
      })),
    [sources],
  );

  // 下拉为空时占位符是唯一还在说话的地方，必须把真实原因说出来
  const sourcePlaceholder =
    sourceState === 'loading'
      ? '正在读取身份源…'
      : sourceState === 'denied'
        ? '缺少 idsource:read 权限，读不到身份源'
        : sourceState === 'error'
          ? '身份源列表加载失败'
          : sourceOptions.length > 0
            ? '选择身份源'
            : '当前租户还没有配置身份源';

  const startSource = sources.find((item) => item.id === startSourceId);
  const startPushCapable = startSource?.capabilities?.push === true;
  /**
   * 连接器没有声明 push 时不给「出站 / 双向」。
   *
   * <p>这两个值必然被后端 {@code requirePushCapability} 拒绝，而拒绝要等到点击「发起」才出现；
   * 该表述易被误判为偶发故障，实际原因是该类型连接器未实现推送。</p>
   */
  const startDirectionOptions = startPushCapable
    ? START_DIRECTION_OPTIONS
    : START_DIRECTION_OPTIONS.filter((option) => option.value === '' || option.value === 'INBOUND');
  const startOutboundOnly = startSource != null && outboundOnly(startDirection, startSource.direction);
  const startPushBlocked =
    startSource != null
    && wantsOutbound(startDirection, startSource.direction)
    && startSource.reversePushEnabled !== true;

  const configuredText = DIRECTION_TEXT[String(startSource?.direction ?? '')] ?? String(startSource?.direction ?? '');
  // 先算成变量再放进 JSX：跨行的中文字面量会被 JSX 的空白裁剪规则改写
  const startDirectionHint =
    startSource == null
      ? '同一身份源同时只允许一个运行中任务，重复触发返回 409。'
      : `该身份源配置的方向是${configuredText === '' ? '未设置（按入站执行）' : configuredText}，`
        + '选「跟随身份源配置」就按它展开；双向是先拉后推，产生入站与出站两条任务，各自带自己的计数。'
        + (startPushBlocked
          ? '注意：本次会包含出站推送，但该身份源还没打开「反向推送」开关，后端会拒绝这次触发，请先到身份源页开启。'
          : '')
        + (startOutboundOnly ? '纯出站不读源系统，同步模式恒为全量。' : '')
        + '同一身份源同时只允许一个运行中任务，重复触发返回 409。';

  const refreshAll = async () => {
    loadRunning();
    await Promise.all([jobsTable.reload(), schedulesTable.reload()]);
  };

  const startJob = async () => {
    if (!startSourceId) {
      toastError('请选择身份源');
      return;
    }
    if (startPushBlocked) {
      // 后端 requirePushCapability 也会拒绝，但那是点击「发起」之后的一次往返加一条报错；
      // 界面上已经算出来了，就地拦住并把该去哪里开开关说清楚
      toastError('该身份源还没有开启「反向推送」，出站推送会被拒绝；请先到身份源页开启');
      return;
    }
    setStarting(true);
    try {
      const body: Record<string, unknown> = { sourceId: startSourceId };
      // 未选择则不发送该键：留空表示「按身份源自身配置的方向执行」，由后端 SyncEngine.resolvePhases
      // 展开为阶段序列。固定写 INBOUND 会使配置为双向的身份源永远只拉不推
      if (startDirection) {
        body.direction = startDirection;
      }
      // 纯出站时引擎将模式固定为 FULL，发送的值会被丢弃，因此不发送
      if (startMode && !startOutboundOnly) {
        body.mode = startMode;
      }
      const jobId = await post<number>('/api/v1/sync-jobs', body);
      toastSuccess(`已发起同步，任务 ID ${jobId ?? '-'}`);
      setStartOpen(false);
      loadRunning();
      await jobsTable.reload();
    } catch {
      // 拦截器已提示；同一身份源已有运行中任务时后端返回 409 而不是排队
    } finally {
      setStarting(false);
    }
  };

  const runDryRun = async () => {
    if (!drySourceId) {
      toastError('请选择身份源');
      return;
    }
    setDrying(true);
    try {
      // sourceId 是 @RequestParam 而不是请求体；试跑会同步阻塞数秒，超时放宽
      const result = await post<DryRunResult>('/api/v1/sync-jobs/dry-run', undefined, {
        params: { sourceId: drySourceId },
        timeout: 300_000,
      });
      setDryOpen(false);
      setDryResult(result);
    } catch {
      // 拦截器已提示
    } finally {
      setDrying(false);
    }
  };

  const cancelJob = async (record: SyncJobRow) => {
    await post(`/api/v1/sync-jobs/${record.id}/cancel`);
    toastSuccess('已发出取消信号，任务会在下一页边界退出');
    loadRunning();
    await jobsTable.reload();
  };

  const jobColumns: TableColumnsType<SyncJobRow> = [
    { title: '任务 ID', dataIndex: 'id', width: 90 },
    {
      title: '身份源',
      dataIndex: 'sourceName',
      width: 180,
      render: (value: unknown, record) => (
        <div style={{ minWidth: 0 }}>
          <div>{value == null || value === '' ? `#${record.idSourceId ?? '-'}` : String(value)}</div>
          <Hint>{record.sourceCode ?? '-'}</Hint>
        </div>
      ),
    },
    { title: '类型', dataIndex: 'sourceType', width: 100 },
    {
      title: '触发',
      dataIndex: 'triggerType',
      width: 80,
      render: (value: unknown) => TRIGGER_TEXT[String(value)] ?? String(value ?? '-'),
    },
    { title: '模式', dataIndex: 'mode', width: 110 },
    {
      title: '方向',
      dataIndex: 'direction',
      width: 100,
      render: (value: unknown) => DIRECTION_TEXT[String(value)] ?? String(value ?? '-'),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={JOB_STATUS_MAP} />,
    },
    { title: '总数', dataIndex: 'totalCount', width: 80, render: counter },
    {
      title: '结果构成',
      key: '__composition',
      width: 220,
      render: (_: unknown, record) => <CompositionBar segments={outcomeSegments(record)} />,
    },
    { title: '失败', dataIndex: 'failedCount', width: 80, render: failedCell },
    { title: '明细数', dataIndex: 'logCount', width: 90, render: counter },
    { title: '开始时间', dataIndex: 'startedAt', width: 170, render: timeCell },
    { title: '结束时间', dataIndex: 'finishedAt', width: 170, render: timeCell },
    {
      title: '耗时',
      dataIndex: 'durationMs',
      width: 100,
      render: (value: unknown) => (value == null ? <span className="nx-faint">-</span> : `${Number(value)} ms`),
    },
    { title: '触发人', dataIndex: 'triggeredBy', width: 120 },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 160,
      render: (_: unknown, record) => (
        <Space size={2} wrap>
          <Button type="link" size="small" onClick={() => setDetail(record)}>
            详情
          </Button>
          <Button
            type="link"
            size="small"
            onClick={() => {
              setLogsFor(record);
              setLogDraft({});
            }}
          >
            日志
          </Button>
          {record.running && hasPermission('sync:cancel') ? (
            <ConfirmAction
              title="请求取消该任务？"
              description="协作式取消：同步在下一页边界退出，接口返回成功不等于任务已停。"
              onConfirm={() => cancelJob(record)}
            >
              取消
            </ConfirmAction>
          ) : null}
        </Space>
      ),
    },
  ];

  const scheduleColumns: TableColumnsType<ScheduledJobRow> = [
    {
      title: '身份源',
      dataIndex: 'sourceName',
      width: 180,
      render: (value: unknown, record) => (
        <div style={{ minWidth: 0 }}>
          <div>{value == null || value === '' ? record.jobName ?? '-' : String(value)}</div>
          <Hint>{record.sourceCode ?? `#${record.targetId ?? '-'}`}</Hint>
        </div>
      ),
    },
    {
      title: 'cron',
      dataIndex: 'cronExpression',
      width: 140,
      render: (value: unknown) =>
        value == null || value === '' ? <span className="nx-faint">-</span> : <span className="nx-mono">{String(value)}</span>,
    },
    { title: '固定间隔', dataIndex: 'fixedDelayMs', width: 110, render: counter },
    {
      title: '启用标记',
      dataIndex: 'enabled',
      width: 100,
      render: (value: unknown) => <StatusTag value={value ? 'ENABLED' : 'DISABLED'} />,
    },
    {
      title: '已武装',
      dataIndex: 'armed',
      width: 100,
      render: (value: unknown) => <StatusTag value={value ? 'ACTIVE' : 'INACTIVE'} />,
    },
    { title: '上次执行', dataIndex: 'lastRunAt', width: 170, render: timeCell },
    {
      title: '上次结果',
      dataIndex: 'lastRunStatus',
      width: 100,
      render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} />,
    },
    { title: '上次说明', dataIndex: 'lastRunMessage', width: 220 },
    { title: '下次执行', dataIndex: 'nextRunAt', width: 170, render: timeCell },
    { title: '执行次数', dataIndex: 'runCount', width: 100, render: counter },
    { title: '失败次数', dataIndex: 'failCount', width: 100, render: failedCell },
  ];

  const logColumns: TableColumnsType<SyncLogRow> = [
    {
      title: '动作',
      dataIndex: 'action',
      width: 90,
      render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={LOG_ACTION_MAP} />,
    },
    {
      title: '对象类型',
      dataIndex: 'objectType',
      width: 120,
      render: (value) => (typeof value === 'string' ? (OBJECT_TYPE_TEXT[value] ?? value) : value),
    },
    { title: '对象名称', dataIndex: 'objectName', width: 150 },
    { title: '外部 ID', dataIndex: 'externalId', width: 160, render: (value: unknown) => (value == null || value === '' ? <span className="nx-faint">-</span> : <span className="nx-mono">{String(value)}</span>) },
    { title: 'IAM 对象 ID', dataIndex: 'objectId', width: 120, render: counter },
    { title: '原因', dataIndex: 'reason', width: 260 },
    { title: '时间', dataIndex: 'createdAt', width: 170, render: timeCell },
  ];

  /** runningJobs 为 null 表示运行状态根本没读到，交给 MetricGrid 渲染成 —，不能退化成 0 */
  const runningCount = runningJobs?.length ?? null;
  const runningHint =
    runningJobs == null
      ? '运行状态读取失败，点右上角刷新重试'
      : runningJobs.length > 0
        ? runningJobs.map((job) => job.sourceName ?? job.sourceCode ?? `#${job.idSourceId ?? job.id}`).join('、')
        : '当前空闲';

  return (
    <PageContainer
      title="同步任务"
      description="身份源入站拉取与出站推送的触发、试跑、取消与历史明细；触发是异步的，接口返回任务 ID 后需刷新查看计数器。方向为双向时一次触发产生入站与出站两条任务，各自带自己的计数"
    >
      <SectionPanel
        title="实时状态"
        extra={
          <Button size="small" onClick={() => void refreshAll()}>
            刷新
          </Button>
        }
      >
        <MetricGrid
          items={[
            {
              label: '正在运行的任务',
              value: runningCount,
              tone: (runningCount ?? 0) > 0 ? 'warning' : undefined,
              hint: runningHint,
            },
            { label: '定时同步计划', value: schedulesTable.total, hint: '已注册的 cron 计划总数' },
            { label: '同步任务总数', value: jobsTable.total, hint: '含手动、定时与回调触发' },
          ]}
        />
      </SectionPanel>

      <div style={{ marginTop: 18 }}>
        <SectionPanel
          title="定时同步计划"
          description="「启用标记」是库里的位，「已武装」表示当前进程内确实存在活跃 CronTrigger；两者不一致说明进程重启后没重新武装成功"
        >
          <DataTable<ScheduledJobRow> source={schedulesTable} columns={scheduleColumns} />
        </SectionPanel>
      </div>

      <div style={{ marginTop: 18 }}>
        <SectionPanel
          title="任务历史"
          description="按开始时间倒序。出站任务的计数口径与入站不同：「更新」是推送成功的条数，「新建 / 停用 / 删除」恒为 0（出站不增删 IAM 侧账号），「跳过」是主键取不到值或被范围截断的用户"
        >
          <SourceListNotice state={sourceState} message={sourceError} onRetry={loadSources} />
          <Toolbar>
            <Input.Search
              allowClear
              placeholder="按错误信息搜索"
              style={{ width: 200 }}
              value={jobDraft.keyword ?? ''}
              onChange={(event) => setJobDraft({ ...jobDraft, keyword: event.target.value })}
              onSearch={() => jobsTable.setQuery(jobDraft)}
            />
            <Select
              allowClear
              showSearch
              optionFilterProp="label"
              placeholder={sourceState === 'ready' ? '身份源' : sourcePlaceholder}
              loading={sourceState === 'loading'}
              style={{ width: 220 }}
              options={sourceOptions}
              value={jobDraft.idSourceId}
              onChange={(value) => setJobDraft({ ...jobDraft, idSourceId: value })}
            />
            <Select
              allowClear
              placeholder="状态"
              style={{ width: 130 }}
              options={JOB_STATUS_OPTIONS}
              value={jobDraft.status}
              onChange={(value) => setJobDraft({ ...jobDraft, status: value })}
            />
            <Select
              allowClear
              placeholder="模式"
              style={{ width: 160 }}
              options={MODE_OPTIONS}
              value={jobDraft.mode}
              onChange={(value) => setJobDraft({ ...jobDraft, mode: value })}
            />
            <Select
              allowClear
              placeholder="方向"
              style={{ width: 150 }}
              options={DIRECTION_OPTIONS}
              value={jobDraft.direction}
              onChange={(value) => setJobDraft({ ...jobDraft, direction: value })}
            />
            <Select
              allowClear
              placeholder="触发方式"
              style={{ width: 130 }}
              options={TRIGGER_OPTIONS}
              value={jobDraft.triggerType}
              onChange={(value) => setJobDraft({ ...jobDraft, triggerType: value })}
            />
            <Select
              allowClear
              placeholder="失败明细"
              style={{ width: 150 }}
              options={[{ label: '只看有失败明细', value: true }]}
              value={jobDraft.hasFailure}
              onChange={(value) => setJobDraft({ ...jobDraft, hasFailure: value })}
            />
            <Button onClick={() => jobsTable.setQuery(jobDraft)}>查询</Button>
            <Button
              onClick={() => {
                setJobDraft({});
                jobsTable.resetQuery();
              }}
            >
              重置
            </Button>
            <div style={{ flex: 1 }} />
            {hasPermission('sync:run') ? (
              <>
                <Button
                  onClick={() => {
                    setDrySourceId(undefined);
                    setDryOpen(true);
                  }}
                >
                  试跑
                </Button>
                <Button
                  type="primary"
                  onClick={() => {
                    setStartSourceId(undefined);
                    setStartMode('');
                    setStartDirection('');
                    setStartOpen(true);
                  }}
                >
                  手动同步
                </Button>
              </>
            ) : null}
          </Toolbar>

          <DataTable<SyncJobRow> source={jobsTable} columns={jobColumns} />
        </SectionPanel>
      </div>

      <Modal
        title="手动发起同步"
        open={startOpen}
        onCancel={() => setStartOpen(false)}
        onOk={() => void startJob()}
        okText="发起"
        cancelText="取消"
        confirmLoading={starting}
        // 没有可选身份源、或本次必然被后端拒绝时，禁用「发起」比点击后返回报错更早暴露问题
        okButtonProps={{ disabled: sourceOptions.length === 0 || startPushBlocked }}
        destroyOnHidden
        mask={{ closable: false }}
      >
        <SourceListNotice state={sourceState} message={sourceError} onRetry={loadSources} />
        <div>
          <Hint>身份源</Hint>
          <Select
            style={{ width: '100%', marginTop: 6 }}
            showSearch
            optionFilterProp="label"
            placeholder={sourcePlaceholder}
            loading={sourceState === 'loading'}
            options={sourceOptions}
            value={startSourceId}
            onChange={(value) => {
              setStartSourceId(value);
              // 换源之后原来选的方向可能对新源不合法（新源的连接器没有 push 能力），
              // 留着它 Select 会把没有对应候选的值显示成裸枚举，看起来像没选过
              setStartDirection('');
            }}
          />
        </div>
        <div style={{ marginTop: 14 }}>
          <Hint>同步方向</Hint>
          <Select
            style={{ width: '100%', marginTop: 6 }}
            options={startDirectionOptions}
            value={startDirection}
            onChange={(value) => setStartDirection(String(value ?? ''))}
          />
          <div style={{ marginTop: 6 }}>
            <Hint>{startDirectionHint}</Hint>
          </div>
        </div>
        <div style={{ marginTop: 14 }}>
          <Hint>同步模式</Hint>
          <Select
            style={{ width: '100%', marginTop: 6 }}
            disabled={startOutboundOnly}
            options={START_MODE_OPTIONS}
            value={startOutboundOnly ? '' : startMode}
            onChange={(value) => setStartMode(String(value ?? ''))}
          />
        </div>
      </Modal>

      <Modal
        title="试跑（不写任何业务数据）"
        open={dryOpen}
        onCancel={() => setDryOpen(false)}
        onOk={() => void runDryRun()}
        okText="开始试跑"
        cancelText="取消"
        confirmLoading={drying}
        okButtonProps={{ disabled: sourceOptions.length === 0 }}
        destroyOnHidden
        mask={{ closable: false }}
      >
        <SourceListNotice state={sourceState} message={sourceError} onRetry={loadSources} />
        <div>
          <Hint>身份源</Hint>
          <Select
            style={{ width: '100%', marginTop: 6 }}
            showSearch
            optionFilterProp="label"
            placeholder={sourcePlaceholder}
            loading={sourceState === 'loading'}
            options={sourceOptions}
            value={drySourceId}
            onChange={(value) => setDrySourceId(value)}
          />
        </div>
        <div style={{ marginTop: 14 }}>
          <Hint>
            完整走一遍拉取 + 字段映射 + 匹配键解析但不落库，用于确认映射配置对不对。默认只跑前几页
            （config.dryRunPages，缺省 3），因此读取数不等于源系统总量；接口同步返回，会阻塞数秒。
          </Hint>
          <div style={{ marginTop: 6 }}>
            <Hint>
              试跑只覆盖入站拉取。出站推送没有试跑——它会真的把 IAM 侧状态写进目标系统，
              因此推送范围（reversePushConfig.scope）与列映射要在身份源页配准了再触发。
            </Hint>
          </div>
        </div>
      </Modal>

      <Modal
        title="试跑结果"
        open={dryResult !== null}
        onCancel={() => setDryResult(null)}
        footer={<Button onClick={() => setDryResult(null)}>关闭</Button>}
        width={760}
        destroyOnHidden
      >
        {dryResult ? (
          <>
            <MetricGrid
              minWidth={110}
              items={[
                { label: '读取对象数', value: dryResult.readCount },
                { label: '将新建', value: dryResult.wouldCreate },
                { label: '将更新', value: dryResult.wouldUpdate },
                { label: '将跳过', value: dryResult.wouldSkip },
                {
                  label: '将失败',
                  value: dryResult.wouldFail,
                  tone: dryResult.wouldFail > 0 ? 'danger' : undefined,
                },
                { label: '组织节点', value: dryResult.orgCount },
              ]}
            />
            <div style={{ marginTop: 16 }}>
              <KeyValue
                columns={2}
                items={[
                  { label: '身份源 ID', value: dryResult.sourceId },
                  { label: '类型', value: dryResult.sourceType },
                  { label: '生效模式', value: dryResult.mode },
                  {
                    label: '试跑时间',
                    value: dryResult.executedAt ? formatTime(dryResult.executedAt) : undefined,
                  },
                ]}
              />
            </div>
            {dryResult.warnings && dryResult.warnings.length > 0 ? (
              <div style={{ marginTop: 16 }}>
                <Hint>告警与逐条失败原因</Hint>
                <ul style={{ margin: '6px 0 0', paddingLeft: 18, fontSize: 13 }}>
                  {dryResult.warnings.map((item, index) => (
                    <li key={`${index}-${item}`}>{item}</li>
                  ))}
                </ul>
              </div>
            ) : null}
            {dryResult.samples && dryResult.samples.length > 0 ? (
              <div style={{ marginTop: 16 }}>
                <Hint>样例映射结果（源字段、映射后字段、匹配到的键与 IAM 用户 ID）</Hint>
                <div style={{ marginTop: 6 }}>
                  <JsonBlock value={dryResult.samples} maxHeight={280} />
                </div>
              </div>
            ) : null}
          </>
        ) : null}
      </Modal>

      <Drawer
        title={detail ? `任务详情 · #${detail.id}` : '任务详情'}
        size={720}
        open={detail !== null}
        onClose={() => setDetail(null)}
        destroyOnHidden
      >
        {detail ? (
          <>
            <KeyValue
              columns={2}
              items={[
                { label: '任务 ID', value: detail.id },
                {
                  label: '状态',
                  value: <StatusTag value={detail.status ?? null} map={JOB_STATUS_MAP} />,
                },
                { label: '身份源', value: detail.sourceName ?? detail.sourceCode },
                { label: '身份源 ID', value: detail.idSourceId },
                { label: '类型', value: detail.sourceType },
                { label: '方向', value: detail.direction },
                { label: '模式', value: detail.mode },
                {
                  label: '触发方式',
                  value: detail.triggerType ? TRIGGER_TEXT[detail.triggerType] ?? detail.triggerType : undefined,
                },
                { label: '触发人', value: detail.triggeredBy },
                { label: '开始时间', value: detail.startedAt ? formatTime(detail.startedAt) : undefined },
                { label: '结束时间', value: detail.finishedAt ? formatTime(detail.finishedAt) : undefined },
                { label: '耗时', value: detail.durationMs == null ? undefined : `${detail.durationMs} ms` },
                { label: '读取总数', value: detail.totalCount ?? undefined },
                { label: '新建', value: detail.createdCount ?? undefined },
                { label: '更新', value: detail.updatedCount ?? undefined },
                { label: '停用', value: detail.disabledCount ?? undefined },
                { label: '删除', value: detail.deletedCount ?? undefined },
                { label: '跳过', value: detail.skippedCount ?? undefined },
                { label: '失败', value: detail.failedCount ?? undefined },
                { label: '明细条数', value: detail.logCount ?? undefined },
                { label: '错误信息', value: detail.errorMessage },
              ]}
            />
            <div style={{ marginTop: 20 }}>
              <Hint>原始数据</Hint>
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={detail} />
              </div>
            </div>
          </>
        ) : null}
      </Drawer>

      <Drawer
        title={logsFor ? `同步明细 · 任务 #${logsFor.id}（${logsFor.sourceName ?? logsFor.sourceCode ?? '-'}）` : '同步明细'}
        size={1000}
        open={logsFor !== null}
        onClose={() => setLogsFor(null)}
        destroyOnHidden
      >
        <div style={{ marginBottom: 12 }}>
          <Hint>
            CREATE / UPDATE 默认不写明细，只有 config.logAllActions=true 时才写；SKIP / FAIL / DISABLE / DELETE
            恒写。所以「明细条数远小于更新数」是预期行为。展开行可看字段级 diff。
          </Hint>
        </div>
        <Toolbar>
          <Select
            allowClear
            placeholder="动作"
            style={{ width: 120 }}
            options={LOG_ACTION_OPTIONS}
            value={logDraft.action}
            onChange={(value) => setLogDraft({ ...logDraft, action: value })}
          />
          <Select
            allowClear
            placeholder="对象类型"
            style={{ width: 120 }}
            options={OBJECT_TYPE_OPTIONS}
            value={logDraft.objectType}
            onChange={(value) => setLogDraft({ ...logDraft, objectType: value })}
          />
          <Input
            allowClear
            placeholder="外部 ID 精确匹配"
            style={{ width: 180 }}
            value={logDraft.externalId ?? ''}
            onChange={(event) => setLogDraft({ ...logDraft, externalId: event.target.value })}
            onPressEnter={() => logsTable.setQuery(logDraft)}
          />
          <Input.Search
            allowClear
            placeholder="对象名 / 原因关键字"
            style={{ width: 200 }}
            value={logDraft.keyword ?? ''}
            onChange={(event) => setLogDraft({ ...logDraft, keyword: event.target.value })}
            onSearch={() => logsTable.setQuery(logDraft)}
          />
          <Button onClick={() => logsTable.setQuery(logDraft)}>查询</Button>
          <Button
            onClick={() => {
              setLogDraft({});
              logsTable.resetQuery();
            }}
          >
            重置
          </Button>
        </Toolbar>

        <DataTable<SyncLogRow>
          source={logsTable}
          columns={logColumns}
          expandable={{
            rowExpandable: (record) => record.diff != null && Object.keys(record.diff).length > 0,
            expandedRowRender: (record) => <JsonBlock value={record.diff ?? {}} maxHeight={260} />,
          }}
        />
      </Drawer>
    </PageContainer>
  );
}

/**
 * 身份源列表不可用时的说明。
 *
 * 「没权限」与「请求失败」在界面上都表现为空下拉，处置方式却完全不同：前者需找管理员补
 * idsource:read，后者重试即可，因此分别说明，不使用笼统的「加载失败」。
 */
function SourceListNotice({
  state,
  message,
  onRetry,
}: {
  state: SourceListState;
  message: string;
  onRetry: () => void;
}) {
  if (state !== 'denied' && state !== 'error') {
    return null;
  }
  return (
    <div style={{ marginBottom: 12 }}>
      <Alert
        type={state === 'denied' ? 'warning' : 'error'}
        showIcon
        title={state === 'denied' ? '身份源列表读不到：当前账号缺少 idsource:read 权限' : '身份源列表加载失败'}
        description={
          state === 'denied'
            ? '按身份源筛选任务、手动同步与试跑都需从该列表中选择，当前均无法操作。请让管理员在角色授权里补上 idsource:read，再点重试。'
            : message
        }
        action={
          <Button size="small" onClick={onRetry}>
            重试
          </Button>
        }
      />
    </div>
  );
}

import { useCallback, useEffect, useState, type ReactNode } from 'react';
import {
  Button,
  DatePicker,
  Drawer,
  Input,
  Select,
  Space,
  Spin,
  Switch,
  Tooltip,
  Typography,
  type TableColumnsType,
} from 'antd';
import dayjs, { type Dayjs } from 'dayjs';
import { ReloadOutlined, RobotOutlined } from '@ant-design/icons';
import { get, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { PageContainer } from '@/components/PageContainer';
import { PersonSelect } from '@/components/PersonSelect';
import {
  Hint,
  JsonBlock,
  KeyValue,
  MetricGrid,
  SectionPanel,
  StatusTag,
  Toolbar,
  type MetricItem,
} from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { formatTime } from '@/utils/format';

/** com.nexusiam.nhi.vo.AgentCallLogVO —— 入参与返回值只有摘要，原文从不落库。 */
interface CallLogRow {
  id: number;
  tenantId?: number;
  traceId?: string;
  agentId?: number;
  agentName?: string;
  callType?: string;
  toolName?: string;
  onBehalfOfUserId?: number;
  delegationId?: string;
  sessionId?: string;
  context?: Record<string, unknown> | null;
  argumentsDigest?: string;
  argumentsSize?: number;
  decision?: string;
  matchedPolicyCode?: string;
  denyReason?: string;
  resultStatus?: string;
  resultDigest?: string;
  resultSize?: number;
  errorMessage?: string;
  durationMs?: number;
  ip?: string;
  createdAt?: string;
}

/**
 * com.nexusiam.nhi.vo.AgentCallStatVO。同一结构复用于租户 Agent 排行、工具排行与按天趋势，
 * bucket 的含义由场景决定（Agent 名称 / 工具名 / yyyy-MM-dd）。
 */
interface CallStat {
  bucket?: string;
  agentId?: number;
  totalCalls?: number;
  allowedCalls?: number;
  deniedCalls?: number;
  stepUpCalls?: number;
  approvalRequiredCalls?: number;
  successCalls?: number;
  failedCalls?: number;
  avgDurationMs?: number;
  maxDurationMs?: number;
  distinctTools?: number;
  distinctUsers?: number;
  firstCalledAt?: string;
  lastCalledAt?: string;
}

/** com.nexusiam.nhi.vo.AgentCallReportVO */
interface CallReport {
  agentId?: number;
  agentRef?: string;
  name?: string;
  from?: string;
  to?: string;
  overview?: CallStat;
  daily?: CallStat[];
  topTools?: CallStat[];
  recentCalls?: CallLogRow[];
}

/** com.nexusiam.nhi.dto.AgentCallLogQuery 的线上形态，keyword 由 PageQuery 提供（模糊匹配工具名）。 */
interface QueryState {
  keyword?: string;
  agentId?: number;
  callType?: string;
  toolName?: string;
  decision?: string;
  resultStatus?: string;
  traceId?: string;
  delegationId?: string;
  sessionId?: string;
  onBehalfOfUserId?: number;
  deniedOnly?: boolean;
  from?: string;
  to?: string;
}

/** 筛选控件的本地值：时间是 Dayjs，提交前统一转成 QueryState。 */
interface FilterDraft {
  keyword?: string;
  agentId?: number;
  callType?: string;
  toolName?: string;
  decision?: string;
  resultStatus?: string;
  traceId?: string;
  delegationId?: string;
  sessionId?: string;
  onBehalfOfUserId?: number;
  deniedOnly?: boolean;
  range?: [Dayjs | null, Dayjs | null] | null;
}

/** Agent 下拉只需要能认出是谁，字段取自 AgentVO。 */
interface AgentOption {
  id: number;
  agentId?: string;
  name?: string;
}

const API = '/api/v1/agent-call-logs';
const AGENT_API = '/api/v1/agents';

/** 后端 @DateTimeFormat(iso = DATE_TIME) 只接受这种无时区的 ISO 串。 */
const ISO_LOCAL = 'YYYY-MM-DDTHH:mm:ss';

const TOP_AGENT_LIMIT = 10;
/** report 接口用 pageSize 作为工具排行的 limit，固定为 10，避免随列表分页大小变化。 */
const TOP_TOOL_LIMIT = 10;
/** Agent 下拉一次取足；后端 pageSize 上限 500。 */
const AGENT_OPTION_LIMIT = 200;

const CALL_TYPE_TEXT: Record<string, string> = {
  API: 'API 调用',
  DELEGATED_ACTION: '委派行动',
  TOOL: '工具调用',
};

const CALL_TYPE_OPTIONS = [
  { label: 'API 调用（API）', value: 'API' },
  { label: '委派行动（DELEGATED_ACTION）', value: 'DELEGATED_ACTION' },
  { label: '工具调用（TOOL）', value: 'TOOL' },
];

/** StatusTag 内置映射没有 STEP_UP 与 APPROVAL_REQUIRED，这里补齐四种裁决。 */
const DECISION_TAG: Record<string, { text: string; color?: string }> = {
  ALLOW: { text: '放行', color: 'success' },
  DENY: { text: '拒绝', color: 'error' },
  STEP_UP: { text: '要求升级认证', color: 'warning' },
  APPROVAL_REQUIRED: { text: '待人工审批', color: 'warning' },
};

const DECISION_OPTIONS = [
  { label: '放行（ALLOW）', value: 'ALLOW' },
  { label: '拒绝（DENY）', value: 'DENY' },
  { label: '要求升级认证（STEP_UP）', value: 'STEP_UP' },
  { label: '待人工审批（APPROVAL_REQUIRED）', value: 'APPROVAL_REQUIRED' },
];

const RESULT_TAG: Record<string, { text: string; color?: string }> = {
  SUCCESS: { text: '成功', color: 'success' },
  ERROR: { text: '失败', color: 'error' },
  TIMEOUT: { text: '超时', color: 'error' },
};

const RESULT_OPTIONS = [
  { label: '成功（SUCCESS）', value: 'SUCCESS' },
  { label: '失败（ERROR）', value: 'ERROR' },
  { label: '超时（TIMEOUT）', value: 'TIMEOUT' },
];

// presets 的值必须标注成元组，否则会被推断成 Dayjs[] 而通不过 antd 的类型
const RANGE_PRESETS: { label: string; value: [Dayjs, Dayjs] }[] = [
  { label: '最近 1 小时', value: [dayjs().subtract(1, 'hour'), dayjs()] },
  { label: '最近 24 小时', value: [dayjs().subtract(24, 'hour'), dayjs()] },
  { label: '最近 7 天', value: [dayjs().subtract(7, 'day'), dayjs()] },
  { label: '最近 30 天', value: [dayjs().subtract(30, 'day'), dayjs()] },
];

/**
 * Agent 调用审计检索台：只读。
 *
 * 不提供「新增调用日志」—— POST / 是给协议层与 Agent 自报写入的，管理端手工造一条流水
 * 等于往证据表里掺假数据；同样没有编辑与删除接口，清理只按保留期由内部任务执行。
 * 不用 CrudPage 也是这个原因：它的新增/删除按钮在这里都是错的。
 */
export default function AgentCallLogsPage() {
  const [draft, setDraft] = useState<FilterDraft>({});
  const [agentOptions, setAgentOptions] = useState<{ label: string; value: number }[]>([]);
  const [top, setTop] = useState<CallStat[]>([]);
  const [topLoading, setTopLoading] = useState(false);
  const [detail, setDetail] = useState<CallLogRow | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [reportAgentId, setReportAgentId] = useState<number | null>(null);
  const [report, setReport] = useState<CallReport | null>(null);
  const [reportLoading, setReportLoading] = useState(false);

  const table = usePagedTable<CallLogRow, QueryState>(
    (query) => get<PageResult<CallLogRow>>(API, query),
    { pageSize: 20 },
  );

  const loadTop = useCallback(async (from?: string, to?: string) => {
    setTopLoading(true);
    try {
      const rows = await get<CallStat[]>(`${API}/top-agents`, { from, to, limit: TOP_AGENT_LIMIT }, { silent: true });
      setTop(rows ?? []);
    } catch {
      setTop([]);
    } finally {
      setTopLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadTop(undefined, undefined);
    // Agent 下拉获取失败则留空，不固定兜底清单：与后端不一致的选项会静默查不到数据
    get<PageResult<AgentOption>>(AGENT_API, { pageNum: 1, pageSize: AGENT_OPTION_LIMIT }, { silent: true })
      .then((page) =>
        setAgentOptions(
          (page?.records ?? []).map((item) => ({
            value: item.id,
            label: item.agentId
              ? `${item.name ?? `#${item.id}`}（${item.agentId}）`
              : (item.name ?? `#${item.id}`),
          })),
        ),
      )
      .catch(() => setAgentOptions([]));
  }, [loadTop]);

  /** 查询、重置与排行下钻均使用这里，保证筛选控件、列表与统计窗口三者始终一致。 */
  const runSearch = (next: FilterDraft) => {
    setDraft(next);
    const wire = toWire(next);
    table.resetQuery(wire);
    void loadTop(wire.from, wire.to);
  };

  const openDetail = async (record: CallLogRow) => {
    setDetail(record);
    setDetailLoading(true);
    try {
      const full = await get<CallLogRow>(`${API}/${record.id}`);
      // 连点两行时晚到的响应不能覆盖后打开的那条
      setDetail((current) => (current?.id === record.id ? full ?? current : current));
    } catch {
      // 拉取失败就沿用列表里那条，拦截器已经提示过错误
    } finally {
      setDetailLoading(false);
    }
  };

  const openReport = async (agentId?: number | null) => {
    if (agentId == null) {
      return;
    }
    setReportAgentId(agentId);
    setReport(null);
    setReportLoading(true);
    try {
      const data = await get<CallReport>(`${API}/agents/${agentId}/report`, {
        from: table.query.from,
        to: table.query.to,
        pageSize: TOP_TOOL_LIMIT,
      });
      setReport(data ?? null);
    } catch {
      setReport(null);
    } finally {
      setReportLoading(false);
    }
  };

  const topColumns: TableColumnsType<CallStat> = [
    {
      title: 'Agent',
      dataIndex: 'bucket',
      width: 240,
      render: (value) => plain(value),
    },
    { title: '调用量', dataIndex: 'totalCalls', width: 100, render: (value) => plain(value) },
    { title: '放行', dataIndex: 'allowedCalls', width: 90, render: (value) => plain(value) },
    {
      title: '拒绝',
      dataIndex: 'deniedCalls',
      width: 90,
      render: (value) => (typeof value === 'number' && value > 0 ? <Typography.Text type="danger">{value}</Typography.Text> : plain(value)),
    },
    { title: '待审批', dataIndex: 'approvalRequiredCalls', width: 100, render: (value) => plain(value) },
    { title: '失败', dataIndex: 'failedCalls', width: 90, render: (value) => plain(value) },
    { title: '平均耗时', dataIndex: 'avgDurationMs', width: 110, render: (value) => durationText(value) },
    { title: '涉及工具', dataIndex: 'distinctTools', width: 100, render: (value) => plain(value) },
    { title: '代表用户', dataIndex: 'distinctUsers', width: 100, render: (value) => plain(value) },
    { title: '最近调用', dataIndex: 'lastCalledAt', width: 170, render: (value) => plain(value == null ? null : formatTime(String(value))) },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 140,
      render: (_: unknown, record) => (
        <Space size={2}>
          <Button type="link" size="small" disabled={record.agentId == null} onClick={() => void openReport(record.agentId)}>
            画像
          </Button>
          <Button
            type="link"
            size="small"
            disabled={record.agentId == null}
            onClick={() => runSearch({ ...draft, agentId: record.agentId })}
          >
            看明细
          </Button>
        </Space>
      ),
    },
  ];

  const columns: TableColumnsType<CallLogRow> = [
    { title: '时间', dataIndex: 'createdAt', width: 170, render: (value) => plain(value == null ? null : formatTime(String(value))) },
    {
      title: 'Agent',
      dataIndex: 'agentName',
      width: 200,
      render: (value, record) => (
        <Space size={6}>
          <span>{value || record.agentId || '-'}</span>
          <Hint>#{record.agentId ?? '-'}</Hint>
        </Space>
      ),
    },
    { title: '调用类型', dataIndex: 'callType', width: 120, render: (value) => labelOf(value, CALL_TYPE_TEXT) },
    { title: '工具', dataIndex: 'toolName', width: 220, render: mono },
    { title: '裁决', dataIndex: 'decision', width: 140, render: (value) => <StatusTag value={value == null ? null : String(value)} map={DECISION_TAG} /> },
    { title: '结果', dataIndex: 'resultStatus', width: 100, render: (value) => <StatusTag value={value == null ? null : String(value)} map={RESULT_TAG} /> },
    { title: '耗时', dataIndex: 'durationMs', width: 100, render: (value) => durationText(value) },
    { title: '代表用户', dataIndex: 'onBehalfOfUserId', width: 110, render: (value) => plain(value) },
    { title: '委派标识', dataIndex: 'delegationId', width: 200, render: mono },
    { title: 'Trace ID', dataIndex: 'traceId', width: 240, render: copyableMono },
    { title: '来源 IP', dataIndex: 'ip', width: 130, render: mono },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 130,
      render: (_: unknown, record) => (
        <Space size={2}>
          <Button
            type="link"
            size="small"
            onClick={(event) => {
              event.stopPropagation();
              void openDetail(record);
            }}
          >
            详情
          </Button>
          {record.agentId == null ? null : (
            <Button
              type="link"
              size="small"
              onClick={(event) => {
                event.stopPropagation();
                void openReport(record.agentId);
              }}
            >
              画像
            </Button>
          )}
        </Space>
      ),
    },
  ];

  const toolColumns: TableColumnsType<CallStat> = [
    { title: '工具', dataIndex: 'bucket', width: 220, render: mono },
    { title: '调用量', dataIndex: 'totalCalls', width: 100, render: (value) => plain(value) },
    { title: '拒绝', dataIndex: 'deniedCalls', width: 90, render: (value) => plain(value) },
    { title: '失败', dataIndex: 'failedCalls', width: 90, render: (value) => plain(value) },
    { title: '平均耗时', dataIndex: 'avgDurationMs', width: 110, render: (value) => durationText(value) },
    { title: '最近调用', dataIndex: 'lastCalledAt', width: 170, render: (value) => plain(value == null ? null : formatTime(String(value))) },
  ];

  const dailyColumns: TableColumnsType<CallStat> = [
    { title: '日期', dataIndex: 'bucket', width: 130, render: mono },
    { title: '调用量', dataIndex: 'totalCalls', width: 100, render: (value) => plain(value) },
    { title: '放行', dataIndex: 'allowedCalls', width: 90, render: (value) => plain(value) },
    { title: '拒绝', dataIndex: 'deniedCalls', width: 90, render: (value) => plain(value) },
    { title: '失败', dataIndex: 'failedCalls', width: 90, render: (value) => plain(value) },
    { title: '平均耗时', dataIndex: 'avgDurationMs', width: 110, render: (value) => durationText(value) },
  ];

  const recentColumns: TableColumnsType<CallLogRow> = [
    { title: '时间', dataIndex: 'createdAt', width: 170, render: (value) => plain(value == null ? null : formatTime(String(value))) },
    { title: '工具', dataIndex: 'toolName', width: 200, render: mono },
    { title: '裁决', dataIndex: 'decision', width: 140, render: (value) => <StatusTag value={value == null ? null : String(value)} map={DECISION_TAG} /> },
    { title: '结果', dataIndex: 'resultStatus', width: 100, render: (value) => <StatusTag value={value == null ? null : String(value)} map={RESULT_TAG} /> },
    { title: '耗时', dataIndex: 'durationMs', width: 100, render: (value) => durationText(value) },
    {
      title: '操作',
      key: '__actions',
      width: 80,
      render: (_: unknown, record) => (
        <Button
          type="link"
          size="small"
          onClick={() => {
            setReportAgentId(null);
            void openDetail(record);
          }}
        >
          详情
        </Button>
      ),
    },
  ];

  const overview = report?.overview ?? null;
  const overviewMetrics: MetricItem[] = [
    { label: '调用总数', value: overview?.totalCalls ?? null },
    { label: '放行', value: overview?.allowedCalls ?? null },
    { label: '拒绝', value: overview?.deniedCalls ?? null, tone: dangerTone(overview?.deniedCalls) },
    { label: '要求升级认证', value: overview?.stepUpCalls ?? null, tone: warningTone(overview?.stepUpCalls) },
    { label: '待人工审批', value: overview?.approvalRequiredCalls ?? null, tone: warningTone(overview?.approvalRequiredCalls) },
    { label: '执行失败', value: overview?.failedCalls ?? null, tone: dangerTone(overview?.failedCalls) },
    { label: '平均耗时', value: durationText(overview?.avgDurationMs) },
    { label: '最大耗时', value: durationText(overview?.maxDurationMs) },
    { label: '涉及工具数', value: overview?.distinctTools ?? null },
    { label: '代表用户数', value: overview?.distinctUsers ?? null },
  ];

  const context = detail?.context ?? null;
  const hasContext = context != null && Object.keys(context).length > 0;

  return (
    <PageContainer
      title="调用日志"
      description="哪个 Agent、代表谁、调用了什么工具、策略如何裁决、结果如何。入参与返回值只存 SHA-256 摘要与长度，原文从不落库；明细是证据，只读，不提供新增、编辑与删除。"
    >
      <SectionPanel
        title="Agent 调用量排行"
        description={topDescription(table.query.from, table.query.to)}
        extra={
          <Button
            size="small"
            icon={<ReloadOutlined />}
            loading={topLoading}
            onClick={() => void loadTop(table.query.from, table.query.to)}
          >
            刷新
          </Button>
        }
      >
        <DataTable<CallStat>
          source={{ records: top, loading: topLoading, pagination: false }}
          rowKey={(record) => `${record.agentId ?? ''}:${record.bucket ?? ''}`}
          size="small"
          columns={topColumns}
        />
      </SectionPanel>

      <SectionPanel
        title="检索条件"
        description="条件之间是「且」的关系，留空表示不限。除「工具名（模糊）」使用 LIKE 之外，其余文本条件在后端都是精确匹配。"
      >
        <Toolbar>
          <Select
            allowClear
            showSearch
            optionFilterProp="label"
            placeholder="Agent"
            style={{ width: 220 }}
            options={agentOptions}
            value={draft.agentId}
            onChange={(value) => setDraft({ ...draft, agentId: value })}
          />
          <Select
            allowClear
            placeholder="调用类型"
            style={{ width: 200 }}
            options={CALL_TYPE_OPTIONS}
            value={draft.callType}
            onChange={(value) => setDraft({ ...draft, callType: value })}
          />
          <Select
            allowClear
            placeholder="裁决"
            style={{ width: 220 }}
            options={DECISION_OPTIONS}
            value={draft.decision}
            onChange={(value) => setDraft({ ...draft, decision: value })}
          />
          <Select
            allowClear
            placeholder="执行结果"
            style={{ width: 170 }}
            options={RESULT_OPTIONS}
            value={draft.resultStatus}
            onChange={(value) => setDraft({ ...draft, resultStatus: value })}
          />
          <Input
            allowClear
            placeholder="工具名（模糊）"
            style={{ width: 180 }}
            value={draft.keyword ?? ''}
            onChange={(event) => setDraft({ ...draft, keyword: event.target.value })}
          />
          <Input
            allowClear
            placeholder="工具名（精确）"
            style={{ width: 180 }}
            value={draft.toolName ?? ''}
            onChange={(event) => setDraft({ ...draft, toolName: event.target.value })}
          />
          <Input
            allowClear
            placeholder="Trace ID"
            style={{ width: 220 }}
            value={draft.traceId ?? ''}
            onChange={(event) => setDraft({ ...draft, traceId: event.target.value })}
          />
          <Input
            allowClear
            placeholder="委派标识"
            style={{ width: 200 }}
            value={draft.delegationId ?? ''}
            onChange={(event) => setDraft({ ...draft, delegationId: event.target.value })}
          />
          <Input
            allowClear
            placeholder="会话 ID"
            style={{ width: 180 }}
            value={draft.sessionId ?? ''}
            onChange={(event) => setDraft({ ...draft, sessionId: event.target.value })}
          />
          <PersonSelect
            style={{ width: 200 }}
            placeholder="代表用户"
            value={draft.onBehalfOfUserId}
            onChange={(next) => setDraft({ ...draft, onBehalfOfUserId: next })}
          />
          <DatePicker.RangePicker
            showTime
            format="YYYY-MM-DD HH:mm:ss"
            allowEmpty={[true, true]}
            presets={RANGE_PRESETS}
            value={draft.range}
            onChange={(value) => setDraft({ ...draft, range: value })}
          />
          <Space size={6}>
            <Tooltip title="只看 decision 不是 ALLOW 的调用，是排查越权尝试的第一入口">
              <Switch
                size="small"
                checked={draft.deniedOnly === true}
                onChange={(checked) => runSearch({ ...draft, deniedOnly: checked })}
              />
            </Tooltip>
            <Hint>只看被拒绝</Hint>
          </Space>
          <Button type="primary" onClick={() => runSearch(draft)}>
            查询
          </Button>
          <Button onClick={() => runSearch({})}>重置</Button>
        </Toolbar>
      </SectionPanel>

      <SectionPanel title="调用明细" description="按记录 ID 倒序，最新的调用在前；点击任意一行查看完整记录。">
        <Toolbar>
          <Hint>命中 {table.total} 条</Hint>
          <div className="nx-toolbar-spacer" />
          <Button icon={<ReloadOutlined />} onClick={() => void table.reload()}>
            刷新
          </Button>
        </Toolbar>

        <DataTable<CallLogRow>
          source={table}
          rowKey="id"
          columns={columns}
          onRow={(record) => ({
            style: { cursor: 'pointer' },
            onClick: () => void openDetail(record),
          })}
        />
      </SectionPanel>

      <Drawer
        title={detail ? `调用详情 · #${detail.id}` : '调用详情'}
        size={820}
        open={detail !== null}
        onClose={() => setDetail(null)}
        destroyOnHidden
      >
        {detail ? (
          <Spin spinning={detailLoading}>
            <SectionPanel title="调用信息">
              <KeyValue columns={2} items={detailItems(detail)} />
            </SectionPanel>

            <SectionPanel title="内容与摘要" description="工具入参与返回值可能含个人信息甚至密钥，因此数据层只保留长度与 SHA-256 摘要，任何接口都拿不到原文。">
              <KeyValue
                columns={2}
                items={[
                  { label: '参数摘要（SHA-256）', value: mono(detail.argumentsDigest) },
                  { label: '参数长度', value: plain(detail.argumentsSize) },
                  { label: '结果摘要（SHA-256）', value: mono(detail.resultDigest) },
                  { label: '结果长度', value: plain(detail.resultSize) },
                ]}
              />
            </SectionPanel>

            {hasContext ? (
              <SectionPanel title="调用上下文" description="会话、任务与提示摘要，由上报方自行填写">
                <JsonBlock value={context} maxHeight={320} />
              </SectionPanel>
            ) : null}
          </Spin>
        ) : null}
      </Drawer>

      <Drawer
        title={report ? `Agent 画像 · ${report.name ?? report.agentRef ?? reportAgentId}` : 'Agent 画像'}
        size={900}
        open={reportAgentId !== null}
        onClose={() => setReportAgentId(null)}
        destroyOnHidden
      >
        <Spin spinning={reportLoading}>
          <SectionPanel
            title="调用总览"
            description={report ? `统计窗口 ${formatTime(report.from)} ~ ${formatTime(report.to)}` : '默认统计最近 30 天'}
            extra={
              <Button size="small" icon={<RobotOutlined />} loading={reportLoading} onClick={() => void openReport(reportAgentId)}>
                刷新
              </Button>
            }
          >
            <MetricGrid items={overviewMetrics} />
            {report?.agentRef ? (
              <div style={{ marginTop: 10 }}>
                <KeyValue
                  columns={2}
                  items={[
                    { label: 'Agent 标识', value: mono(report.agentRef) },
                    { label: 'Agent 主键', value: plain(report.agentId) },
                  ]}
                />
              </div>
            ) : null}
          </SectionPanel>

          <SectionPanel title={`工具排行 Top ${TOP_TOOL_LIMIT}`} description="按调用量倒序，拒绝量高说明该工具的策略与实际用法不匹配。">
            <DataTable<CallStat>
              source={{ records: report?.topTools ?? [], loading: reportLoading, pagination: false }}
              rowKey={(record) => String(record.bucket ?? '-')}
              size="small"
              columns={toolColumns}
            />
          </SectionPanel>

          <SectionPanel title="按天趋势" description="不引图表库，直接用表格给数；bucket 为 yyyy-MM-dd。">
            <DataTable<CallStat>
              source={{ records: report?.daily ?? [], loading: reportLoading, pagination: false }}
              rowKey={(record) => String(record.bucket ?? '-')}
              size="small"
              columns={dailyColumns}
            />
          </SectionPanel>

          <SectionPanel title="最近调用" description="从统计直接下钻到证据。">
            <DataTable<CallLogRow>
              source={{ records: report?.recentCalls ?? [], loading: reportLoading, pagination: false }}
              rowKey="id"
              size="small"
              columns={recentColumns}
            />
          </SectionPanel>
        </Spin>
      </Drawer>
    </PageContainer>
  );
}

function topDescription(from?: string, to?: string): string {
  if (!from && !to) {
    return `未指定时间窗口，后端默认统计最近 30 天，按调用量倒序取前 ${TOP_AGENT_LIMIT} 名。`;
  }
  return `统计窗口 ${from ? formatTime(from) : '不限'} ~ ${to ? formatTime(to) : '不限'}，按调用量倒序取前 ${TOP_AGENT_LIMIT} 名。`;
}

function toWire(draft: FilterDraft): QueryState {
  return {
    keyword: trimmed(draft.keyword),
    agentId: draft.agentId ?? undefined,
    callType: trimmed(draft.callType),
    toolName: trimmed(draft.toolName),
    decision: trimmed(draft.decision),
    resultStatus: trimmed(draft.resultStatus),
    traceId: trimmed(draft.traceId),
    delegationId: trimmed(draft.delegationId),
    sessionId: trimmed(draft.sessionId),
    onBehalfOfUserId: draft.onBehalfOfUserId ?? undefined,
    // deniedOnly=false 与不传等价，显式传 false 只会让 URL 变长
    deniedOnly: draft.deniedOnly === true ? true : undefined,
    from: draft.range?.[0]?.format(ISO_LOCAL),
    to: draft.range?.[1]?.format(ISO_LOCAL),
  };
}

function detailItems(record: CallLogRow): { label: ReactNode; value?: ReactNode }[] {
  return [
    { label: '记录 ID', value: plain(record.id) },
    { label: '调用时间', value: record.createdAt ? formatTime(record.createdAt) : null },
    { label: 'Agent', value: plain(record.agentName) },
    { label: 'Agent 主键', value: plain(record.agentId) },
    { label: '调用类型', value: labelOf(record.callType, CALL_TYPE_TEXT) },
    { label: '工具名', value: mono(record.toolName) },
    { label: '裁决', value: <StatusTag value={record.decision} map={DECISION_TAG} /> },
    { label: '命中策略码', value: mono(record.matchedPolicyCode) },
    { label: '拒绝原因', value: plain(record.denyReason) },
    { label: '执行结果', value: <StatusTag value={record.resultStatus} map={RESULT_TAG} /> },
    { label: '错误信息', value: plain(record.errorMessage) },
    { label: '耗时', value: durationText(record.durationMs) },
    { label: '代表用户 ID', value: plain(record.onBehalfOfUserId) },
    { label: '委派标识', value: mono(record.delegationId) },
    { label: '会话 ID', value: mono(record.sessionId) },
    { label: '来源 IP', value: mono(record.ip) },
    { label: 'Trace ID', value: copyableMono(record.traceId) },
    { label: '租户 ID', value: plain(record.tenantId) },
  ];
}

function trimmed(value?: string | null): string | undefined {
  return value == null || value.trim() === '' ? undefined : value.trim();
}

function dangerTone(value?: number | null): 'danger' | undefined {
  return value != null && value > 0 ? 'danger' : undefined;
}

function warningTone(value?: number | null): 'warning' | undefined {
  return value != null && value > 0 ? 'warning' : undefined;
}

function durationText(value: unknown): string {
  if (value == null || value === '') {
    return '-';
  }
  const ms = Number(value);
  return Number.isFinite(ms) ? `${Math.round(ms)} ms` : '-';
}

function plain(value: unknown): ReactNode {
  return value == null || value === '' ? <span className="nx-faint">-</span> : String(value);
}

function mono(value: unknown): ReactNode {
  return value == null || value === '' ? (
    <span className="nx-faint">-</span>
  ) : (
    <span className="nx-mono">{String(value)}</span>
  );
}

function copyableMono(value: unknown): ReactNode {
  if (value == null || value === '') {
    return <span className="nx-faint">-</span>
  }
  const text = String(value);
  return (
    <Typography.Text className="nx-mono" style={{ fontSize: 12 }} copyable={{ text }}>
      {text}
    </Typography.Text>
  );
}

function labelOf(value: unknown, labels: Record<string, string>): ReactNode {
  if (value == null || value === '') {
    return <span className="nx-faint">-</span>
  }
  const code = String(value);
  return labels[code] ?? code;
}

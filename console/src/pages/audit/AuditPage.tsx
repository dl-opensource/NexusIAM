import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import {
  Alert,
  Button,
  Col,
  DatePicker,
  Drawer,
  Form,
  Input,
  Row,
  Select,
  Space,
  Spin,
  Tooltip,
  Typography,
  type TableColumnsType,
} from 'antd';
import dayjs, { type Dayjs } from 'dayjs';
import { DownloadOutlined, ReloadOutlined, SafetyCertificateOutlined } from '@ant-design/icons';
import { get, reasonOf, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { AppSelect } from '@/components/EntitySelects';
import { PageContainer } from '@/components/PageContainer';
import { SubjectIdField } from '@/components/SubjectIdField';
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
import { useSession } from '@/store/session';
import { downloadFile } from '@/utils/download';
import { formatTime } from '@/utils/format';

/** com.nexusiam.audit.AuditRecord —— 检索列表与详情用的是同一个读取模型。 */
interface AuditRecord {
  id: number;
  seqNo?: number;
  tenantId?: number;
  traceId?: string;
  eventId?: string;
  category?: string;
  eventType?: string;
  action?: string;
  result?: string;
  severity?: string;
  actorType?: string;
  actorId?: string;
  actorName?: string;
  actorIp?: string;
  actorGeo?: string;
  actorDevice?: string;
  actorUserAgent?: string;
  targetType?: string;
  targetId?: string;
  targetName?: string;
  appId?: number;
  resource?: string;
  detail?: Record<string, unknown> | null;
  beforeValue?: unknown;
  afterValue?: unknown;
  errorCode?: string;
  errorMessage?: string;
  prevHash?: string;
  recordHash?: string;
  chainVerified?: boolean;
  createdAt?: string;
}

/**
 * com.nexusiam.audit.AuditSearchRequest 的线上形态。
 *
 * 多值条件（分类、事件类型、结果）后端收的是逗号分隔字符串而不是数组，
 * 时间范围是控制器上独立的 from / to 两个 @RequestParam，同样平铺在 query 里。
 */
interface AuditSearchQuery {
  keyword?: string;
  category?: string;
  eventType?: string;
  result?: string;
  /** 最低级别，含该级别及以上，单值 */
  minSeverity?: string;
  actorType?: string;
  actorId?: string;
  actorIp?: string;
  targetType?: string;
  targetId?: string;
  appId?: number;
  from?: string;
  to?: string;
}

/** 筛选表单的值：多选是数组、时间是 Dayjs，提交前统一转成 AuditSearchQuery。 */
interface FilterFormValues {
  range?: [Dayjs | null, Dayjs | null] | null;
  keyword?: string;
  category?: string[];
  eventType?: string[];
  result?: string[];
  minSeverity?: string;
  actorType?: string;
  actorId?: string;
  actorIp?: string;
  targetType?: string;
  targetId?: string;
  appId?: number | null;
}

/** GET /api/v1/audit/filters 的返回：四个枚举取值清单。 */
interface AuditFilterOptions {
  categories?: string[];
  results?: string[];
  severities?: string[];
  actorTypes?: string[];
}

/** GET /api/v1/audit/stats 的返回：按分类 / 结果 / 级别 / 主体类型聚合的计数。 */
interface AuditStats {
  from?: string;
  total?: number;
  byCategory?: Record<string, number>;
  byResult?: Record<string, number>;
  bySeverity?: Record<string, number>;
  byActorType?: Record<string, number>;
}

/** com.nexusiam.audit.AuditService.ChainVerificationResult */
interface ChainVerification {
  tenantId?: number;
  valid?: boolean;
  totalChecked?: number;
  firstBrokenSeqNo?: number | null;
  firstBrokenEventId?: string | null;
  headHash?: string | null;
  message?: string;
}

/** 后端 @DateTimeFormat(iso = DATE_TIME) 只接受这种无时区的 ISO 串。 */
const ISO_LOCAL = 'YYYY-MM-DDTHH:mm:ss';

/** 与 AuditController.EXPORT_LIMIT / AuditService.list() 的硬上限一致，改一处就得改三处。 */
const EXPORT_LIMIT = 5000;

const CATEGORY_TEXT: Record<string, string> = {
  AUTHENTICATION: '认证',
  AUTHORIZATION: '授权',
  USER_ADMIN: '用户管理',
  ORG_ADMIN: '组织管理',
  POLICY: '策略',
  SYNC: '身份同步',
  SESSION: '会话',
  // 与「会话」分开：会话是 IAM 自己的登录态，令牌是发给应用的凭据，
  // 两者的生命周期与处置手段完全不同（吊销会话不吊销令牌，反之亦然）
  TOKEN: 'OIDC 令牌',
  CONFIG: '系统配置',
  BRAND: '品牌定制',
  TEMPLATE: '消息模板',
  NHI: '非人类身份',
  AGENT: '智能体',
  CRYPTO: '密钥与加密',
  COMPLIANCE: '合规',
  SYSTEM: '系统',
};

const SEVERITY_TEXT: Record<string, string> = {
  DEBUG: '调试',
  INFO: '信息',
  WARN: '警告',
  ERROR: '错误',
  CRITICAL: '严重',
};

const RESULT_TEXT: Record<string, string> = {
  SUCCESS: '成功',
  FAILURE: '失败',
  DENIED: '已拒绝',
};

const ACTOR_TYPE_TEXT: Record<string, string> = {
  USER: '用户',
  SERVICE_ACCOUNT: '服务账号',
  AGENT: '智能体',
  SYSTEM: '系统',
  ANONYMOUS: '匿名',
};

/** StatusTag 内置映射里没有 FAILURE / DENIED 与 DEBUG / INFO / WARN，这里补齐。 */
const RESULT_TAG: Record<string, { text: string; color?: string }> = {
  SUCCESS: { text: '成功', color: 'success' },
  FAILURE: { text: '失败', color: 'error' },
  DENIED: { text: '已拒绝', color: 'error' },
};

const SEVERITY_TAG: Record<string, { text: string; color?: string }> = {
  DEBUG: { text: '调试', color: 'default' },
  INFO: { text: '信息', color: 'default' },
  WARN: { text: '警告', color: 'warning' },
  ERROR: { text: '错误', color: 'error' },
  CRITICAL: { text: '严重', color: 'error' },
};

/**
 * 审计日志检索台：多维检索 + 全量详情 + CSV 导出 + 哈希链完整性校验。
 *
 * 不用 CrudPage 是因为审计的筛选维度远超它的 filters 能力（时间范围、多值枚举、最低级别），
 * 而且审计记录只读 —— 没有新增/编辑/删除，套 CRUD 外壳反而误导。
 */
export default function AuditPage() {
  const { hasPermission } = useSession();
  const [form] = Form.useForm<FilterFormValues>();
  // 「行为人」的候选来自哪张实体表，取决于同一个筛选表单里的行为人类型
  const actorType = Form.useWatch('actorType', form);

  const [stats, setStats] = useState<AuditStats | null>(null);
  const [statsLoading, setStatsLoading] = useState(false);
  const [filters, setFilters] = useState<AuditFilterOptions | null>(null);
  const [dictionaryError, setDictionaryError] = useState<string | null>(null);
  const [eventTypes, setEventTypes] = useState<Record<string, number>>({});
  const [chain, setChain] = useState<{ result: ChainVerification; at: string } | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [detail, setDetail] = useState<AuditRecord | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const canExport = hasPermission('audit:export');
  const canVerify = hasPermission('audit:verify');

  const table = usePagedTable<AuditRecord, AuditSearchQuery>(
    (query) => get<PageResult<AuditRecord>>('/api/v1/audit/logs', query),
    { pageSize: 20 },
  );

  const loadStats = useCallback(async () => {
    setStatsLoading(true);
    try {
      setStats(await get<AuditStats>('/api/v1/audit/stats', undefined, { silent: true }));
    } catch {
      setStats(null);
    } finally {
      setStatsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadStats();
  }, [loadStats]);

  /**
   * 下拉取值清单。
   *
   * 获取失败则留空，不硬编码兜底：固定的枚举一旦与后端不一致，筛选会静默查不到数据。
   * 但「空下拉」与「取值清单获取失败」在界面上表现相同，审计员会理解为「没有这些取值」，
   * 因此失败原因必须显示在检索条件上方，并提供重试入口。
   */
  const loadDictionaries = useCallback(() => {
    setDictionaryError(null);
    Promise.all([
      get<AuditFilterOptions>('/api/v1/audit/filters', undefined, { silent: true }),
      get<Record<string, number>>('/api/v1/audit/event-types', undefined, { silent: true }),
    ])
      .then(([options, types]) => {
        setFilters(options ?? null);
        setEventTypes(types ?? {});
      })
      .catch((error: unknown) => {
        setFilters(null);
        setEventTypes({});
        setDictionaryError(reasonOf(error));
      });
  }, []);

  useEffect(() => {
    loadDictionaries();
  }, [loadDictionaries]);

  // presets 的值必须标注成元组，否则会被推断成 Dayjs[] 而通不过 antd 的类型
  const rangePresets: { label: string; value: [Dayjs, Dayjs] }[] = [
    { label: '最近 1 小时', value: [dayjs().subtract(1, 'hour'), dayjs()] },
    { label: '最近 24 小时', value: [dayjs().subtract(24, 'hour'), dayjs()] },
    { label: '最近 7 天', value: [dayjs().subtract(7, 'day'), dayjs()] },
    { label: '最近 30 天', value: [dayjs().subtract(30, 'day'), dayjs()] },
  ];

  const categoryOptions = useMemo(
    () =>
      (filters?.categories ?? []).map((code) => ({
        value: code,
        label: CATEGORY_TEXT[code] ? `${CATEGORY_TEXT[code]}（${code}）` : code,
      })),
    [filters],
  );

  const resultOptions = useMemo(
    () =>
      (filters?.results ?? []).map((code) => ({
        value: code,
        label: RESULT_TEXT[code] ? `${RESULT_TEXT[code]}（${code}）` : code,
      })),
    [filters],
  );

  const severityOptions = useMemo(
    () =>
      (filters?.severities ?? []).map((code) => ({
        value: code,
        label: `${SEVERITY_TEXT[code] ?? code}及以上（${code}）`,
      })),
    [filters],
  );

  const actorTypeOptions = useMemo(
    () =>
      (filters?.actorTypes ?? []).map((code) => ({
        value: code,
        label: ACTOR_TYPE_TEXT[code] ? `${ACTOR_TYPE_TEXT[code]}（${code}）` : code,
      })),
    [filters],
  );

  // 事件类型没有枚举可依赖，只能用近期真实出现过的取值，按命中次数倒序方便优先看到高频类型
  const eventTypeOptions = useMemo(
    () =>
      Object.entries(eventTypes)
        .sort((left, right) => right[1] - left[1])
        .map(([type]) => ({ value: type, label: type })),
    [eventTypes],
  );

  const openDetail = async (record: AuditRecord) => {
    setDetail(record);
    setDetailLoading(true);
    try {
      const full = await get<AuditRecord>(`/api/v1/audit/logs/${record.id}`);
      // 连点两行时晚到的响应不能覆盖后打开的那条
      setDetail((current) => (current?.id === record.id ? full ?? current : current));
    } catch {
      // 详情拉取失败时保留列表里的这条记录，拦截器已弹出错误提示
    } finally {
      setDetailLoading(false);
    }
  };

  const verifyChain = async () => {
    setVerifying(true);
    try {
      const result = await get<ChainVerification>('/api/v1/audit/chain/verify');
      setChain({ result, at: dayjs().format('YYYY-MM-DD HH:mm:ss') });
    } catch {
      setChain(null);
    } finally {
      setVerifying(false);
    }
  };

  const exportCsv = async () => {
    setExporting(true);
    try {
      // 该端点返回 text/csv 而不是 R<T> 信封，必须走 blob，不能用会自动拆信封的 get<T>()
      await downloadFile('/api/v1/audit/logs/export', { ...table.query }, 'audit-log.csv');
    } catch {
      // 拦截器已提示（downloadFile 内部也会把 JSON 错误体转成提示）
    } finally {
      setExporting(false);
    }
  };

  /** 用 resetQuery 而不是 setQuery：清空的筛选项必须从 query 里真正消失，否则会一直带在后续请求上。 */
  const toWireAndSearch = (values: FilterFormValues) => {
    table.resetQuery(toWire(values));
  };

  const failureCount = countOf(stats?.byResult, 'FAILURE');
  const deniedCount = countOf(stats?.byResult, 'DENIED');
  const highRiskCount = stats
    ? (countOf(stats.bySeverity, 'ERROR') ?? 0) + (countOf(stats.bySeverity, 'CRITICAL') ?? 0)
    : null;
  const metrics: MetricItem[] = [
    {
      label: '事件总数',
      value: stats?.total ?? null,
      hint: stats?.from ? `自 ${formatTime(stats.from)}` : '默认统计近 7 天',
    },
    { label: '成功', value: countOf(stats?.byResult, 'SUCCESS') },
    { label: '失败', value: failureCount, tone: toneOf(failureCount) },
    { label: '已拒绝', value: deniedCount, tone: toneOf(deniedCount) },
    { label: '高危事件', value: highRiskCount, tone: toneOf(highRiskCount), hint: 'ERROR 与 CRITICAL 之和' },
    { label: '认证类事件', value: countOf(stats?.byCategory, 'AUTHENTICATION') },
  ];

  const actorTypeSummary = stats?.byActorType
    ? Object.entries(stats.byActorType)
        .map(([code, hits]) => `${ACTOR_TYPE_TEXT[code] ?? code} ${hits}`)
        .join(' · ')
    : '';

  const columns: TableColumnsType<AuditRecord> = [
    {
      title: '时间',
      dataIndex: 'createdAt',
      width: 170,
      render: (value: unknown) => (
        <span style={{ whiteSpace: 'nowrap', fontVariantNumeric: 'tabular-nums' }}>
          {value == null || value === '' ? <span className="nx-faint">-</span> : formatTime(String(value))}
        </span>
      ),
    },
    { title: '序号', dataIndex: 'seqNo', width: 90, render: mono },
    {
      title: '分类',
      dataIndex: 'category',
      width: 120,
      render: (value: unknown) => labelOf(value, CATEGORY_TEXT),
    },
    { title: '事件类型', dataIndex: 'eventType', width: 220, render: mono },
    { title: '动作', dataIndex: 'action', width: 120, render: plain },
    {
      title: '结果',
      dataIndex: 'result',
      width: 90,
      render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={RESULT_TAG} />,
    },
    {
      title: '级别',
      dataIndex: 'severity',
      width: 90,
      render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={SEVERITY_TAG} />,
    },
    {
      title: '行为人',
      dataIndex: 'actorName',
      width: 190,
      render: (_: unknown, record) => (
        <Space size={6}>
          <span>{record.actorName || record.actorId || '-'}</span>
          {record.actorType ? <Hint>{ACTOR_TYPE_TEXT[record.actorType] ?? record.actorType}</Hint> : null}
        </Space>
      ),
    },
    { title: '行为人 IP', dataIndex: 'actorIp', width: 130, render: mono },
    {
      title: '目标',
      dataIndex: 'targetName',
      width: 200,
      render: (_: unknown, record) => (
        <Space size={6}>
          <span>{record.targetName || record.targetId || '-'}</span>
          {record.targetType ? <Hint>{record.targetType}</Hint> : null}
        </Space>
      ),
    },
    { title: '应用', dataIndex: 'appId', width: 90, render: plain },
    { title: 'Trace ID', dataIndex: 'traceId', width: 260, render: copyableMono },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 80,
      render: (_: unknown, record) => (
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
      ),
    },
  ];

  const before = detail?.beforeValue ?? null;
  const after = detail?.afterValue ?? null;

  return (
    <PageContainer
      title="审计日志"
      description="全量操作留痕，append-only 且带哈希链：任何改写、删除或插入都会在校验时暴露。点击任意一行查看完整记录。"
    >
      <SectionPanel
        title="审计态势"
        description={stats?.from ? `统计起点 ${formatTime(stats.from)}` : '默认统计最近 7 天'}
        extra={
          <>
            <Button size="small" icon={<ReloadOutlined />} loading={statsLoading} onClick={() => void loadStats()}>
              刷新
            </Button>
            {canVerify ? (
              <Tooltip title="逐条重算哈希并与前一条比对，任何篡改、删除或插入都会导致校验失败">
                <Button
                  size="small"
                  icon={<SafetyCertificateOutlined />}
                  loading={verifying}
                  onClick={() => void verifyChain()}
                >
                  校验哈希链
                </Button>
              </Tooltip>
            ) : null}
          </>
        }
      >
        <MetricGrid items={metrics} />
        {actorTypeSummary ? (
          <div style={{ marginTop: 10 }}>
            <Hint>主体类型分布：{actorTypeSummary}</Hint>
          </div>
        ) : null}
        {chain ? (
          <Alert
            style={{ marginTop: 12 }}
            type={chain.result.valid === true ? 'success' : 'error'}
            showIcon
            title={
              chain.result.valid === true
                ? `哈希链完整，共校验 ${chain.result.totalChecked ?? 0} 条记录`
                : `哈希链断裂：${chain.result.message ?? '存在被改写或删除的记录'}`
            }
            description={<KeyValue columns={2} items={chainItems(chain)} />}
          />
        ) : null}
      </SectionPanel>

      <SectionPanel title="检索条件" description="多值条件之间是「且」的关系；留空表示不限。">
        {dictionaryError ? (
          <Alert
            type="warning"
            showIcon
            style={{ marginBottom: 12 }}
            title={`筛选取值清单读取失败：${dictionaryError}`}
            description="分类、结果、级别、行为人类型与事件类型的下拉因此是空的，不代表这些取值不存在。其余条件与关键字仍可正常检索。"
            action={
              <Button size="small" type="link" onClick={loadDictionaries}>
                重试
              </Button>
            }
          />
        ) : null}
        <Form form={form} layout="vertical" onFinish={toWireAndSearch}>
          <Row gutter={12}>
            <Col span={8}>
              <Form.Item name="range" label="时间范围" tooltip="按记录落库时间过滤，起止可以只填一边">
                <DatePicker.RangePicker
                  showTime
                  format="YYYY-MM-DD HH:mm:ss"
                  style={{ width: '100%' }}
                  allowEmpty={[true, true]}
                  presets={rangePresets}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item
                name="keyword"
                label="关键字"
                tooltip="模糊匹配事件类型、动作、行为人名称、目标名称与行为人 IP"
              >
                <Input allowClear placeholder="如 login、zhangsan、10.0.0.1" />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="category" label="事件分类">
                <Select
                  mode="multiple"
                  allowClear
                  showSearch
                  optionFilterProp="label"
                  maxTagCount="responsive"
                  placeholder="全部分类"
                  options={categoryOptions}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="eventType" label="事件类型" tooltip="选项来自近 30 天真实出现过的事件类型，按命中次数倒序">
                <Select
                  mode="multiple"
                  allowClear
                  showSearch
                  optionFilterProp="label"
                  maxTagCount="responsive"
                  placeholder="全部类型"
                  options={eventTypeOptions}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="result" label="结果">
                <Select
                  mode="multiple"
                  allowClear
                  showSearch
                  optionFilterProp="label"
                  maxTagCount="responsive"
                  placeholder="全部结果"
                  options={resultOptions}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="minSeverity" label="最低级别" tooltip="含所选级别及以上，例如选 WARN 会同时命中 ERROR 与 CRITICAL">
                <Select allowClear showSearch optionFilterProp="label" placeholder="不限级别" options={severityOptions} />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="actorType" label="行为人类型">
                <Select
                  allowClear
                  showSearch
                  optionFilterProp="label"
                  placeholder="全部类型"
                  options={actorTypeOptions}
                  onChange={() => form.setFieldValue('actorId', undefined)}
                />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item
                name="actorId"
                label="行为人"
                tooltip="精确匹配。选了行为人类型就能按名字搜用户 / 服务账号 / Agent；类型留空时可以直接填原始 ID —— 审计记录比它引用的实体活得久，已删除主体的历史行只能这样过滤"
              >
                <ActorIdFilter actorType={actorType} />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="actorIp" label="行为人 IP" tooltip="按完整 IP 精确匹配">
                <Input allowClear placeholder="如 10.0.0.1" />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="appId" label="应用" tooltip="精确匹配。选「IAM 平台自身」可筛出平台级操作（app_id = 0）">
                <AppSelect platform placeholder="全部应用" />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="targetType" label="目标类型">
                <Input allowClear placeholder="如 USER / APP / ROLE" />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="targetId" label="目标 ID">
                <Input allowClear placeholder="目标对象主键" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item label=" " colon={false}>
                <Space>
                  <Button type="primary" htmlType="submit">
                    查询
                  </Button>
                  <Button
                    onClick={() => {
                      form.resetFields();
                      table.resetQuery({});
                    }}
                  >
                    重置
                  </Button>
                </Space>
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </SectionPanel>

      <SectionPanel title="检索结果" description="按哈希链序号倒序，最新记录在前。">
        <Toolbar>
          {/* 命中数超过上限时必须明说：后端 list() 是 Math.min(limit, 5000) 静默截断，
              审计员拿着一份少了七千行的 CSV 会以为它就是全部证据 */}
          {table.total > EXPORT_LIMIT ? (
            <Hint style={{ color: 'var(--nx-warn)' }}>
              命中 {table.total} 条，超出单次导出上限 {EXPORT_LIMIT} 条，导出的文件不完整；请缩小时间范围分批导出。
            </Hint>
          ) : (
            <Hint>
              命中 {table.total} 条 · 导出上限 {EXPORT_LIMIT} 条
            </Hint>
          )}
          <div className="nx-toolbar-spacer" />
          <Button icon={<ReloadOutlined />} onClick={() => void table.reload()}>
            刷新
          </Button>
          {canExport ? (
            <Tooltip
              title={
                table.total > EXPORT_LIMIT
                  ? `按当前筛选条件导出，但只会导出前 ${EXPORT_LIMIT} 条；请先缩小时间范围`
                  : `按当前筛选条件导出，单次最多 ${EXPORT_LIMIT} 条`
              }
            >
              <Button icon={<DownloadOutlined />} loading={exporting} onClick={() => void exportCsv()}>
                导出 CSV
              </Button>
            </Tooltip>
          ) : null}
        </Toolbar>

        <DataTable<AuditRecord>
          source={table}
          columns={columns}
          onRow={(record) => ({
            style: { cursor: 'pointer' },
            onClick: () => void openDetail(record),
          })}
        />
      </SectionPanel>

      <Drawer
        title={detail ? `审计详情 · 序号 ${detail.seqNo ?? '-'}` : '审计详情'}
        size={880}
        open={detail !== null}
        onClose={() => setDetail(null)}
        destroyOnHidden
      >
        {detail ? (
          <Spin spinning={detailLoading}>
            <SectionPanel title="事件信息">
              <KeyValue columns={2} items={detailItems(detail)} />
            </SectionPanel>

            {before != null || after != null ? (
              <SectionPanel title="变更对比" description="操作前后的取值，用于还原被修改的具体内容">
                {before != null && after != null ? (
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 12 }}>
                    <div>
                      <Hint>变更前</Hint>
                      <div style={{ marginTop: 6 }}>
                        <JsonBlock value={before} maxHeight={280} />
                      </div>
                    </div>
                    <div>
                      <Hint>变更后</Hint>
                      <div style={{ marginTop: 6 }}>
                        <JsonBlock value={after} maxHeight={280} />
                      </div>
                    </div>
                  </div>
                ) : (
                  <>
                    <Hint>{before != null ? '该事件只记录了变更前取值' : '该事件只记录了变更后取值'}</Hint>
                    <div style={{ marginTop: 6 }}>
                      <JsonBlock value={before ?? after} maxHeight={280} />
                    </div>
                  </>
                )}
              </SectionPanel>
            ) : null}

            {detail.detail ? (
              <SectionPanel title="事件详情">
                <JsonBlock value={detail.detail} maxHeight={320} />
              </SectionPanel>
            ) : null}

            <SectionPanel title="哈希链" description="本条记录的哈希由前一条哈希与规范化载荷共同决定">
              <KeyValue columns={1} items={chainDetailItems(detail)} />
            </SectionPanel>
          </Spin>
        ) : null}
      </Drawer>
    </PageContainer>
  );
}

function toWire(values: FilterFormValues): AuditSearchQuery {
  return {
    keyword: trimmed(values.keyword),
    category: joined(values.category),
    eventType: joined(values.eventType),
    result: joined(values.result),
    minSeverity: trimmed(values.minSeverity),
    actorType: trimmed(values.actorType),
    actorId: trimmed(values.actorId),
    actorIp: trimmed(values.actorIp),
    targetType: trimmed(values.targetType),
    targetId: trimmed(values.targetId),
    appId: values.appId ?? undefined,
    from: values.range?.[0]?.format(ISO_LOCAL),
    to: values.range?.[1]?.format(ISO_LOCAL),
  };
}

function trimmed(value?: string | null): string | undefined {
  return value == null || value.trim() === '' ? undefined : value.trim();
}

/** 后端多值条件收逗号分隔串，空数组要转成 undefined 以免发出 category= 这样的空条件。 */
function joined(values?: string[]): string | undefined {
  return values == null || values.length === 0 ? undefined : values.join(',');
}

/**
 * 行为人 ID 过滤器：把字符串列与认 number 的实体选择器对接起来。
 *
 * <p>后端 {@code AuditSearchRequest.actorId} 是字符串（{@code actor_id = ?} 精确匹配），
 * 而 {@link SubjectIdField} 认的是 number，这层只做两个方向的搬运，不额外校验：
 * 存进表单的永远是没有前导零的数字串，{@code toWire} 里的 {@code trimmed()} 拿到的形态与改造前一致。</p>
 *
 * <p>行为人类型不是那五类实体之一（SYSTEM / ANONYMOUS / 留空）时，
 * {@link SubjectIdField} 自己会退回数字输入，所以按原始 ID 取证检索的能力没有丢。</p>
 */
function ActorIdFilter({
  actorType,
  value,
  onChange,
}: {
  actorType?: string;
  value?: string;
  onChange?: (next?: string) => void;
}) {
  const parsed = value == null || value.trim() === '' ? Number.NaN : Number(value.trim());
  return (
    <SubjectIdField
      subjectType={actorType}
      value={Number.isFinite(parsed) ? parsed : undefined}
      onChange={(next) => onChange?.(next == null ? undefined : String(next))}
      placeholder="按名字搜索，或直接填 ID"
    />
  );
}

function countOf(map: Record<string, number> | undefined, key: string): number | null {
  if (!map) {
    return null;
  }
  const value = map[key];
  return typeof value === 'number' ? value : 0;
}

function toneOf(value: number | null): 'danger' | undefined {
  return value != null && value > 0 ? 'danger' : undefined;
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

function labelOf(value: unknown, labels: Record<string, string>): ReactNode {
  if (value == null || value === '') {
    return <span className="nx-faint">-</span>;
  }
  const code = String(value);
  return labels[code] ?? code;
}

function copyableMono(value: unknown): ReactNode {
  if (value == null || value === '') {
    return <span className="nx-faint">-</span>;
  }
  const text = String(value);
  return (
    <Typography.Text className="nx-mono" style={{ fontSize: 12 }} copyable={{ text }}>
      {text}
    </Typography.Text>
  );
}

function hashText(value?: string | null): ReactNode {
  if (value == null || value === '') {
    return <span className="nx-faint">-</span>;
  }
  return (
    <span className="nx-mono" style={{ fontSize: 12, wordBreak: 'break-all' }}>
      {value}
    </span>
  );
}

function chainItems(chain: { result: ChainVerification; at: string }): { label: string; value?: ReactNode }[] {
  const items: { label: string; value?: ReactNode }[] = [
    { label: '校验条数', value: chain.result.totalChecked ?? 0 },
    { label: '校验时间', value: chain.at },
  ];
  if (chain.result.valid === true) {
    items.push({ label: '链头哈希', value: hashText(chain.result.headHash) });
  } else {
    items.push({ label: '首个断点序号', value: chain.result.firstBrokenSeqNo ?? '-' });
    items.push({ label: '首个断点事件 ID', value: hashText(chain.result.firstBrokenEventId) });
    items.push({ label: '说明', value: '校验在首个断点处停止，其后的记录未纳入本次校验' });
  }
  return items;
}

function detailItems(record: AuditRecord): { label: string; value?: ReactNode }[] {
  return [
    { label: '时间', value: formatTime(record.createdAt) },
    { label: '链序号', value: record.seqNo ?? '-' },
    { label: '记录 ID', value: record.id },
    { label: '事件 ID', value: mono(record.eventId) },
    { label: 'Trace ID', value: copyableMono(record.traceId) },
    { label: '分类', value: labelOf(record.category, CATEGORY_TEXT) },
    { label: '事件类型', value: mono(record.eventType) },
    { label: '动作', value: plain(record.action) },
    { label: '结果', value: <StatusTag value={record.result} map={RESULT_TAG} /> },
    { label: '级别', value: <StatusTag value={record.severity} map={SEVERITY_TAG} /> },
    { label: '行为人类型', value: labelOf(record.actorType, ACTOR_TYPE_TEXT) },
    { label: '行为人 ID', value: mono(record.actorId) },
    { label: '行为人名称', value: plain(record.actorName) },
    { label: '行为人 IP', value: mono(record.actorIp) },
    { label: '归属地', value: plain(record.actorGeo) },
    { label: '设备', value: plain(record.actorDevice) },
    { label: 'User-Agent', value: plain(record.actorUserAgent) },
    { label: '目标类型', value: plain(record.targetType) },
    { label: '目标 ID', value: mono(record.targetId) },
    { label: '目标名称', value: plain(record.targetName) },
    { label: '应用 ID', value: plain(record.appId) },
    { label: '资源', value: mono(record.resource) },
    { label: '错误码', value: plain(record.errorCode) },
    { label: '错误信息', value: plain(record.errorMessage) },
    { label: '租户 ID', value: plain(record.tenantId) },
  ];
}

function chainDetailItems(record: AuditRecord): { label: string; value?: ReactNode }[] {
  return [
    {
      // chain_verified 是写入时打的标记（该行由 append-only 路径带着前一条哈希落库），
      // 不代表「这条记录已通过完整性校验」——整链是否被篡改以上方哈希链校验的结果为准。
      label: '写入时链标记',
      value: (
        <StatusTag
          value={record.chainVerified === true ? 'LINKED' : 'UNLINKED'}
          map={{
            LINKED: { text: '已链接', color: 'default' },
            UNLINKED: { text: '未链接', color: 'warning' },
          }}
        />
      ),
    },
    { label: '前一条哈希', value: hashText(record.prevHash) },
    { label: '本条哈希', value: hashText(record.recordHash) },
  ];
}

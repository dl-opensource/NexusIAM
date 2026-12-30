import { useCallback, useEffect, useLayoutEffect, useState, type ReactNode } from 'react';
import {
  Alert,
  Button,
  DatePicker,
  Drawer,
  Form,
  Input,
  Modal,
  Select,
  Space,
  Spin,
  Switch,
  Tooltip,
  type TableColumnsType,
} from 'antd';
import { useSearchParams } from 'react-router-dom';
import type { Dayjs } from 'dayjs';
import {
  alertApi,
  uebaApi,
  type AlertQuery,
  type AlertRecord,
  type AlertRuleCount,
  type AlertStats,
  type AlertSubjectCount,
  type DetectionType,
} from '@/api/ueba';
import { DataTable } from '@/components/DataTable';
import { PageContainer } from '@/components/PageContainer';
import { PersonSelect } from '@/components/PersonSelect';
import { SubjectIdField } from '@/components/SubjectIdField';
import {
  ConfirmAction,
  Hint,
  JsonBlock,
  KeyValue,
  MetricGrid,
  SectionPanel,
  StatusTag,
  TagList,
  Toolbar,
  type MetricItem,
} from '@/components/ui';
import { useEditorForm } from '@/hooks/useEditorForm';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastError, toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime, relativeTime } from '@/utils/format';

/** 后端 UebaTime 接受 yyyy-MM-dd[ HH:mm[:ss]] 与 ISO-8601，统一发送不含时区的本地时刻 */
const ISO_LOCAL = 'YYYY-MM-DDTHH:mm:ss';

/** UebaConstants.ALERT_TERMINAL_STATUSES；进入终态后不能再流转，且删除只允许发生在终态 */
const TERMINAL_STATUSES = ['RESOLVED', 'FALSE_POSITIVE', 'CLOSED'];

// STATUS_PRESET 里没有告警状态机这几个码，全部走 map 补
const STATUS_MAP: Record<string, { text: string; color: string }> = {
  OPEN: { text: '待处置', color: 'warning' },
  ACKNOWLEDGED: { text: '已确认', color: 'processing' },
  INVESTIGATING: { text: '调查中', color: 'processing' },
  RESOLVED: { text: '已关单', color: 'success' },
  FALSE_POSITIVE: { text: '误报', color: 'default' },
  CLOSED: { text: '已关闭', color: 'default' },
};

// 内置 preset 把 LOW/MEDIUM/HIGH 译成「低/中/高风险」，那是风险等级的说法；
// 告警的 severity 是「这条告警有多要紧」，用「危」以免与 riskScore 混为一谈
const SEVERITY_MAP: Record<string, { text: string; color: string }> = {
  LOW: { text: '低危', color: 'success' },
  MEDIUM: { text: '中危', color: 'warning' },
  HIGH: { text: '高危', color: 'error' },
  CRITICAL: { text: '严重', color: 'error' },
};

const NOTIFY_MAP: Record<string, { text: string; color: string }> = {
  PENDING: { text: '待发送', color: 'warning' },
  SENT: { text: '已送达', color: 'success' },
  PARTIAL: { text: '部分失败', color: 'warning' },
  FAILED: { text: '发送失败', color: 'error' },
  // 规则没配任何可用渠道或收件人，属于「按配置无需通知」而不是失败
  SKIPPED: { text: '无需通知', color: 'default' },
};

/** UebaConstants 的四个主体类型；没有目录接口，未知值原样展示 */
const SUBJECT_TYPE_MAP: Record<string, string> = {
  USER: '用户',
  SERVICE_ACCOUNT: '服务账号',
  AGENT: 'Agent',
  IP: '来源 IP',
};

/** 自动处置动作；告警上的 autoActionTaken 是实际执行结果，执行失败时会是 NONE */
const AUTO_ACTION_MAP: Record<string, string> = {
  NONE: '未自动处置',
  TERMINATE_SESSION: '已终止会话',
  REQUIRE_MFA: '已强制 MFA',
  DISABLE_USER: '已停用账号',
  BLOCK_IP: '已封禁来源 IP',
};

/** 下拉选项由上述映射派生，避免同一套枚举在页面中写两遍、修改一处遗漏另一处 */
function optionsOf(map: Record<string, { text: string }>): { label: string; value: string }[] {
  return Object.entries(map).map(([value, item]) => ({ label: item.text, value }));
}

function textOf(map: Record<string, string>, value?: string | null): string {
  if (value == null || value === '') {
    return '-';
  }
  return map[value] ?? value;
}

const STATUS_OPTIONS = optionsOf(STATUS_MAP);
const SEVERITY_OPTIONS = optionsOf(SEVERITY_MAP);
const NOTIFY_OPTIONS = optionsOf(NOTIFY_MAP);
const SUBJECT_TYPE_OPTIONS = Object.entries(SUBJECT_TYPE_MAP).map(([value, label]) => ({ label, value }));

interface AlertFilters {
  keyword?: string;
  status?: string;
  severity?: string;
  minSeverity?: string;
  detectionType?: string;
  ruleCode?: string;
  subjectType?: string;
  subjectId?: number;
  assigneeId?: number;
  notifyStatus?: string;
}

interface TransitValues {
  status?: string;
  resolutionNote?: string;
  assigneeId?: number;
}

interface NoteValues {
  resolutionNote?: string;
  assigneeId?: number;
}

function percent(value?: number | null): string | null {
  return value == null ? null : `${(value * 100).toFixed(1)}%`;
}

/**
 * 告警态势：窗口内的总量、分布与 Top 榜单。
 *
 * <p>纯只读，不放任何处置入口 —— 处置一律回到下面的列表，避免同一动作在两处各写一遍。
 * 分布类指标基于最近 5000 条采样，后端用 {@code sampled} 明确告知，这里照实说明而不假装精确。</p>
 */
function StatsPanel({
  stats,
  failed,
  loading,
  catalog,
  range,
  onRangeChange,
  onReload,
}: {
  stats: AlertStats | null;
  failed: boolean;
  loading: boolean;
  catalog: DetectionType[];
  range: [Dayjs | null, Dayjs | null] | null;
  onRangeChange: (value: [Dayjs | null, Dayjs | null] | null) => void;
  onReload: () => void;
}) {
  const detectionLabel = (code: string) =>
    catalog.find((item) => item.detectionType === code)?.label ?? code;

  const distribution = (source: Record<string, number> | undefined, label: (code: string) => string) =>
    Object.entries(source ?? {}).map(([code, count]) => ({ label: label(code), value: count }));

  const metrics: MetricItem[] = [
    { label: '告警总数', value: stats?.total ?? null },
    { label: '未归档', value: stats?.openCount ?? null, tone: (stats?.openCount ?? 0) > 0 ? 'warning' : undefined },
    { label: '无人认领', value: stats?.unassignedCount ?? null, tone: (stats?.unassignedCount ?? 0) > 0 ? 'warning' : undefined },
    { label: '严重', value: stats?.criticalCount ?? null, tone: (stats?.criticalCount ?? 0) > 0 ? 'danger' : undefined },
    { label: '高危', value: stats?.highCount ?? null, tone: (stats?.highCount ?? 0) > 0 ? 'danger' : undefined },
    { label: '通知失败', value: stats?.notifyFailedCount ?? null, tone: (stats?.notifyFailedCount ?? 0) > 0 ? 'danger' : undefined },
    {
      label: '平均处置时长（分钟）',
      value: stats?.meanMinutesToResolve ?? null,
      hint: '从确认算到归档，未归档的不计入',
    },
    {
      label: '误报率',
      value: percent(stats?.falsePositiveRate),
      ratio: stats?.falsePositiveRate,
      hint: '已归档告警中判为误报的占比',
    },
  ];

  const subjectColumns: TableColumnsType<AlertSubjectCount> = [
    {
      title: '主体',
      dataIndex: 'subjectName',
      render: (_, record) => (
        <div>
          <div>{record.subjectName || `#${record.subjectId ?? '-'}`}</div>
          <Hint>
            {textOf(SUBJECT_TYPE_MAP, record.subjectType)}
            {record.subjectId == null ? '' : ` · ID ${record.subjectId}`}
          </Hint>
        </div>
      ),
    },
    { title: '告警数', dataIndex: 'count', width: 100 },
  ];

  const ruleColumns: TableColumnsType<AlertRuleCount> = [
    {
      title: '规则',
      dataIndex: 'ruleCode',
      render: (_, record) => (
        <div>
          <div className="nx-mono" style={{ fontSize: 12 }}>
            {record.ruleCode || '-'}
          </div>
          <Hint>{record.detectionTypeLabel}</Hint>
        </div>
      ),
    },
    { title: '告警数', dataIndex: 'count', width: 100 },
  ];

  const byDetectionType = distribution(stats?.byDetectionType, detectionLabel);

  return (
    <SectionPanel
      title="告警态势"
      description={
        stats == null
          ? '取不到统计数据；下面的列表不受影响'
          : `统计窗口 ${formatTime(stats.from)} ~ ${formatTime(stats.to)}`
      }
      extra={
        <>
          <DatePicker.RangePicker
            showTime
            format="YYYY-MM-DD HH:mm:ss"
            value={range}
            onChange={(value) => onRangeChange(value)}
          />
          <Button size="small" loading={loading} onClick={onReload}>
            刷新
          </Button>
        </>
      }
    >
      {stats == null ? (
        failed ? (
          <Alert
            type="warning"
            showIcon
            title="告警统计读取失败"
            description="接口没有返回结果，可能是权限不足或后端不可用；下面的告警列表不受影响，点右上角刷新可重试。"
          />
        ) : (
          <div className="nx-empty">没有可用的告警统计。默认窗口是最近 30 天。</div>
        )
      ) : (
        <>
          <MetricGrid items={metrics} />
          {stats.sampled ? (
            <div style={{ marginTop: 10 }}>
              <Hint>
                窗口内共 {stats.total} 条告警，下面的分布与 Top 榜单基于最近 {stats.sampleSize} 条采样计算，
                是近似值；总数与未归档数是精确 COUNT。
              </Hint>
            </div>
          ) : null}
          <div style={{ marginTop: 16 }}>
            <KeyValue
              columns={3}
              items={[
                ...distribution(stats.byStatus, (code) => STATUS_MAP[code]?.text ?? code),
                ...distribution(stats.bySeverity, (code) => SEVERITY_MAP[code]?.text ?? code),
              ]}
            />
          </div>
          <div style={{ marginTop: 16 }}>
            <Hint>按检测类型</Hint>
            {byDetectionType.length === 0 ? (
              <div style={{ marginTop: 6 }}>
                <Hint>窗口内没有任何告警。</Hint>
              </div>
            ) : (
              <div style={{ marginTop: 6 }}>
                <KeyValue columns={3} items={byDetectionType} />
              </div>
            )}
          </div>
          <div style={{ marginTop: 16, display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 16 }}>
            <div>
              <Hint>告警最多的主体</Hint>
              <div style={{ marginTop: 6 }}>
                <DataTable<AlertSubjectCount>
                  size="small"
                  rowKey={(record) => `${record.subjectType ?? ''}:${record.subjectId ?? ''}`}
                  columns={subjectColumns}
                  source={{ records: stats.topSubjects ?? [], loading: false, pagination: false }}
                  locale={{ emptyText: <div className="nx-empty">窗口内没有可归因到主体的告警</div> }}
                />
              </div>
            </div>
            <div>
              <Hint>触发最多的规则</Hint>
              <div style={{ marginTop: 6 }}>
                <DataTable<AlertRuleCount>
                  size="small"
                  rowKey={(record) => record.ruleCode ?? '-'}
                  columns={ruleColumns}
                  source={{ records: stats.topRules ?? [], loading: false, pagination: false }}
                  locale={{ emptyText: <div className="nx-empty">窗口内的告警都不是规则触发的</div> }}
                />
              </div>
            </div>
          </div>
        </>
      )}
    </SectionPanel>
  );
}

/**
 * 安全告警处置台。
 *
 * <p>{@code ?id=} 深链接是硬需求：站内信与邮件里的告警链接固定拼成
 * {@code UebaConstants.ALERT_LINK_PREFIX + id}，收件人点开必须直接看到那条告警的详情，
 * 而不是一个还要自己搜一遍的列表。控制台路由表里全是扁平列表页，没有 {@code :id} 详情路由可用，
 * 所以这里自己读查询参数；参数在页面挂载期间变化（从站内信跳到另一条告警）同样要响应。</p>
 */
export default function AlertsPage() {
  const { hasPermission } = useSession();
  const [searchParams, setSearchParams] = useSearchParams();
  const linkedId = searchParams.get('id');

  const [draft, setDraft] = useState<AlertFilters>({});
  const [range, setRange] = useState<[Dayjs | null, Dayjs | null] | null>(null);
  const [openOnly, setOpenOnly] = useState(true);
  const [unassignedOnly, setUnassignedOnly] = useState(false);

  const [stats, setStats] = useState<AlertStats | null>(null);
  /** 统计接口成功时一定返回对象，所以 stats 为空只可能是请求失败，不该显示成「没有数据」 */
  const [statsFailed, setStatsFailed] = useState(false);
  const [statsLoading, setStatsLoading] = useState(false);
  const [statsRange, setStatsRange] = useState<[Dayjs | null, Dayjs | null] | null>(null);
  const [openCount, setOpenCount] = useState<number | null>(null);
  const [catalog, setCatalog] = useState<DetectionType[]>([]);

  const [detail, setDetail] = useState<AlertRecord | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [acting, setActing] = useState<AlertRecord | null>(null);
  const [noting, setNoting] = useState<AlertRecord | null>(null);
  const [acking, setAcking] = useState<AlertRecord | null>(null);
  const [saving, setSaving] = useState(false);

  const [transitForm, syncTransit] = useEditorForm<TransitValues>();
  const [noteForm, syncNote] = useEditorForm<NoteValues>();
  const [ackForm, syncAck] = useEditorForm<NoteValues>();

  // 确认是独立的权限点（ApiAccessRules 把 /acknowledge 单独映射到 alert:acknowledge），
  // 以 alert:write 作为替代判据只会渲染出必然返回 403 的按钮
  const canAck = hasPermission('alert:acknowledge');
  const canWrite = hasPermission('alert:write');
  const canDelete = hasPermission('alert:delete');

  const table = usePagedTable<AlertRecord, AlertQuery>(
    (query) => alertApi.page(query),
    // 处置台默认只看未归档：已关单的历史告警不该占满首屏
    { pageSize: 20, query: { openOnly: true } },
  );

  const applyQuery = () => {
    table.setQuery({
      ...draft,
      // false 必须变成 undefined：后端按 Boolean.TRUE.equals 判断，显式发 false 与不发一样，
      // 但空串会被 Spring 转 Boolean 时直接 400
      openOnly: openOnly || undefined,
      unassigned: unassignedOnly || undefined,
      from: range?.[0] ? range[0].format(ISO_LOCAL) : undefined,
      to: range?.[1] ? range[1].format(ISO_LOCAL) : undefined,
    });
  };

  const resetQuery = () => {
    setDraft({});
    setRange(null);
    setOpenOnly(true);
    setUnassignedOnly(false);
    table.resetQuery({ openOnly: true });
  };

  const loadStats = useCallback(() => {
    setStatsLoading(true);
    setStatsFailed(false);
    const from = statsRange?.[0] ? statsRange[0].format(ISO_LOCAL) : undefined;
    const to = statsRange?.[1] ? statsRange[1].format(ISO_LOCAL) : undefined;
    alertApi
      .stats(from, to)
      .then((data) => setStats(data ?? null))
      .catch(() => {
        setStats(null);
        setStatsFailed(true);
      })
      .finally(() => setStatsLoading(false));
    alertApi
      .countOpen()
      .then((count) => setOpenCount(typeof count === 'number' ? count : null))
      .catch(() => setOpenCount(null));
  }, [statsRange]);

  useEffect(() => {
    loadStats();
  }, [loadStats]);

  useEffect(() => {
    // 静默拉取：只持有 alert:* 的处置人员读不到 /ueba/detection-types，
    // 页面退化成手填检测类型编码，不该在处置台上弹一个 403
    uebaApi
      .detectionTypes()
      .then((data) => setCatalog(data ?? []))
      .catch(() => setCatalog([]));
  }, []);

  const refreshAll = useCallback(async () => {
    loadStats();
    await table.reload();
  }, [loadStats, table]);

  useEffect(() => {
    if (linkedId == null || linkedId.trim() === '') {
      return;
    }
    const id = Number(linkedId);
    if (!Number.isInteger(id) || id <= 0) {
      toastError(`地址栏里的告警 ID 无法识别：${linkedId}`);
      return;
    }
    let cancelled = false;
    setDetailLoading(true);
    alertApi
      .detail(id)
      .then((record) => {
        if (!cancelled) {
          setDetail(record ?? null);
        }
      })
      .catch(() => {
        // 拦截器已经提示了具体原因（不存在 / 不属于本租户 / 无权限），这里只收起抽屉
        if (!cancelled) {
          setDetail(null);
        }
      })
      .finally(() => {
        if (!cancelled) {
          setDetailLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [linkedId]);

  const closeDetail = useCallback(() => {
    setDetail(null);
    // 从列表点开的详情不带 ?id=，此时不必改写地址栏；带了就必须清掉，
    // 否则同一个链接刷新一次又会自动弹开
    if (linkedId != null) {
      const next = new URLSearchParams(searchParams);
      next.delete('id');
      setSearchParams(next, { replace: true });
    }
  }, [linkedId, searchParams, setSearchParams]);

  const afterAction = useCallback(
    async (updated: AlertRecord | null | undefined, message: string) => {
      toastSuccess(message);
      if (updated && updated.id != null) {
        // 所有处置接口都返回最新的 AlertVO，不必再 GET 一次详情
        setDetail((current) => (current != null && current.id === updated.id ? updated : current));
      }
      await refreshAll();
    },
    [refreshAll],
  );

  const run = useCallback(
    async (action: () => Promise<AlertRecord | undefined | null>, message: string) => {
      try {
        await afterAction(await action(), message);
      } catch {
        // axios 拦截器已经弹出错误提示
      }
    },
    [afterAction],
  );

  /**
   * 每次打开处置弹窗时把表单 store 对齐到本条告警。
   *
   * <p>不能靠 {@code <Form initialValues>} 传：rc-motion 的 asyncVisible 只有首次打开时是 undefined，
   * 之后每次重开都会把弹窗内容推迟一个 commit 再挂载，而 {@code <Form>} 挂载时执行的是
   * {@code merge(initialValues, store)}，旧 store 会覆盖新值 ——
   * 「处置告警 A → 取消 → 处置告警 B」看到的还是 A 的目标状态与备注。
   * 所以 FormStore 的 initialValues 恒为空，值一律用 setFieldsValue 显式写入。
   * 用 useLayoutEffect 而非 useEffect：后者在绘制后才跑，会闪一帧上一条告警的数据。</p>
   */
  useLayoutEffect(() => {
    if (syncTransit(acting !== null)) { transitForm.resetFields(); }
    if (acting) {
      // 刻意不回填已有备注：act 是整段覆盖，而关单要求非空备注。
      // 回填会让先前为其它目的写的备注自动充当本次处置结论，绕过 AlertService
      // 「关单必须有处置结论」的校验。改备注走「补充处置备注」弹窗，那边才回填。
      transitForm.setFieldsValue({ status: acting.nextStatuses?.[0] });
    }
  }, [acting, transitForm, syncTransit]);

  useLayoutEffect(() => {
    if (syncNote(noting !== null)) { noteForm.resetFields(); }
    if (noting) {
      noteForm.setFieldsValue({ resolutionNote: noting.resolutionNote });
    }
  }, [noting, noteForm, syncNote]);

  useLayoutEffect(() => {
    if (syncAck(acking !== null)) { ackForm.resetFields(); }
    if (acking) {
      ackForm.setFieldsValue({ resolutionNote: acking.resolutionNote });
    }
  }, [acking, ackForm, syncAck]);

  const transitStatus = Form.useWatch('status', transitForm);
  // 关单必须给出结论（AlertService.act 会拒绝空备注的归档），在表单上即拦截，避免用户收到 400
  const noteRequired = TERMINAL_STATUSES.includes(String(transitStatus ?? ''));

  const submitTransit = async () => {
    if (!acting) {
      return;
    }
    const values = await transitForm.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setSaving(true);
    try {
      await afterAction(
        await alertApi.transit(acting.id, {
          status: values.status,
          resolutionNote: values.resolutionNote,
          assigneeId: values.assigneeId,
        }),
        `告警已变更为「${STATUS_MAP[String(values.status)]?.text ?? values.status}」`,
      );
      setActing(null);
    } catch {
      // 拦截器已提示，保留表单让操作者改完重试
    } finally {
      setSaving(false);
    }
  };

  const submitNote = async () => {
    if (!noting) {
      return;
    }
    const values = await noteForm.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    const note = values.resolutionNote?.trim();
    if (!note && values.assigneeId == null) {
      toastError('请至少填写处置备注或指派处置人，否则本次提交不会产生任何变更');
      return;
    }
    setSaving(true);
    try {
      await afterAction(
        await alertApi.annotate(noting.id, {
          resolutionNote: note,
          assigneeId: values.assigneeId,
        }),
        '处置备注已更新',
      );
      setNoting(null);
    } catch {
      // 同上
    } finally {
      setSaving(false);
    }
  };

  const submitAck = async () => {
    if (!acking) {
      return;
    }
    const values = await ackForm.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setSaving(true);
    try {
      await afterAction(
        await alertApi.acknowledge(acking.id, values.resolutionNote?.trim() || undefined),
        '告警已确认，处置人记为你',
      );
      setAcking(null);
    } catch {
      // 同上
    } finally {
      setSaving(false);
    }
  };

  const detectionLabel = useCallback(
    (code?: string | null) => {
      if (code == null || code === '') {
        return null;
      }
      return catalog.find((item) => item.detectionType === code)?.label ?? code;
    },
    [catalog],
  );

  const columns: TableColumnsType<AlertRecord> = [
    {
      title: '告警编号',
      dataIndex: 'alertNo',
      width: 190,
      render: (value: string) =>
        value ? (
          <span className="nx-mono" style={{ fontSize: 12 }}>
            {value}
          </span>
        ) : (
          <span className="nx-faint">-</span>
        ),
    },
    {
      title: '标题',
      dataIndex: 'title',
      render: (_, record) => (
        <div>
          <div>{record.title || '-'}</div>
          <Hint>
            {[record.detectionTypeLabel ?? detectionLabel(record.detectionType), record.ruleCode]
              .filter(Boolean)
              .join(' · ')}
          </Hint>
        </div>
      ),
    },
    {
      title: '严重度',
      dataIndex: 'severity',
      width: 90,
      render: (value: string) => <StatusTag value={value} map={SEVERITY_MAP} fallback="未定级" />,
    },
    {
      title: '主体',
      dataIndex: 'subjectName',
      width: 200,
      render: (_, record) => (
        <div>
          <div>{record.subjectName || '-'}</div>
          <Hint>
            {textOf(SUBJECT_TYPE_MAP, record.subjectType)}
            {record.subjectId == null ? '' : ` · ID ${record.subjectId}`}
          </Hint>
        </div>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (value: string) => <StatusTag value={value} map={STATUS_MAP} />,
    },
    {
      title: '通知',
      dataIndex: 'notifyStatus',
      width: 170,
      render: (_, record) => (
        <div>
          <StatusTag value={record.notifyStatus} map={NOTIFY_MAP} fallback="未知" />
          {record.notifiedChannels && record.notifiedChannels.length > 0 ? (
            <div style={{ marginTop: 2 }}>
              <TagList values={record.notifiedChannels} max={3} />
            </div>
          ) : null}
        </div>
      ),
    },
    {
      title: '处置人',
      dataIndex: 'assigneeId',
      width: 90,
      render: (value?: number) =>
        value == null ? <span className="nx-faint">未指派</span> : <span className="nx-mono">{value}</span>,
    },
    { title: '风险分', dataIndex: 'riskScore', width: 80 },
    {
      title: '产生时间',
      dataIndex: 'createdAt',
      width: 170,
      render: (value: string) => (
        <div>
          <div>{formatTime(value)}</div>
          <Hint>{relativeTime(value)}</Hint>
        </div>
      ),
    },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 230,
      render: (_, record) => {
        const archived = record.open === false;
        // Space 按 Children.toArray 排布子项，Fragment 会被当成一个整体，所以要摊平成数组
        const items: ReactNode[] = [
          <Button key="detail" type="link" size="small" onClick={() => setDetail(record)}>
            详情
          </Button>,
        ];
        if (canAck && !archived && record.status === 'OPEN') {
          items.push(
            <Button key="ack" type="link" size="small" onClick={() => setAcking(record)}>
              确认
            </Button>,
          );
        }
        if (canWrite && (record.nextStatuses?.length ?? 0) > 0) {
          items.push(
            <Button key="transit" type="link" size="small" onClick={() => setActing(record)}>
              处置
            </Button>,
          );
        }
        if (canDelete && archived) {
          items.push(
            <ConfirmAction
              key="delete"
              title="删除该告警？"
              description="删除后告警本体与其处置记录一起消失，只剩审计日志里的事件痕迹，无法撤销。"
              onConfirm={() => run(() => alertApi.remove(record.id).then(() => undefined), '告警已删除')}
            >
              删除
            </ConfirmAction>,
          );
        }
        return <Space size={2} wrap>{items}</Space>;
      },
    },
  ];

  const drawerActions: ReactNode[] = detail
    ? [
        ...(canWrite && (detail.nextStatuses?.length ?? 0) > 0
          ? [
              <Button key="transit" size="small" onClick={() => setActing(detail)}>
                处置
              </Button>,
            ]
          : []),
        ...(canWrite
          ? [
              <Button key="note" size="small" onClick={() => setNoting(detail)}>
                补充备注
              </Button>,
            ]
          : []),
        ...(canWrite
          ? [
              <ConfirmAction
                key="renotify"
                size="small"
                type="default"
                title="重新发送该告警的通知？"
                description="会按规则配置的渠道再分发一次，收件人会重复收到同一条告警，发出去无法撤回。"
                onConfirm={() => run(() => alertApi.renotify(detail.id), '通知已重新分发')}
              >
                重新通知
              </ConfirmAction>,
            ]
          : []),
        ...(canDelete && detail.open === false
          ? [
              <ConfirmAction
                key="delete"
                size="small"
                type="default"
                title="删除该告警？"
                description="删除后告警本体与其处置记录一起消失，只剩审计日志里的事件痕迹，无法撤销。"
                onConfirm={async () => {
                  try {
                    await alertApi.remove(detail.id);
                  } catch {
                    // 拦截器已提示；抽屉要留着，否则操作者不知道为什么告警还在列表里
                    return;
                  }
                  toastSuccess('告警已删除');
                  closeDetail();
                  await refreshAll();
                }}
              >
                删除
              </ConfirmAction>,
            ]
          : []),
      ]
    : [];

  return (
    <PageContainer
      title="安全告警"
      description="UEBA 与阈值检测产生的告警：检索、确认、推进状态、补发通知与归档删除"
      extra={
        <>
          <Tooltip title="全租户精确的未归档告警数，不受下面统计窗口与筛选条件影响">
            <span>
              <Hint>未归档 {openCount == null ? '—' : openCount} 条</Hint>
            </span>
          </Tooltip>
          <Button onClick={() => void refreshAll()}>刷新</Button>
        </>
      }
    >
      <StatsPanel
        stats={stats}
        failed={statsFailed}
        loading={statsLoading}
        catalog={catalog}
        range={statsRange}
        onRangeChange={setStatsRange}
        onReload={loadStats}
      />

      <SectionPanel title="告警列表" description="按 ID 倒序；关键字命中编号、标题、主体名与解释文本">
        <Toolbar>
          <Input
            allowClear
            placeholder="编号 / 标题 / 主体 / 解释"
            style={{ width: 220 }}
            value={draft.keyword ?? ''}
            onChange={(event) => setDraft({ ...draft, keyword: event.target.value })}
            onPressEnter={applyQuery}
          />
          <Select
            allowClear
            placeholder="状态"
            style={{ width: 120 }}
            options={STATUS_OPTIONS}
            value={draft.status}
            onChange={(value) => setDraft({ ...draft, status: value })}
          />
          <Space size={6}>
            <Tooltip title="只看 OPEN / ACKNOWLEDGED / INVESTIGATING；选了具体状态时以状态为准">
              <Switch size="small" checked={openOnly} onChange={setOpenOnly} />
            </Tooltip>
            <Hint>只看未归档</Hint>
          </Space>
          <Select
            allowClear
            placeholder="严重度"
            style={{ width: 110 }}
            options={SEVERITY_OPTIONS}
            value={draft.severity}
            onChange={(value) => setDraft({ ...draft, severity: value })}
          />
          <Select
            allowClear
            placeholder="最低严重度"
            style={{ width: 130 }}
            options={SEVERITY_OPTIONS}
            value={draft.minSeverity}
            onChange={(value) => setDraft({ ...draft, minSeverity: value })}
          />
          {catalog.length > 0 ? (
            <Select
              allowClear
              showSearch
              optionFilterProp="label"
              placeholder="检测类型"
              style={{ width: 170 }}
              options={catalog.map((item) => ({
                label: item.label ?? item.detectionType ?? '-',
                value: item.detectionType ?? '',
              }))}
              value={draft.detectionType}
              onChange={(value) => setDraft({ ...draft, detectionType: value })}
            />
          ) : (
            <Tooltip title="没有读到检测类型目录（通常是当前账号只有 alert:* 权限），可直接填写后端编码，如 BRUTE_FORCE">
              <Input
                allowClear
                placeholder="检测类型编码"
                style={{ width: 170 }}
                value={draft.detectionType ?? ''}
                onChange={(event) => setDraft({ ...draft, detectionType: event.target.value })}
                onPressEnter={applyQuery}
              />
            </Tooltip>
          )}
          <Input
            allowClear
            placeholder="规则编码（精确）"
            style={{ width: 170 }}
            value={draft.ruleCode ?? ''}
            onChange={(event) => setDraft({ ...draft, ruleCode: event.target.value })}
            onPressEnter={applyQuery}
          />
          <Select
            allowClear
            placeholder="主体类型"
            style={{ width: 130 }}
            options={SUBJECT_TYPE_OPTIONS}
            value={draft.subjectType}
            onChange={(value) => setDraft({ ...draft, subjectType: value, subjectId: undefined })}
          />
          <SubjectIdField
            subjectType={draft.subjectType}
            value={draft.subjectId}
            onChange={(value) => setDraft({ ...draft, subjectId: value })}
            style={{ width: 200 }}
            placeholder="主体"
          />
          <PersonSelect
            value={draft.assigneeId}
            onChange={(value) => setDraft({ ...draft, assigneeId: value })}
            style={{ width: 200 }}
            placeholder="处置人"
          />
          <Space size={6}>
            <Tooltip title="只看还没有处置人的告警，值班交接时用它找出没人认领的事件">
              <Switch size="small" checked={unassignedOnly} onChange={setUnassignedOnly} />
            </Tooltip>
            <Hint>无人认领</Hint>
          </Space>
          <Select
            allowClear
            placeholder="通知状态"
            style={{ width: 130 }}
            options={NOTIFY_OPTIONS}
            value={draft.notifyStatus}
            onChange={(value) => setDraft({ ...draft, notifyStatus: value })}
          />
          <DatePicker.RangePicker
            showTime
            format="YYYY-MM-DD HH:mm:ss"
            value={range}
            onChange={(value) => setRange(value)}
          />
          <Button type="primary" onClick={applyQuery}>
            查询
          </Button>
          <Button onClick={resetQuery}>重置</Button>
          <div style={{ flex: 1 }} />
          <Button onClick={() => void table.reload()}>刷新</Button>
        </Toolbar>

        <DataTable<AlertRecord> rowKey="id" columns={columns} source={table} />
      </SectionPanel>

      <Drawer
        title={`告警详情${detail?.alertNo ? ` · ${detail.alertNo}` : ''}`}
        size={760}
        open={detail !== null || detailLoading}
        onClose={closeDetail}
        destroyOnHidden
        extra={drawerActions.length > 0 ? <Space size={8} wrap>{drawerActions}</Space> : undefined}
      >
        {detailLoading ? (
          <div style={{ padding: '48px 0', textAlign: 'center' }}>
            <Spin />
          </div>
        ) : detail ? (
          <>
            <KeyValue
              columns={2}
              items={[
                { label: '告警编号', value: <span className="nx-mono">{detail.alertNo}</span> },
                { label: '告警 ID', value: <span className="nx-mono">{detail.id}</span> },
                { label: '状态', value: <StatusTag value={detail.status} map={STATUS_MAP} /> },
                { label: '严重度', value: <StatusTag value={detail.severity} map={SEVERITY_MAP} fallback="未定级" /> },
                {
                  label: '检测类型',
                  value: [detail.detectionTypeLabel ?? detectionLabel(detail.detectionType), detail.detectionType]
                    .filter(Boolean)
                    .join(' · '),
                },
                {
                  label: '命中规则',
                  value: [detail.ruleCode, detail.ruleId == null ? null : `ID ${detail.ruleId}`]
                    .filter(Boolean)
                    .join(' · '),
                },
                { label: '主体', value: detail.subjectName },
                {
                  label: '主体类型 / ID',
                  value: (
                    <span>
                      {textOf(SUBJECT_TYPE_MAP, detail.subjectType)}
                      {detail.subjectId == null ? '' : ` · ${detail.subjectId}`}
                      {detail.subjectType === 'IP' ? (
                        <Hint style={{ marginLeft: 6 }}>
                          以 IP 为主体时这是由 IP 文本哈希派生的代理 ID，真实 IP 见主体名与证据
                        </Hint>
                      ) : null}
                    </span>
                  ),
                },
                { label: '综合风险分', value: detail.riskScore },
                {
                  label: '处置人',
                  value: detail.assigneeId == null ? '未指派' : <span className="nx-mono">{detail.assigneeId}</span>,
                },
                { label: '确认时间', value: formatTime(detail.acknowledgedAt) },
                { label: '归档时间', value: formatTime(detail.resolvedAt) },
                { label: '产生时间', value: formatTime(detail.createdAt) },
                { label: '最近更新', value: formatTime(detail.updatedAt) },
                { label: '通知状态', value: <StatusTag value={detail.notifyStatus} map={NOTIFY_MAP} fallback="未知" /> },
                { label: '送达渠道', value: <TagList values={detail.notifiedChannels} /> },
                { label: '自动处置', value: textOf(AUTO_ACTION_MAP, detail.autoActionTaken) },
                {
                  label: '关联审计',
                  value: <TagList values={(detail.relatedAuditIds ?? []).map(String)} max={8} />,
                },
                {
                  label: '可流转到',
                  value:
                    (detail.nextStatuses?.length ?? 0) > 0
                      ? (detail.nextStatuses ?? []).map((code) => STATUS_MAP[code]?.text ?? code).join('、')
                      : '已归档，不能再流转',
                },
                { label: '租户 ID', value: detail.tenantId },
              ]}
            />

            <div style={{ marginTop: 20 }}>
              <Hint>异常解释</Hint>
              <div style={{ marginTop: 6, fontSize: 13, lineHeight: 1.8 }}>
                {detail.explainText || <span className="nx-faint">这条告警没有解释文本。</span>}
              </div>
            </div>

            <div style={{ marginTop: 16 }}>
              <Hint>处置建议</Hint>
              <div style={{ marginTop: 6, fontSize: 13, lineHeight: 1.8, whiteSpace: 'pre-wrap' }}>
                {detail.aiExplanation || (
                  <span className="nx-faint">
                    本条告警没有处置建议：命中它的检测规则关闭了「AI 解释」开关，可在「检测规则」中为该规则开启。
                  </span>
                )}
              </div>
            </div>

            <div style={{ marginTop: 16 }}>
              <Hint>处置备注</Hint>
              <div style={{ marginTop: 6, fontSize: 13, lineHeight: 1.8 }}>
                {detail.resolutionNote || <span className="nx-faint">还没有人写过处置备注。</span>}
              </div>
            </div>

            <div style={{ marginTop: 20 }}>
              <Hint>判定依据（证据）</Hint>
              <div style={{ marginTop: 6 }}>
                {detail.evidence && Object.keys(detail.evidence).length > 0 ? (
                  <JsonBlock value={detail.evidence} maxHeight={420} />
                ) : (
                  <span className="nx-faint">这条告警没有留下证据 JSON。</span>
                )}
              </div>
            </div>
          </>
        ) : null}
      </Drawer>

      <Modal
        title={`处置告警 · ${acting?.alertNo ?? ''}`}
        open={acting !== null}
        onCancel={() => setActing(null)}
        onOk={() => void submitTransit()}
        confirmLoading={saving}
        okText="提交"
        cancelText="取消"
        width={620}
        destroyOnHidden
        mask={{ closable: false }}
      >
        <div style={{ marginBottom: 12 }}>
          <Hint>
            当前状态 {STATUS_MAP[String(acting?.status ?? '')]?.text ?? acting?.status ?? '-'}
            ，可选的后续状态由后端状态机给出；已归档的告警不能重新打开。
          </Hint>
        </div>
        {/* 不给 initialValues：值由上面的 useLayoutEffect 写入，留在 FormStore 里会被下次打开 merge 回来 */}
        <Form form={transitForm} layout="vertical">
          <Form.Item name="status" label="目标状态" rules={[{ required: true, message: '请选择目标状态' }]}>
            <Select
              options={(acting?.nextStatuses ?? []).map((code) => ({
                label: STATUS_MAP[code]?.text ?? code,
                value: code,
              }))}
            />
          </Form.Item>
          {acting?.resolutionNote ? (
            <div style={{ marginBottom: 12 }}>
              <Hint>原有备注（提交后会被下面填写的内容整段覆盖）：{acting.resolutionNote}</Hint>
            </div>
          ) : null}
          <Form.Item
            name="resolutionNote"
            label="处置备注"
            tooltip="关单（已关单 / 误报 / 已关闭）时必填；提交后会覆盖原有备注"
            rules={[
              { required: noteRequired, message: '关单必须填写处置结论，否则等于静默清除该安全事件' },
              { max: 512, message: '处置备注最长 512 字符' },
            ]}
          >
            <Input.TextArea rows={4} maxLength={512} showCount placeholder="发生了什么、如何核实、采取了哪些措施" />
          </Form.Item>
          <Form.Item
            name="assigneeId"
            label="指派给"
            tooltip="按登录名、姓名或邮箱搜索；留空则记为当前操作者"
          >
            <PersonSelect placeholder="留空 = 我自己" />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title={`补充处置备注 · ${noting?.alertNo ?? ''}`}
        open={noting !== null}
        onCancel={() => setNoting(null)}
        onOk={() => void submitNote()}
        confirmLoading={saving}
        okText="保存"
        cancelText="取消"
        width={620}
        destroyOnHidden
        mask={{ closable: false }}
      >
        <div style={{ marginBottom: 12 }}>
          <Hint>
            这个接口只更新备注与处置人，不会推进状态（后端有意丢弃请求体里的 status）；
            备注会覆盖原有内容，指派人留空则记为当前操作者。
          </Hint>
        </div>
        <Form form={noteForm} layout="vertical">
          <Form.Item
            name="resolutionNote"
            label="处置备注"
            rules={[{ max: 512, message: '处置备注最长 512 字符' }]}
          >
            <Input.TextArea rows={4} maxLength={512} showCount placeholder="补充一条调查记录" />
          </Form.Item>
          <Form.Item name="assigneeId" label="改派给" tooltip="按登录名、姓名或邮箱搜索；留空则记为当前操作者">
            <PersonSelect placeholder="留空 = 我自己" />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title={`确认告警 · ${acking?.alertNo ?? ''}`}
        open={acking !== null}
        onCancel={() => setAcking(null)}
        onOk={() => void submitAck()}
        confirmLoading={saving}
        okText="确认接管"
        cancelText="取消"
        width={560}
        destroyOnHidden
        mask={{ closable: false }}
      >
        <div style={{ marginBottom: 12 }}>
          <Hint>
            确认表示「我看见了并接管」：状态推进到已确认，处置人固定记为当前操作者，
            不能指派给别人；确认时间同时作为处置时长（MTTR）的起点。
          </Hint>
        </div>
        <Form form={ackForm} layout="vertical">
          <Form.Item
            name="resolutionNote"
            label="处置备注（可选）"
            rules={[{ max: 512, message: '处置备注最长 512 字符' }]}
          >
            <Input.TextArea rows={3} maxLength={512} showCount placeholder="例如：已联系本人核实，等待回复" />
          </Form.Item>
        </Form>
      </Modal>
    </PageContainer>
  );
}

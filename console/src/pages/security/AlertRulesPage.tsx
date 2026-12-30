import { useCallback, useEffect, useLayoutEffect, useState, type ReactNode } from 'react';
import {
  Alert,
  Button,
  DatePicker,
  Drawer,
  Form,
  Input,
  InputNumber,
  Modal,
  Select,
  Space,
  Switch,
  Tooltip,
  type TableColumnsType,
} from 'antd';
import { useNavigate } from 'react-router-dom';
import type { Dayjs } from 'dayjs';
import {
  uebaApi,
  type AlertRule,
  type AlertRuleQuery,
  type AlertRuleSaveRequest,
  type DetectionRun,
  type DetectionType,
  type ThresholdHint,
} from '@/api/ueba';
import { DataTable } from '@/components/DataTable';
import { RoleCodeTags, WebhookSelect } from '@/components/EntitySelects';
import { PageContainer } from '@/components/PageContainer';
import { PersonMultiSelect } from '@/components/PersonSelect';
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
import { formatTime } from '@/utils/format';

/** 后端 UebaTime 接受 yyyy-MM-dd[ HH:mm[:ss]] 与 ISO-8601，统一发送不含时区的本地时刻 */
const ISO_LOCAL = 'YYYY-MM-DDTHH:mm:ss';

/** UebaConstants.RULE_CATEGORIES；没有目录接口，未知值原样展示 */
const CATEGORY_MAP: Record<string, string> = {
  UEBA: '行为基线',
  THRESHOLD: '阈值',
  PATTERN: '模式',
  COMPLIANCE: '合规',
};

const SEVERITY_MAP: Record<string, { text: string; color: string }> = {
  LOW: { text: '低危', color: 'success' },
  MEDIUM: { text: '中危', color: 'warning' },
  HIGH: { text: '高危', color: 'error' },
  CRITICAL: { text: '严重', color: 'error' },
};

const RULE_STATUS_MAP: Record<string, { text: string; color: string }> = {
  ACTIVE: { text: '生效中', color: 'success' },
  DISABLED: { text: '已停用', color: 'default' },
};

/** 自动处置：规则里配的是「命中后要做什么」，告警上的 autoActionTaken 才是实际做了什么 */
const AUTO_ACTION_MAP: Record<string, string> = {
  NONE: '不自动处置',
  TERMINATE_SESSION: '终止会话',
  REQUIRE_MFA: '强制 MFA',
  DISABLE_USER: '停用账号',
  BLOCK_IP: '封禁来源 IP',
};

const AUTO_ACTION_OPTIONS = Object.entries(AUTO_ACTION_MAP).map(([value, label]) => ({ label, value }));
const CATEGORY_OPTIONS = Object.entries(CATEGORY_MAP).map(([value, label]) => ({ label, value }));
const SEVERITY_OPTIONS = Object.entries(SEVERITY_MAP).map(([value, item]) => ({ label: item.text, value }));

/** UebaConstants.CHANNELS；渠道编码本身就是配置里要填的值，不做二次翻译 */
const CHANNEL_OPTIONS = ['INBOX', 'EMAIL', 'SMS', 'WEBHOOK', 'DINGTALK', 'FEISHU', 'WECOM'].map((value) => ({
  label: value,
  value,
}));

/**
 * 新建表单的初始值。
 *
 * <p>取自 AlertRuleService.apply() 的兜底值，使表单展示的即服务端在字段留空时实际写入的值。
 * 刻意不写进 {@code <Form initialValues>}：FormStore 的 initialValues 一旦有值，
 * 弹窗重开时的 {@code merge(initialValues, store)} 会让上一条规则的输入覆盖本条，
 * 因此一律由 useLayoutEffect 用 setFieldsValue 显式写入。</p>
 */
const BLANK_RULE = {
  category: 'UEBA',
  severity: 'MEDIUM',
  autoAction: 'NONE',
  windowMinutes: 60,
  cooldownMinutes: 60,
  channels: ['INBOX'],
  aiExplainEnabled: true,
  enabled: true,
};

interface RuleFilters {
  keyword?: string;
  category?: string;
  detectionType?: string;
  severity?: string;
  status?: string;
  enabled?: boolean;
}

interface RuleFormValues {
  code?: string;
  name?: string;
  description?: string;
  category?: string;
  detectionType?: string;
  conditionExpr?: string;
  windowMinutes?: number;
  severity?: string;
  channels?: string[];
  notifyUserIds?: number[];
  notifyRoleCodes?: string[];
  webhookId?: number;
  autoAction?: string;
  cooldownMinutes?: number;
  aiExplainEnabled?: boolean;
  enabled?: boolean;
  /** 键名来自检测类型目录的 ThresholdHint.key，前端不保留一份副本 */
  threshold?: Record<string, ThresholdCell>;
}

/**
 * 阈值单元格在表单里的取值，由 {@link ThresholdField} 用到的两种控件决定：
 * InputNumber 给 number，tags 选择器给 string[]，清空后是 null。
 */
type ThresholdCell = number | string[] | null;

/**
 * 库中的 threshold JSON → 表单控件可接受的值。
 *
 * <p>STRING_LIST 存储的是 JSON 数组，元素类型不受约束，统一转为字符串再传入 tags 输入框；
 * 数字原样交给 InputNumber（JSON 中写成字符串的数字也接受，运维改库时容易写成 "5"）。</p>
 *
 * <p>其余无法用这两种控件表达的值（对象、布尔）一律留空：强制转为字符串只会使 InputNumber
 * 显示 NaN，保存时又把一个非法值写回库中。</p>
 */
function thresholdCell(value: unknown): ThresholdCell {
  if (Array.isArray(value)) {
    return value.map(String);
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : null;
  }
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value.trim());
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

/** 弹窗的三种打开方式：新建、覆盖平台内置规则（预填同编码）、编辑租户规则 */
type RuleDraft = { mode: 'create' } | { mode: 'override'; rule: AlertRule } | { mode: 'edit'; rule: AlertRule };

function textOf(map: Record<string, string>, value?: string | null): string {
  if (value == null || value === '') {
    return '-';
  }
  return map[value] ?? value;
}

function blank(value?: string | null): string | undefined {
  const text = value?.trim();
  return text == null || text === '' ? undefined : text;
}

/**
 * 一条阈值提示的表单控件。
 *
 * <p>控件类型完全由目录给出的 {@code type} 决定：INT/DOUBLE 是数字框，STRING_LIST 是标签输入。
 * 前端不留一份「哪个检测类型有哪些阈值键」的副本 —— 后端增加一个键时，固定的副本会静默遗漏，
 * 而漏掉的键在保存时会被 AlertRuleService.validateThreshold 当成非法键直接拒绝。</p>
 */
function ThresholdField({ hint }: { hint: ThresholdHint }) {
  const key = hint.key ?? '';
  const label = hint.label ?? key;
  const type = String(hint.type ?? 'INT').toUpperCase();
  const fallback =
    hint.defaultValue == null
      ? '留空使用系统默认值'
      : `系统默认值：${Array.isArray(hint.defaultValue) ? hint.defaultValue.join('、') : String(hint.defaultValue)}`;
  return (
    <Form.Item name={['threshold', key]} label={label} tooltip={`${fallback}；键名 ${key} 会原样写进规则的 threshold JSON`}>
      {type === 'STRING_LIST' ? (
        <Select mode="tags" tokenSeparators={[',', ' ']} placeholder="输入后回车，可填多个" />
      ) : (
        <InputNumber
          style={{ width: '100%' }}
          step={type === 'DOUBLE' ? 0.1 : 1}
          min={0}
          controls={type !== 'DOUBLE'}
          placeholder="留空使用系统默认值"
        />
      )}
    </Form.Item>
  );
}

/** 检测类型目录：规则表单与手动检测的下拉全部由它驱动，是本页的事实来源。 */
function CatalogPanel({
  catalog,
  loading,
  failed,
  onReload,
}: {
  catalog: DetectionType[];
  loading: boolean;
  failed: boolean;
  onReload: () => void;
}) {
  const columns: TableColumnsType<DetectionType> = [
    {
      title: '检测类型',
      dataIndex: 'label',
      width: 180,
      render: (_, record) => (
        <div>
          <div>{record.label ?? record.detectionType ?? '-'}</div>
          <Hint>
            <span className="nx-mono">{record.detectionType}</span>
          </Hint>
        </div>
      ),
    },
    { title: '判定逻辑', dataIndex: 'description', width: 360 },
    { title: '默认分类', dataIndex: 'category', width: 110, render: (value: string) => textOf(CATEGORY_MAP, value) },
    {
      title: '默认严重度',
      dataIndex: 'severity',
      width: 110,
      render: (value: string) => <StatusTag value={value} map={SEVERITY_MAP} fallback="未定级" />,
    },
    { title: '默认窗口', dataIndex: 'windowMinutes', width: 110, render: (value?: number) => (value == null ? '-' : `${value} 分钟`) },
    { title: '默认自动处置', dataIndex: 'autoAction', width: 130, render: (value: string) => textOf(AUTO_ACTION_MAP, value) },
    {
      title: '依赖基线',
      dataIndex: 'baselineRequired',
      width: 110,
      render: (value?: boolean) =>
        value ? (
          <Tooltip title="基线没建立或置信度不足时，这项检测会静默跳过，不会产生任何告警">
            <span>是</span>
          </Tooltip>
        ) : (
          '否'
        ),
    },
    {
      title: '实时',
      dataIndex: 'realtime',
      width: 90,
      render: (value?: boolean) => (value ? '事件驱动' : '仅批量扫描'),
    },
    {
      title: '可调阈值',
      key: '__thresholds',
      width: 100,
      render: (_, record) => (record.thresholds?.length ?? 0) > 0 ? `${record.thresholds?.length} 项` : '无',
    },
  ];

  return (
    <SectionPanel
      title="检测类型目录"
      description="服务端下发的检测项清单：判定逻辑、默认严重度与窗口、是否需要基线、可配置的阈值键"
      extra={
        <Button size="small" loading={loading} onClick={onReload}>
          重新加载
        </Button>
      }
    >
      {failed ? (
        <Alert
          type="error"
          showIcon
          title="检测类型目录加载失败"
          description="检测类型与阈值项由该目录驱动，取不到就无法新建或编辑规则。请点「重新加载」重试。"
        />
      ) : (
        <DataTable<DetectionType>
          rowKey={(record) => record.detectionType ?? '-'}
          size="small"
          columns={columns}
          source={{ records: catalog, loading, pagination: false }}
          expandable={{
            expandedRowRender: (record) =>
              (record.thresholds?.length ?? 0) === 0 ? (
                <Hint>
                  该检测类型没有可调阈值：判据由其他模块的配置决定（例如会话劫持看的是
                  nexusiam.session.hijack-* 的「IP 跨网段 + 设备指纹变化」），UEBA 只把已成立的结论转成告警。
                  这里能配的是严重度、通知渠道、冷却期与自动处置动作。
                </Hint>
              ) : (
                <KeyValue
                  columns={2}
                  items={(record.thresholds ?? []).map((hint) => ({
                    label: (
                      <span>
                        {hint.label ?? hint.key} <span className="nx-mono">{hint.key}</span>
                      </span>
                    ),
                    value: [
                      `类型 ${hint.type ?? 'INT'}`,
                      hint.defaultValue == null
                        ? '无默认值'
                        : `默认 ${Array.isArray(hint.defaultValue) ? hint.defaultValue.join('、') : String(hint.defaultValue)}`,
                    ].join(' · '),
                  }))}
                />
              ),
          }}
        />
      )}
    </SectionPanel>
  );
}

/** DetectionRunVO.alerts 的元素类型即 AlertVO，这里只用到列表展示需要的几个字段 */
type DetectionRunAlert = NonNullable<DetectionRun['alerts']>[number];

const runAlertColumns: TableColumnsType<DetectionRunAlert> = [
  {
    title: '告警编号',
    dataIndex: 'alertNo',
    width: 200,
    render: (value?: string) => (
      <span className="nx-mono" style={{ fontSize: 12 }}>
        {value ?? '-'}
      </span>
    ),
  },
  {
    title: '标题',
    dataIndex: 'title',
    render: (_, record) => (
      <div>
        <div>{record.title ?? '-'}</div>
        <Hint>{[record.detectionTypeLabel, record.ruleCode].filter(Boolean).join(' · ')}</Hint>
      </div>
    ),
  },
  {
    title: '严重度',
    dataIndex: 'severity',
    width: 90,
    render: (value?: string) => <StatusTag value={value} map={SEVERITY_MAP} fallback="未定级" />,
  },
  {
    title: '主体',
    dataIndex: 'subjectName',
    width: 180,
    render: (_, record) => (
      <div>
        <div>{record.subjectName ?? '-'}</div>
        <Hint>{record.subjectId == null ? '' : `ID ${record.subjectId}`}</Hint>
      </div>
    ),
  },
  { title: '风险分', dataIndex: 'riskScore', width: 90 },
];

/**
 * 检测规则与手动检测。
 *
 * <p>规则的可见性模型是「租户规则 + 平台内置规则」同时生效：平台规则（tenant_id = 0）对租户只读，
 * 服务端 requireMutable 会拒绝任何写操作，因此这些行不给编辑/停用/删除，只给一个「覆盖」——
 * 创建同编码的租户规则以覆盖它（effectiveRules 按 code 去重，租户规则后入表）。
 * 已经被覆盖过的平台规则连「覆盖」都不给：同编码再建一条会撞 uk_alert_rule 拿一个 409。</p>
 */
export default function AlertRulesPage() {
  const { hasPermission } = useSession();
  const navigate = useNavigate();
  const canWrite = hasPermission('ueba:write');
  const canDelete = hasPermission('ueba:delete');
  /** 路由本身不做权限拦截（只有菜单做），所以跳告警页的入口要自己判一次 alert:read */
  const canReadAlerts = hasPermission('alert:read');

  const [form, shouldSyncForm] = useEditorForm<RuleFormValues>();
  const [draft, setDraft] = useState<RuleFilters>({});
  const [onlyOwn, setOnlyOwn] = useState(false);

  const [catalog, setCatalog] = useState<DetectionType[]>([]);
  const [catalogLoading, setCatalogLoading] = useState(false);
  const [catalogFailed, setCatalogFailed] = useState(false);

  const [detail, setDetail] = useState<AlertRule | null>(null);
  const [editing, setEditing] = useState<RuleDraft | null>(null);
  const [saving, setSaving] = useState(false);

  const [runRange, setRunRange] = useState<[Dayjs | null, Dayjs | null] | null>(null);
  const [runTypes, setRunTypes] = useState<string[]>([]);
  const [runSubjectId, setRunSubjectId] = useState<number | undefined>(undefined);
  const [running, setRunning] = useState(false);
  const [run, setRun] = useState<DetectionRun | null>(null);

  const table = usePagedTable<AlertRule, AlertRuleQuery>((query) => uebaApi.rules(query), { pageSize: 20 });

  const loadCatalog = useCallback(() => {
    setCatalogLoading(true);
    uebaApi
      .detectionTypes()
      .then((data) => {
        setCatalog(data ?? []);
        setCatalogFailed(false);
      })
      .catch(() => {
        setCatalog([]);
        setCatalogFailed(true);
      })
      .finally(() => setCatalogLoading(false));
  }, []);

  useEffect(() => {
    loadCatalog();
  }, [loadCatalog]);

  const applyQuery = () => {
    table.setQuery({ ...draft, onlyOwn: onlyOwn || undefined });
  };

  const resetQuery = () => {
    setDraft({});
    setOnlyOwn(false);
    table.resetQuery();
  };

  const thresholdsOf = useCallback(
    (detectionType?: string) =>
      catalog.find((item) => item.detectionType === detectionType)?.thresholds ?? [],
    [catalog],
  );

  /** 目录取不到时表单填不出合法请求（detectionType 必填、阈值项也渲染不出来），直接禁用入口 */
  const catalogReady = catalog.length > 0;

  const runAction = async (action: () => Promise<unknown>, message: string) => {
    try {
      await action();
      toastSuccess(message);
      await table.reload();
    } catch {
      // axios 拦截器已经弹出错误提示
    }
  };

  /**
   * 每次打开弹窗时把表单 store 对齐到本次要编辑的规则。
   *
   * <p>不能靠 {@code <Form initialValues>} 传：rc-motion 的 asyncVisible 只有首次打开时是 undefined，
   * 之后每次重开都会把弹窗内容推迟一个 commit 再挂载，而 {@code <Form>} 挂载时执行的是
   * {@code merge(initialValues, store)}，旧 store 会覆盖新值 ——
   * 「编辑规则 A → 取消 → 编辑规则 B」看到的还是 A 的阈值，
   * 而阈值键写错会被服务端直接拒绝，按原值提交只会持续返回 400。
   * 所以 FormStore 的 initialValues 恒为空，值一律用 setFieldsValue 显式写入。
   * 用 useLayoutEffect 而非 useEffect：后者在绘制后才跑，会闪一帧上一条规则的数据。</p>
   */
  useLayoutEffect(() => {
    if (!shouldSyncForm(editing != null)) {
      return;
    }
    form.resetFields();
    if (editing == null) {
      return;
    }
    if (editing.mode === 'create') {
      form.setFieldsValue({ ...BLANK_RULE });
      return;
    }
    const rule = editing.rule;
    // 阈值在库里是一段类型不受约束的 JSON，逐个过 thresholdCell 收敛成控件认得的值
    const threshold: Record<string, ThresholdCell> = {};
    for (const [key, value] of Object.entries(rule.threshold ?? {})) {
      threshold[key] = thresholdCell(value);
    }
    form.setFieldsValue({
      code: rule.code,
      name: editing.mode === 'override' ? `${rule.name ?? ''}（租户覆盖）` : rule.name,
      description: rule.description,
      category: rule.category,
      detectionType: rule.detectionType,
      conditionExpr: rule.conditionExpr,
      windowMinutes: rule.windowMinutes,
      severity: rule.severity,
      channels: rule.channels ?? [],
      notifyUserIds: rule.notifyUserIds ?? [],
      notifyRoleCodes: rule.notifyRoleCodes ?? [],
      webhookId: rule.webhookId ?? undefined,
      autoAction: rule.autoAction,
      cooldownMinutes: rule.cooldownMinutes,
      aiExplainEnabled: rule.aiExplainEnabled !== false,
      enabled: rule.enabled !== false,
      threshold,
    });
  }, [editing, form, shouldSyncForm]);

  const watchedType = Form.useWatch('detectionType', form);
  const hints = thresholdsOf(typeof watchedType === 'string' ? watchedType : undefined);

  /**
   * 选了新的检测类型就把分类/严重度/窗口/自动处置换成目录给的默认值。
   *
   * <p>放在 onChange 而不是 effect 里：effect 会在弹窗预填既有规则时也跑一遍，
   * 把管理员当初特意改过的严重度冲回默认值。</p>
   */
  const onDetectionTypeChange = (value: string) => {
    const item = catalog.find((entry) => entry.detectionType === value);
    if (!item) {
      return;
    }
    form.setFieldsValue({
      category: item.category,
      severity: item.severity,
      windowMinutes: item.windowMinutes,
      autoAction: item.autoAction,
    });
  };

  const submitRule = async () => {
    if (!editing) {
      return;
    }
    const values = await form.validateFields().catch(() => null);
    if (!values || !values.code || !values.detectionType) {
      return;
    }
    /**
     * 阈值只从当前检测类型的目录键里取，用 getFieldValue 直接读 store。
     *
     * <p>两个原因：一是 validateFields() 的返回值只覆盖当前已注册的字段，
     * 切换检测类型后被卸载的旧阈值项读不到；二是切换类型残留的旧键必须被排除，
     * 否则 AlertRuleService.validateThreshold 会把它们当成非法键整条拒绝。</p>
     */
    const threshold: Record<string, unknown> = {};
    for (const hint of thresholdsOf(values.detectionType)) {
      const key = hint.key;
      if (key == null || key === '') {
        continue;
      }
      const raw = form.getFieldValue(['threshold', key]);
      if (raw == null || raw === '' || (Array.isArray(raw) && raw.length === 0)) {
        continue;
      }
      threshold[key] = raw;
    }
    const request: AlertRuleSaveRequest = {
      code: values.code.trim(),
      name: values.name?.trim() ?? '',
      description: blank(values.description),
      category: values.category,
      detectionType: values.detectionType,
      conditionExpr: blank(values.conditionExpr),
      threshold: Object.keys(threshold).length > 0 ? threshold : undefined,
      windowMinutes: values.windowMinutes,
      severity: values.severity,
      channels: values.channels,
      notifyUserIds: values.notifyUserIds ?? [],
      notifyRoleCodes: (values.notifyRoleCodes ?? []).map((item) => String(item).trim().toUpperCase()).filter(Boolean),
      webhookId: values.webhookId,
      autoAction: values.autoAction,
      cooldownMinutes: values.cooldownMinutes,
      aiExplainEnabled: values.aiExplainEnabled,
      // 不提交 status：服务端按 enabled 同步它，两边都给容易出现「界面显示启用、检测器不跑」
      enabled: values.enabled,
    };
    setSaving(true);
    try {
      if (editing.mode === 'edit') {
        await uebaApi.updateRule(editing.rule.id, request);
        toastSuccess('规则已更新');
      } else {
        await uebaApi.createRule(request);
        toastSuccess(editing.mode === 'override' ? '覆盖规则已创建，平台内置的同编码规则不再生效' : '规则已创建');
      }
      setEditing(null);
      await table.reload();
    } catch {
      // 拦截器已提示，保留表单让管理员改完重试
    } finally {
      setSaving(false);
    }
  };

  const runDetection = async (dryRun: boolean) => {
    setRunning(true);
    try {
      const result = await uebaApi.runDetection({
        from: runRange?.[0] ? runRange[0].format(ISO_LOCAL) : undefined,
        to: runRange?.[1] ? runRange[1].format(ISO_LOCAL) : undefined,
        detectionTypes: runTypes.length > 0 ? runTypes : undefined,
        subjectId: runSubjectId,
        dryRun,
      });
      setRun(result ?? null);
      if (dryRun) {
        toastSuccess('试运行完成，没有写入任何告警');
      } else {
        toastSuccess(`检测完成，产生 ${result?.alertsRaised ?? 0} 条告警`);
        // 真跑会落库，列表里的告警数随之变化
        await table.reload();
      }
    } catch {
      // 拦截器已弹出错误提示；保留上次结果，便于对照
    } finally {
      setRunning(false);
    }
  };

  const ruleColumns: TableColumnsType<AlertRule> = [
    {
      title: '编码',
      dataIndex: 'code',
      width: 210,
      render: (_, record) => (
        <div>
          <div className="nx-mono" style={{ fontSize: 12 }}>
            {record.code || '-'}
          </div>
          {record.platform ? (
            record.overridden ? (
              <Hint>平台内置 · 已被租户覆盖，不再生效</Hint>
            ) : (
              <Hint>平台内置 · 只读</Hint>
            )
          ) : null}
        </div>
      ),
    },
    {
      title: '名称',
      dataIndex: 'name',
      width: 230,
      render: (_, record) => (
        <div>
          <div>{record.name || '-'}</div>
          <Hint>{record.description}</Hint>
        </div>
      ),
    },
    { title: '分类', dataIndex: 'category', width: 100, render: (value: string) => textOf(CATEGORY_MAP, value) },
    {
      title: '检测类型',
      dataIndex: 'detectionTypeLabel',
      width: 170,
      render: (_, record) => (
        <div>
          <div>{record.detectionTypeLabel ?? record.detectionType ?? '-'}</div>
          <Hint>
            <span className="nx-mono">{record.detectionType}</span>
          </Hint>
        </div>
      ),
    },
    {
      title: '判据',
      dataIndex: 'thresholdSummary',
      width: 280,
      render: (value?: string[]) =>
        value && value.length > 0 ? (
          <Space orientation="vertical" size={0}>
            {value.map((line) => (
              <Hint key={line}>{line}</Hint>
            ))}
          </Space>
        ) : (
          <span className="nx-faint">-</span>
        ),
    },
    {
      title: '严重度',
      dataIndex: 'severity',
      width: 90,
      render: (value: string) => <StatusTag value={value} map={SEVERITY_MAP} fallback="未定级" />,
    },
    {
      title: '通知',
      dataIndex: 'channels',
      width: 210,
      render: (_, record) => (
        <div>
          <TagList values={record.channels} max={3} />
          <Hint>
            {[
              record.notifyUserIds && record.notifyUserIds.length > 0
                ? `指定 ${record.notifyUserIds.length} 人`
                : null,
              record.notifyRoleCodes && record.notifyRoleCodes.length > 0
                ? `角色 ${record.notifyRoleCodes.join('/')}`
                : null,
              record.webhookId == null ? null : `Webhook #${record.webhookId}`,
            ]
              .filter(Boolean)
              .join(' · ')}
          </Hint>
        </div>
      ),
    },
    { title: '自动处置', dataIndex: 'autoAction', width: 120, render: (value: string) => textOf(AUTO_ACTION_MAP, value) },
    {
      title: '冷却',
      dataIndex: 'cooldownMinutes',
      width: 100,
      render: (value?: number) => (value == null ? '-' : value === 0 ? '不抑制' : `${value} 分钟`),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (value: string) => <StatusTag value={value} map={RULE_STATUS_MAP} />,
    },
    { title: '更新时间', dataIndex: 'updatedAt', width: 170, render: (value: string) => formatTime(value) },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 250,
      render: (_, record) => {
        const platform = record.platform === true;
        // Space 按 Children.toArray 排布子项，Fragment 会被当成一个整体，所以要摊平成数组
        const items: ReactNode[] = [
          <Button key="detail" type="link" size="small" onClick={() => setDetail(record)}>
            详情
          </Button>,
        ];
        if (canWrite && catalogReady && !platform) {
          items.push(
            <Button key="edit" type="link" size="small" onClick={() => setEditing({ mode: 'edit', rule: record })}>
              编辑
            </Button>,
          );
        }
        if (canWrite && catalogReady && platform && !record.overridden) {
          items.push(
            <Tooltip key="override" title="新建同编码的租户规则以覆盖该平台内置默认值">
              <Button type="link" size="small" onClick={() => setEditing({ mode: 'override', rule: record })}>
                覆盖
              </Button>
            </Tooltip>,
          );
        }
        if (canWrite && !platform) {
          items.push(
            record.enabled === false ? (
              <ConfirmAction
                key="enable"
                danger={false}
                title="启用该规则？"
                description="下一轮检测就会加载它，命中即产生告警并按配置通知、执行自动处置。"
                okText="启用"
                onConfirm={() => runAction(() => uebaApi.changeRuleEnabled(record.id, true), '规则已启用')}
              >
                启用
              </ConfirmAction>
            ) : (
              <ConfirmAction
                key="disable"
                title="停用该规则？"
                description="停用立即生效：下一轮检测不再加载它，这类异常将不再产生任何告警，已产生的告警不受影响。"
                okText="停用"
                onConfirm={() => runAction(() => uebaApi.changeRuleEnabled(record.id, false), '规则已停用')}
              >
                停用
              </ConfirmAction>
            ),
          );
        }
        if (canDelete && !platform) {
          items.push(
            <ConfirmAction
              key="delete"
              title="删除该规则？"
              description="删除后这类异常不再被检测，规则配置无法恢复；已产生的告警保留。"
              onConfirm={() => runAction(() => uebaApi.deleteRule(record.id), '规则已删除')}
            >
              删除
            </ConfirmAction>,
          );
        }
        return <Space size={2} wrap>{items}</Space>;
      },
    },
  ];

  const runMetrics: MetricItem[] = run
    ? [
        { label: '参与规则数', value: run.rulesEvaluated ?? 0 },
        { label: '命中异常', value: run.findings ?? 0 },
        { label: '产生告警', value: run.alertsRaised ?? 0, tone: (run.alertsRaised ?? 0) > 0 ? 'danger' : undefined },
        { label: '冷却期抑制', value: run.suppressed ?? 0 },
        {
          label: '限额丢弃',
          value: run.truncated ?? 0,
          tone: (run.truncated ?? 0) > 0 ? 'warning' : undefined,
          hint: '大于 0 表示本轮异常数量被截断，应收窄窗口分批处理',
        },
        { label: '回溯审计记录', value: run.auditRecordsScanned ?? 0 },
        { label: '耗时（毫秒）', value: run.elapsedMs ?? 0 },
      ]
    : [];

  return (
    <PageContainer
      title="检测规则"
      description="UEBA 与阈值检测的规则配置、检测类型目录，以及手动触发一轮异常扫描"
      extra={
        <>
          {canWrite ? (
            <Tooltip title={catalogReady ? '' : '检测类型目录未就绪，暂时无法新建规则'}>
              <Button
                type="primary"
                disabled={!catalogReady}
                onClick={() => setEditing({ mode: 'create' })}
              >
                新建规则
              </Button>
            </Tooltip>
          ) : null}
          <Button onClick={() => void table.reload()}>刷新</Button>
        </>
      }
    >
      <CatalogPanel catalog={catalog} loading={catalogLoading} failed={catalogFailed} onReload={loadCatalog} />

      <SectionPanel
        title="规则列表"
        description="平台内置规则排在前面；同编码的租户规则会覆盖它，被覆盖的平台规则不再生效"
      >
        <Toolbar>
          <Input
            allowClear
            placeholder="编码 / 名称 / 描述"
            style={{ width: 220 }}
            value={draft.keyword ?? ''}
            onChange={(event) => setDraft({ ...draft, keyword: event.target.value })}
            onPressEnter={applyQuery}
          />
          <Select
            allowClear
            placeholder="分类"
            style={{ width: 130 }}
            options={CATEGORY_OPTIONS}
            value={draft.category}
            onChange={(value) => setDraft({ ...draft, category: value })}
          />
          {catalogReady ? (
            <Select
              allowClear
              showSearch
              optionFilterProp="label"
              placeholder="检测类型"
              style={{ width: 180 }}
              options={catalog.map((item) => ({
                label: item.label ?? item.detectionType ?? '-',
                value: item.detectionType ?? '',
              }))}
              value={draft.detectionType}
              onChange={(value) => setDraft({ ...draft, detectionType: value })}
            />
          ) : (
            <Input
              allowClear
              placeholder="检测类型编码"
              style={{ width: 180 }}
              value={draft.detectionType ?? ''}
              onChange={(event) => setDraft({ ...draft, detectionType: event.target.value })}
              onPressEnter={applyQuery}
            />
          )}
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
            placeholder="状态"
            style={{ width: 120 }}
            options={[
              { label: '生效中', value: 'ACTIVE' },
              { label: '已停用', value: 'DISABLED' },
            ]}
            value={draft.status}
            onChange={(value) => setDraft({ ...draft, status: value })}
          />
          <Select
            allowClear
            placeholder="是否启用"
            style={{ width: 120 }}
            options={[
              { label: '启用', value: 'true' },
              { label: '停用', value: 'false' },
            ]}
            value={draft.enabled == null ? undefined : String(draft.enabled)}
            onChange={(value) => setDraft({ ...draft, enabled: value == null ? undefined : value === 'true' })}
          />
          <Space size={6}>
            <Tooltip title="隐藏平台内置规则，只看本租户自己建的">
              <Switch size="small" checked={onlyOwn} onChange={setOnlyOwn} />
            </Tooltip>
            <Hint>只看自定义</Hint>
          </Space>
          <Button type="primary" onClick={applyQuery}>
            查询
          </Button>
          <Button onClick={resetQuery}>重置</Button>
        </Toolbar>

        <DataTable<AlertRule> rowKey="id" columns={ruleColumns} source={table} />
      </SectionPanel>

      <SectionPanel
        title="手动触发检测"
        description="调完阈值立刻验证效果，不必等夜间任务；试运行不落库、不通知、不执行自动处置"
      >
        <Toolbar>
          <DatePicker.RangePicker
            showTime
            format="YYYY-MM-DD HH:mm:ss"
            value={runRange}
            onChange={(value) => setRunRange(value)}
          />
          <Select
            allowClear
            mode="multiple"
            maxTagCount={2}
            placeholder="检测类型（留空 = 全部启用规则）"
            style={{ minWidth: 260 }}
            options={catalog.map((item) => ({
              label: item.label ?? item.detectionType ?? '-',
              value: item.detectionType ?? '',
            }))}
            value={runTypes}
            onChange={(value: string[]) => {
              if (value.length > 20) {
                toastError('单次最多指定 20 个检测类型');
                return;
              }
              setRunTypes(value);
            }}
          />
          <InputNumber
            min={1}
            controls={false}
            placeholder="只扫描某个主体 ID（可选）"
            style={{ width: 200 }}
            value={runSubjectId}
            onChange={(value) => setRunSubjectId(value ?? undefined)}
          />
          {canWrite ? (
            <>
              <Tooltip title="执行全部判定与解释生成，但不写库、不发通知、不执行自动处置；冷却期抑制同样生效，条数与真跑一致">
                <Button loading={running} onClick={() => void runDetection(true)}>
                  试运行
                </Button>
              </Tooltip>
              <ConfirmAction
                danger={false}
                size="medium"
                type="default"
                okText="立即执行"
                title="立即执行一轮真检测？"
                description="将写入告警、按规则配置发送通知，并执行自动处置（终止会话 / 强制 MFA / 停用账号 / 封禁来源 IP）。同步扫描，可能耗时数十秒。"
                onConfirm={() => runDetection(false)}
              >
                立即执行
              </ConfirmAction>
            </>
          ) : (
            <Hint>触发检测需要 ueba:write 权限</Hint>
          )}
          <div style={{ flex: 1 }} />
          {run ? <Button onClick={() => setRun(null)}>清空结果</Button> : null}
        </Toolbar>

        {run == null ? (
          <Hint>
            还没有执行过检测。留空时间范围时按各规则的判定窗口回看；「跳过原因」会说明哪些检测因基线
            不足或无匹配规则而未执行。
          </Hint>
        ) : (
          <>
            {run.dryRun ? (
              <Alert
                type="info"
                showIcon
                style={{ marginBottom: 12 }}
                title="这是试运行结果"
                description="以下告警为「将要产生」的预览（编号带「试运行」后缀），未写库、未通知任何人、未执行自动处置。"
              />
            ) : null}
            {run.scanTruncated ? (
              <Alert
                type="warning"
                showIcon
                style={{ marginBottom: 12 }}
                title="审计回溯被上限截断"
                description="本次只扫描了限额内的审计记录，结论不完整；请收窄时间窗口后分批重跑。"
              />
            ) : null}
            {run.truncated != null && run.truncated > 0 ? (
              <Alert
                type="warning"
                showIcon
                style={{ marginBottom: 12 }}
                title={`有 ${run.truncated} 条告警因单次扫描限额被丢弃`}
                description="这段时间异常成片，应收窄窗口分批处理，否则重要告警可能挤不进限额。"
              />
            ) : null}
            <MetricGrid items={runMetrics} />
            <div style={{ marginTop: 14 }}>
              <KeyValue
                columns={3}
                items={[
                  { label: '扫描窗口起点', value: formatTime(run.from) },
                  { label: '扫描窗口终点', value: formatTime(run.to) },
                  {
                    label: '告警列表',
                    value: run.dryRun ? (
                      '试运行未落库'
                    ) : canReadAlerts ? (
                      <Button type="link" size="small" style={{ padding: 0 }} onClick={() => navigate('/security/alerts')}>
                        去安全告警页查看
                      </Button>
                    ) : (
                      '已落库；查看需要 alert:read 权限'
                    ),
                  },
                ]}
              />
            </div>
            <div style={{ marginTop: 16 }}>
              <Hint>按检测类型的命中数</Hint>
              <div style={{ marginTop: 6 }}>
                {Object.keys(run.byDetectionType ?? {}).length === 0 ? (
                  <Hint>本轮没有任何检测命中。</Hint>
                ) : (
                  <KeyValue
                    columns={3}
                    items={Object.entries(run.byDetectionType ?? {}).map(([code, count]) => ({
                      label: catalog.find((item) => item.detectionType === code)?.label ?? code,
                      value: count,
                    }))}
                  />
                )}
              </div>
            </div>
            <div style={{ marginTop: 16 }}>
              <Hint>跳过原因</Hint>
              <div style={{ marginTop: 6 }}>
                {Object.keys(run.skipped ?? {}).length === 0 ? (
                  <Hint>本轮没有跳过的检测：所有启用的规则都执行了。</Hint>
                ) : (
                  <KeyValue
                    columns={2}
                    items={Object.entries(run.skipped ?? {}).map(([key, reason]) => ({
                      label: <span className="nx-mono">{key}</span>,
                      value: reason,
                    }))}
                  />
                )}
              </div>
            </div>
            <div style={{ marginTop: 16 }}>
              <Hint>{run.dryRun ? '将要产生的告警' : '本轮产生的告警'}</Hint>
              <div style={{ marginTop: 6 }}>
                <DataTable<DetectionRunAlert>
                  size="small"
                  rowKey="alertNo"
                  columns={runAlertColumns}
                  source={{ records: run.alerts ?? [], loading: false, pagination: false }}
                  locale={{
                    emptyText: (
                      <div className="nx-empty">
                        {run.dryRun ? '试运行没有命中任何异常' : '本轮没有产生告警'}
                      </div>
                    ),
                  }}
                />
              </div>
            </div>
          </>
        )}
      </SectionPanel>

      <Drawer
        title={`规则详情${detail?.code ? ` · ${detail.code}` : ''}`}
        size={760}
        open={detail !== null}
        onClose={() => setDetail(null)}
        destroyOnHidden
        extra={
          detail && canWrite && catalogReady && detail.platform !== true ? (
            <Button size="small" onClick={() => setEditing({ mode: 'edit', rule: detail })}>
              编辑
            </Button>
          ) : undefined
        }
      >
        {detail ? (
          <>
            <KeyValue
              columns={2}
              items={[
                { label: '规则 ID', value: <span className="nx-mono">{detail.id}</span> },
                { label: '编码', value: <span className="nx-mono">{detail.code}</span> },
                { label: '名称', value: detail.name },
                {
                  label: '归属',
                  value: detail.platform
                    ? detail.overridden
                      ? '平台内置（已被本租户同编码规则覆盖，不再生效）'
                      : '平台内置（只读，需调整请建同编码的租户规则覆盖）'
                    : '本租户自定义',
                },
                { label: '分类', value: textOf(CATEGORY_MAP, detail.category) },
                {
                  label: '检测类型',
                  value: [detail.detectionTypeLabel, detail.detectionType].filter(Boolean).join(' · '),
                },
                { label: '严重度', value: <StatusTag value={detail.severity} map={SEVERITY_MAP} fallback="未定级" /> },
                { label: '状态', value: <StatusTag value={detail.status} map={RULE_STATUS_MAP} /> },
                { label: '判定窗口', value: detail.windowMinutes == null ? '-' : `${detail.windowMinutes} 分钟` },
                {
                  label: '冷却窗口',
                  value:
                    detail.cooldownMinutes == null
                      ? '-'
                      : detail.cooldownMinutes === 0
                        ? '不抑制'
                        : `${detail.cooldownMinutes} 分钟`,
                },
                { label: '自动处置', value: textOf(AUTO_ACTION_MAP, detail.autoAction) },
                { label: '生成处置建议', value: detail.aiExplainEnabled === false ? '关闭' : '开启' },
                { label: '通知渠道', value: <TagList values={detail.channels} /> },
                {
                  label: '指定收件人',
                  value: <TagList values={(detail.notifyUserIds ?? []).map(String)} max={10} />,
                },
                { label: '收件角色', value: <TagList values={detail.notifyRoleCodes} max={10} /> },
                { label: 'Webhook 订阅', value: detail.webhookId },
                { label: '创建人', value: detail.createdBy },
                { label: '创建时间', value: formatTime(detail.createdAt) },
                { label: '更新时间', value: formatTime(detail.updatedAt) },
                { label: '租户 ID', value: detail.tenantId },
              ]}
            />
            <div style={{ marginTop: 20 }}>
              <Hint>规则描述</Hint>
              <div style={{ marginTop: 6, fontSize: 13, lineHeight: 1.8 }}>
                {detail.description || <span className="nx-faint">这条规则没有写描述。</span>}
              </div>
            </div>
            <div style={{ marginTop: 16 }}>
              <Hint>触发条件说明</Hint>
              <div style={{ marginTop: 6, fontSize: 13, lineHeight: 1.8 }}>
                {detail.conditionExpr || <span className="nx-faint">没有填写条件说明，实际判据由检测类型与阈值决定。</span>}
              </div>
            </div>
            <div style={{ marginTop: 16 }}>
              <Hint>判据（服务端生成）</Hint>
              <div style={{ marginTop: 6 }}>
                {(detail.thresholdSummary?.length ?? 0) > 0 ? (
                  <Space orientation="vertical" size={0}>
                    {(detail.thresholdSummary ?? []).map((line) => (
                      <Hint key={line}>{line}</Hint>
                    ))}
                  </Space>
                ) : (
                  <span className="nx-faint">-</span>
                )}
              </div>
            </div>
            <div style={{ marginTop: 20 }}>
              <Hint>阈值参数</Hint>
              <div style={{ marginTop: 6 }}>
                {detail.threshold && Object.keys(detail.threshold).length > 0 ? (
                  <JsonBlock value={detail.threshold} maxHeight={280} />
                ) : (
                  <span className="nx-faint">未配置阈值，检测时使用系统默认值。</span>
                )}
              </div>
            </div>
          </>
        ) : null}
      </Drawer>

      <Modal
        title={
          editing?.mode === 'edit'
            ? `编辑规则 · ${editing.rule.code ?? ''}`
            : editing?.mode === 'override'
              ? `覆盖平台内置规则 · ${editing.rule.code ?? ''}`
              : '新建规则'
        }
        open={editing !== null}
        onCancel={() => setEditing(null)}
        onOk={() => void submitRule()}
        confirmLoading={saving}
        okText="保存"
        cancelText="取消"
        width={820}
        destroyOnHidden
        mask={{ closable: false }}
      >
        {editing?.mode === 'override' ? (
          <Alert
            type="info"
            showIcon
            style={{ marginBottom: 12 }}
            title="正在创建一条同编码的租户规则"
            description="平台内置规则对租户只读。保存后这条租户规则会覆盖同编码的平台默认值；编码不一致则不构成覆盖，两条规则会同时生效。"
          />
        ) : null}
        {/* 不给 initialValues：值由上面的 useLayoutEffect 写入，留在 FormStore 里会被下次打开 merge 回来 */}
        <Form form={form} layout="vertical">
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: '0 16px' }}>
            <Form.Item
              name="code"
              label="规则编码"
              tooltip="租户内唯一；与平台内置规则同编码即表示覆盖它"
              rules={[
                { required: true, message: '请填写规则编码' },
                { pattern: /^[A-Za-z0-9_.-]{1,64}$/, message: '只允许字母、数字、下划线、点与中划线，最长 64 字符' },
              ]}
            >
              <Input className="nx-mono" placeholder="RULE_BRUTE_FORCE" maxLength={64} />
            </Form.Item>
            <Form.Item
              name="name"
              label="规则名称"
              rules={[{ required: true, message: '请填写规则名称' }, { max: 128, message: '最长 128 字符' }]}
            >
              <Input placeholder="口令爆破检测" maxLength={128} />
            </Form.Item>
          </div>
          <Form.Item name="description" label="规则描述" rules={[{ max: 512, message: '最长 512 字符' }]}>
            <Input.TextArea rows={2} maxLength={512} showCount placeholder="这条规则要抓什么、为什么这样配" />
          </Form.Item>
          <Form.Item
            name="detectionType"
            label="检测类型"
            tooltip="决定由哪个检测器执行；换类型会把分类、严重度、窗口与自动处置换成目录里的默认值"
            rules={[{ required: true, message: '请选择检测类型' }]}
          >
            <Select
              showSearch
              optionFilterProp="label"
              placeholder="选择检测类型"
              options={catalog.map((item) => ({
                label: `${item.label ?? item.detectionType ?? '-'}（${item.detectionType ?? '-'}）`,
                value: item.detectionType ?? '',
              }))}
              onChange={onDetectionTypeChange}
            />
          </Form.Item>
          {hints.length > 0 ? (
            <>
              <Hint>阈值参数（留空即用系统默认值；键名写错会被服务端整条拒绝）</Hint>
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
                  gap: '0 16px',
                  marginTop: 8,
                }}
              >
                {hints.map((hint) => (
                  <ThresholdField key={hint.key} hint={hint} />
                ))}
              </div>
            </>
          ) : (
            <Hint>
              {typeof watchedType === 'string' && watchedType !== ''
                ? '该检测类型没有可调阈值，判据由其他模块的配置决定；这里能配的是严重度、通知、冷却与自动处置。'
                : '选定检测类型后，这里会列出它可配置的阈值键。'}
            </Hint>
          )}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
              gap: '0 16px',
              marginTop: 16,
            }}
          >
            <Form.Item name="category" label="规则分类">
              <Select options={CATEGORY_OPTIONS} />
            </Form.Item>
            <Form.Item name="severity" label="严重度">
              <Select options={SEVERITY_OPTIONS} />
            </Form.Item>
            <Form.Item
              name="windowMinutes"
              label="判定窗口（分钟）"
              tooltip="批量扫描回看多长时间的审计记录"
              rules={[{ type: 'number', min: 1, max: 525600, message: '取值范围 1 ~ 525600 分钟' }]}
            >
              <InputNumber style={{ width: '100%' }} min={1} max={525600} />
            </Form.Item>
            <Form.Item
              name="cooldownMinutes"
              label="冷却窗口（分钟）"
              tooltip="同一主体 + 同一规则在冷却期内只产生一条告警；0 表示不抑制。爆破攻击会在几分钟内产生上万条重复告警，需靠抑制窗口收敛"
              rules={[{ type: 'number', min: 0, max: 43200, message: '取值范围 0 ~ 43200 分钟' }]}
            >
              <InputNumber style={{ width: '100%' }} min={0} max={43200} />
            </Form.Item>
            <Form.Item
              name="autoAction"
              label="自动处置动作"
              tooltip="命中后由系统立即执行，不需要人工确认；停用账号与封禁 IP 会直接影响业务，请谨慎开启"
            >
              <Select options={AUTO_ACTION_OPTIONS} />
            </Form.Item>
            <Form.Item name="webhookId" label="Webhook 订阅" tooltip="WEBHOOK 渠道指向的订阅；留空则走事件总线由订阅方自行匹配">
              <WebhookSelect placeholder="留空 = 走事件总线" />
            </Form.Item>
          </div>
          <Form.Item name="channels" label="通知渠道" tooltip="留空时服务端兜底为 INBOX">
            <Select mode="multiple" allowClear options={CHANNEL_OPTIONS} placeholder="至少选一个" />
          </Form.Item>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: '0 16px' }}>
            <Form.Item
              name="notifyUserIds"
              label="指定收件人"
              tooltip="按登录名、姓名或邮箱搜索，可多选；留空时按下面的收件角色展开"
            >
              <PersonMultiSelect placeholder="搜索并选择收件人，可多选" />
            </Form.Item>
            <Form.Item
              name="notifyRoleCodes"
              label="收件角色"
              tooltip="按角色编码匹配（含平台级与本租户的启用角色）；留空时使用全局默认的告警接收角色。编码写错不会报错，但告警触发时不会有任何收件人"
            >
              <RoleCodeTags placeholder="选择或输入角色编码，可多个" />
            </Form.Item>
          </div>
          <Form.Item name="conditionExpr" label="触发条件说明" tooltip="自然语言描述，原样展示给管理员；实际判据由检测类型与阈值决定">
            <Input.TextArea rows={2} placeholder="窗口内同一账号登录失败超过 N 次" />
          </Form.Item>
          <Space size={32}>
            <Form.Item name="aiExplainEnabled" label="生成处置建议" valuePropName="checked" style={{ marginBottom: 0 }}>
              <Switch />
            </Form.Item>
            <Form.Item name="enabled" label="启用" valuePropName="checked" style={{ marginBottom: 0 }}>
              <Switch />
            </Form.Item>
          </Space>
          <div style={{ marginTop: 8 }}>
            <Hint>规则状态（ACTIVE / DISABLED）由服务端按「启用」开关同步，不需要也不能单独提交。</Hint>
          </div>
        </Form>
      </Modal>
    </PageContainer>
  );
}

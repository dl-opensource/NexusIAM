import { del, get, patch, post, put, type PageQuery, type PageResult } from './client';

/**
 * 安全告警与 UEBA 行为分析接口。
 *
 * 后端 com.nexusiam.ueba.controller 下的两个控制器分属两个权限前缀：告警是检测的<b>产物</b>
 * （/api/v1/alerts → alert:read|write|delete），规则与基线是检测引擎的<b>配置与基础数据</b>
 * （/api/v1/ueba → ueba:read|write|delete）。因此只持有 alert:* 的处置人员能查看告警、
 * 却读不到 /ueba/detection-types，调用方必须处理该 403。
 *
 * 唯一的例外是确认动作：ApiAccessRules 把 POST /api/v1/alerts/{id}/acknowledge 单独映射到
 * alert:acknowledge（确认接管与修改告警配置属于不同权限），因此按钮必须按该权限码控制，
 * 以 alert:write 作为替代判据只会渲染出必然返回 403 的按钮。
 */

/** 基线重建与手动检测都是同步执行、可能耗时数十秒；默认 30s 超时会在服务端仍在执行时先断开 */
const LONG_TIMEOUT = 300_000;

/** 空串会被 axios 原样带上，Spring 把 "" 转 Long / Double / Boolean 会直接 400，发请求前先移除 */
function prune(values: object): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined && value !== null && value !== '') {
      result[key] = value;
    }
  }
  return result;
}

// ============================== 告警 ==============================

/**
 * com.nexusiam.ueba.vo.AlertVO。
 *
 * evidence 后端已经从 JSON 字符串还原成对象，直接交给 JsonBlock 渲染，前端不再自己 parse。
 * 后端开了 default-property-inclusion: non_null，值为 null 的字段整个不出现在响应里，
 * 因此除 id 外一律可选。
 */
export interface AlertRecord {
  id: number;
  tenantId?: number;
  /** 告警编号，可直接写进工单 */
  alertNo?: string;
  ruleId?: number | null;
  ruleCode?: string;
  title?: string;
  detectionType?: string;
  /** 后端给的中文名；列表直接展示它，前端不维护第二份检测类型字典 */
  detectionTypeLabel?: string;
  /** LOW / MEDIUM / HIGH / CRITICAL */
  severity?: string;
  /** USER / SERVICE_ACCOUNT / AGENT / IP */
  subjectType?: string;
  /** 以 IP 为主体时这是由 IP 文本哈希派生的代理 ID，不是用户 ID */
  subjectId?: number;
  subjectName?: string;
  relatedAuditIds?: number[];
  riskScore?: number;
  /** 机器可读的判定依据：观测值、基线值、阈值、偏离倍数、风险因子 */
  evidence?: Record<string, unknown>;
  explainText?: string;
  aiExplanation?: string;
  /** 实际执行的自动处置动作，与规则里配置的动作可能不同（执行失败时为 NONE） */
  autoActionTaken?: string;
  /** OPEN / ACKNOWLEDGED / INVESTIGATING / RESOLVED / FALSE_POSITIVE / CLOSED */
  status?: string;
  /** 尚未归档；只有已归档（open=false）的告警允许删除 */
  open?: boolean;
  /** 当前状态允许流转到的状态，处置按钮据此渲染，状态机不在前端复制一份 */
  nextStatuses?: string[];
  assigneeId?: number;
  acknowledgedAt?: string;
  resolvedAt?: string;
  resolutionNote?: string;
  /** 实际通知成功的渠道 */
  notifiedChannels?: string[];
  /** PENDING / SENT / PARTIAL / FAILED / SKIPPED */
  notifyStatus?: string;
  createdAt?: string;
  updatedAt?: string;
}

/** AlertStatsVO.SubjectCount */
export interface AlertSubjectCount {
  subjectType?: string;
  subjectId?: number;
  subjectName?: string;
  count?: number;
}

/** AlertStatsVO.RuleCount */
export interface AlertRuleCount {
  ruleCode?: string;
  detectionTypeLabel?: string;
  count?: number;
}

/** com.nexusiam.ueba.vo.AlertStatsVO；分布类指标基于采样，sampled=true 时是近似值 */
export interface AlertStats {
  tenantId?: number;
  from?: string;
  to?: string;
  total?: number;
  sampleSize?: number;
  sampled?: boolean;
  openCount?: number;
  unassignedCount?: number;
  criticalCount?: number;
  highCount?: number;
  byStatus?: Record<string, number>;
  bySeverity?: Record<string, number>;
  byDetectionType?: Record<string, number>;
  topSubjects?: AlertSubjectCount[];
  topRules?: AlertRuleCount[];
  /** 平均处置时长（分钟），只统计已归档且已确认的告警；没有这类告警时字段缺失 */
  meanMinutesToResolve?: number;
  /** 已归档告警里的误报占比 0-1 */
  falsePositiveRate?: number;
  notifyFailedCount?: number;
}

/** com.nexusiam.ueba.dto.AlertQuery，继承 PageQuery 的 pageNum/pageSize/keyword */
export interface AlertQuery extends PageQuery {
  status?: string;
  /** 只看未归档；与 status 同时给出时以 status 为准 */
  openOnly?: boolean;
  severity?: string;
  /** 最低严重度，HIGH 表示只看 HIGH 与 CRITICAL */
  minSeverity?: string;
  detectionType?: string;
  ruleCode?: string;
  subjectType?: string;
  subjectId?: number;
  assigneeId?: number;
  unassigned?: boolean;
  notifyStatus?: string;
  /** yyyy-MM-dd[ HH:mm[:ss]] 或 ISO-8601，由 UebaTime 宽松解析 */
  from?: string;
  /** 只给日期时后端补到当天 23:59:59 */
  to?: string;
}

/** com.nexusiam.ueba.dto.AlertActionRequest：确认、指派、转调查、关单共用 */
export interface AlertActionRequest {
  /** 为空表示不推进状态，只更新备注与指派人 */
  status?: string;
  /** 关单（RESOLVED / FALSE_POSITIVE / CLOSED）时后端强制要求非空 */
  resolutionNote?: string;
  /** 留空时服务层记为当前操作者 */
  assigneeId?: number;
}

export const alertApi = {
  page: (query: AlertQuery) => get<PageResult<AlertRecord>>('/api/v1/alerts', prune(query)),

  /** 全租户精确的未归档数。stats.openCount 只覆盖统计窗口，两者不是一回事 */
  countOpen: () => get<number>('/api/v1/alerts/count-open', undefined, { silent: true }),

  /** 静默：态势面板取不到时按「—」渲染，不该在处置台弹错误提示 */
  stats: (from?: string, to?: string) =>
    get<AlertStats>('/api/v1/alerts/stats', prune({ from, to }), { silent: true }),

  detail: (id: number) => get<AlertRecord>(`/api/v1/alerts/${id}`),

  /** 后端只取 resolutionNote；status 与 assigneeId 被有意忽略，处置人恒为当前操作者 */
  acknowledge: (id: number, resolutionNote?: string) =>
    post<AlertRecord>(`/api/v1/alerts/${id}/acknowledge`, { resolutionNote }),

  transit: (id: number, request: AlertActionRequest) =>
    post<AlertRecord>(`/api/v1/alerts/${id}/status`, request),

  /** 只补备注与改派；控制器会丢掉请求体里的 status，别指望用它推进状态 */
  annotate: (id: number, request: AlertActionRequest) => patch<AlertRecord>(`/api/v1/alerts/${id}`, request),

  renotify: (id: number) => post<AlertRecord>(`/api/v1/alerts/${id}/renotify`),

  /** 仅已归档的告警可删；未归档时后端返回 OPERATION_NOT_ALLOWED */
  remove: (id: number) => del<void>(`/api/v1/alerts/${id}`),
};

// ============================== 基线 ==============================

/** com.nexusiam.ueba.vo.BaselineVO：一行 = 一个主体在一个维度上的一个取值 */
export interface BaselineBucket {
  id: number;
  tenantId?: number;
  subjectType?: string;
  subjectId?: number;
  dimension?: string;
  /** 后端给的维度中文名，如「登录时段」 */
  dimensionLabel?: string;
  /** 桶键原始值，如 H07 / CN / 设备指纹 */
  bucketKey?: string;
  /** 桶键的中文展示名，如「07 时」「中国」 */
  bucketLabel?: string;
  sampleCount?: number;
  mean?: number;
  stddev?: number;
  minValue?: number;
  maxValue?: number;
  p50?: number;
  p95?: number;
  frequencyPerDay?: number;
  firstSeenAt?: string;
  lastSeenAt?: string;
  /** 0-1；低于 UebaConstants.USABLE_CONFIDENCE 时检测器不会据此判定异常 */
  confidence?: number;
  usable?: boolean;
  computedAt?: string;
}

/** SubjectBehaviorVO.BucketStat */
export interface BucketStat {
  bucketKey?: string;
  label?: string;
  sampleCount?: number;
  /** 该桶样本数 / 该维度总样本数，0-1 */
  share?: number;
  frequencyPerDay?: number;
  firstSeenAt?: string;
  lastSeenAt?: string;
  confidence?: number;
}

/** com.nexusiam.ueba.vo.SubjectBehaviorVO；主体没有基线时返回 totalLogins=0 的空画像而不是 404 */
export interface SubjectBehavior {
  tenantId?: number;
  subjectType?: string;
  subjectId?: number;
  windowDays?: number;
  totalLogins?: number;
  usualHours?: BucketStat[];
  usualGeos?: BucketStat[];
  usualDevices?: BucketStat[];
  usualResources?: BucketStat[];
  /** 非 Agent 主体恒为空 */
  usualTools?: BucketStat[];
  dailyLoginMean?: number;
  dailyLoginStddev?: number;
  dailyLoginP95?: number;
  frequencyBaselineUsable?: boolean;
  firstSeenAt?: string;
  lastSeenAt?: string;
  computedAt?: string;
  confidence?: number;
}

/** com.nexusiam.ueba.vo.BaselineRebuildVO */
export interface BaselineRebuildResult {
  tenantId?: number;
  from?: string;
  to?: string;
  windowDays?: number;
  auditRecordsScanned?: number;
  /** true 表示审计回溯被上限截断，基线不完整 */
  scanTruncated?: boolean;
  subjects?: number;
  bucketsWritten?: number;
  bucketsPurged?: number;
  subjectsReady?: number;
  subjectsInsufficient?: number;
  /** 样本量不足的主体清单，后端最多返回前 50 个 */
  insufficientSubjects?: string[];
  completedAt?: string;
  elapsedMs?: number;
  /** UEBA 总开关；为 false 时本结果是空壳 */
  enabled?: boolean;
}

/**
 * com.nexusiam.ueba.dto.BaselineQuery。
 *
 * 后端这个查询不消费 PageQuery.keyword（wrapper 里没有 keyword 条件），
 * 因此基线页不提供关键字搜索框 —— 摆一个不生效的输入框比没有更糟。
 */
export interface BaselineQuery extends PageQuery {
  subjectType?: string;
  subjectId?: number;
  dimension?: string;
  bucketKey?: string;
  minConfidence?: number;
}

// ============================== 检测规则 ==============================

/** com.nexusiam.ueba.vo.AlertRuleVO */
export interface AlertRule {
  id: number;
  tenantId?: number;
  /** tenant_id=0：平台内置规则，不可改不可删，只能建同编码的租户规则覆盖 */
  platform?: boolean;
  /** 仅对平台行为真：本租户已有同编码规则将其覆盖 */
  overridden?: boolean;
  code?: string;
  name?: string;
  description?: string;
  /** UEBA / THRESHOLD / PATTERN / COMPLIANCE */
  category?: string;
  detectionType?: string;
  detectionTypeLabel?: string;
  conditionExpr?: string;
  /** 阈值参数，键名见 DetectionType.thresholds；为空表示用系统默认阈值 */
  threshold?: Record<string, unknown>;
  /** 后端把阈值转成的可读文本，直接展示在列表里 */
  thresholdSummary?: string[];
  windowMinutes?: number;
  severity?: string;
  channels?: string[];
  notifyUserIds?: number[];
  notifyRoleCodes?: string[];
  /** WEBHOOK 渠道指向的订阅 ID；为空时走事件总线由订阅方自行匹配 */
  webhookId?: number;
  /** NONE / TERMINATE_SESSION / REQUIRE_MFA / DISABLE_USER / BLOCK_IP */
  autoAction?: string;
  cooldownMinutes?: number;
  aiExplainEnabled?: boolean;
  enabled?: boolean;
  /** ACTIVE / DISABLED，与 enabled 同步 */
  status?: string;
  createdAt?: string;
  updatedAt?: string;
  createdBy?: string;
}

/** com.nexusiam.ueba.dto.AlertRuleQuery */
export interface AlertRuleQuery extends PageQuery {
  category?: string;
  detectionType?: string;
  severity?: string;
  status?: string;
  enabled?: boolean;
  /** true 时隐藏平台内置规则，只看本租户自定义的 */
  onlyOwn?: boolean;
}

/** com.nexusiam.ueba.dto.AlertRuleSaveRequest；code / name / detectionType 是 @NotBlank */
export interface AlertRuleSaveRequest {
  code: string;
  name: string;
  description?: string;
  category?: string;
  detectionType: string;
  conditionExpr?: string;
  /** 键名必须是该检测类型认识的，写错键后端直接拒绝而不是静默忽略 */
  threshold?: Record<string, unknown>;
  windowMinutes?: number;
  severity?: string;
  channels?: string[];
  notifyUserIds?: number[];
  notifyRoleCodes?: string[];
  webhookId?: number;
  autoAction?: string;
  cooldownMinutes?: number;
  aiExplainEnabled?: boolean;
  /** 不提交 status：服务端按 enabled 同步它，两边都给容易出现「界面显示启用、检测器不跑」 */
  enabled?: boolean;
}

/** DetectionTypeVO.ThresholdHint */
export interface ThresholdHint {
  /** 写入 nxi_alert_rule.threshold 的 JSON 键 */
  key?: string;
  label?: string;
  /** INT / DOUBLE / STRING_LIST，决定表单控件 */
  type?: string;
  /** 缺省时的兜底值；STRING_LIST 是数组，其余是数字 */
  defaultValue?: unknown;
}

/**
 * com.nexusiam.ueba.vo.DetectionTypeVO。
 *
 * 检测类型的唯一事实来源：下拉选项、阈值表单、目录展示全部由它驱动。
 * 前端不留副本：后端增加检测类型（如 SESSION_HIJACK）时，固定的清单会静默遗漏。
 */
export interface DetectionType {
  detectionType?: string;
  label?: string;
  description?: string;
  category?: string;
  severity?: string;
  windowMinutes?: number;
  autoAction?: string;
  /** 依赖基线的检测在基线未建立前不会告警 */
  baselineRequired?: boolean;
  /** 是否支持事件驱动的实时检测，否则只在批量扫描时执行 */
  realtime?: boolean;
  thresholds?: ThresholdHint[];
}

/** com.nexusiam.ueba.dto.DetectionRunRequest；全部字段可空 */
export interface DetectionRunRequest {
  from?: string;
  to?: string;
  /** 为空表示跑全部启用规则；后端上限 20 个 */
  detectionTypes?: string[];
  subjectId?: number;
  /** true 时走完全部判定与解释生成，但不落库、不通知、不执行自动处置 */
  dryRun?: boolean;
}

/** com.nexusiam.ueba.vo.DetectionRunVO */
export interface DetectionRun {
  tenantId?: number;
  from?: string;
  to?: string;
  dryRun?: boolean;
  rulesEvaluated?: number;
  /** 命中异常数，含被冷却期抑制的 */
  findings?: number;
  alertsRaised?: number;
  suppressed?: number;
  /** 大于 0 表示本轮异常数量被截断，应收窄窗口分批处理 */
  truncated?: number;
  auditRecordsScanned?: number;
  scanTruncated?: boolean;
  byDetectionType?: Record<string, number>;
  /** 跳过原因，键为检测类型或 SCAN / ALERT_CAP 这两个整轮级别的限制 */
  skipped?: Record<string, string>;
  /** 试运行时是「将要产生」的告警，其 alertNo 带 (试运行) 后缀 */
  alerts?: AlertRecord[];
  elapsedMs?: number;
}

export const uebaApi = {
  baselines: (query: BaselineQuery) => get<PageResult<BaselineBucket>>('/api/v1/ueba/baselines', prune(query)),

  subjectProfile: (subjectId: number, subjectType?: string) =>
    get<SubjectBehavior>('/api/v1/ueba/baselines/subject', prune({ subjectId, subjectType })),

  /**
   * null 表示本租户从没算过基线，此时所有依赖基线的检测静默跳过。
   * 静默拉取：这是页面顶部的状态提示，取不到时按「未知」渲染，不该弹错误。
   */
  lastComputedAt: () =>
    get<string | null>('/api/v1/ueba/baselines/last-computed-at', undefined, { silent: true }),

  /** subjectId 与 subjectType 是 @RequestParam；不给 subjectId 就是重算整个租户 */
  rebuild: (subjectId?: number, subjectType?: string) =>
    post<BaselineRebuildResult>('/api/v1/ueba/baselines/rebuild', undefined, {
      params: prune({ subjectId, subjectType }),
      timeout: LONG_TIMEOUT,
    }),

  rules: (query: AlertRuleQuery) => get<PageResult<AlertRule>>('/api/v1/ueba/rules', prune(query)),

  /** 静默：只持有 alert:* 的账号读不到它，页面自行退化成手填检测类型编码 */
  detectionTypes: () => get<DetectionType[]>('/api/v1/ueba/detection-types', undefined, { silent: true }),

  createRule: (request: AlertRuleSaveRequest) => post<number>('/api/v1/ueba/rules', request),

  updateRule: (id: number, request: AlertRuleSaveRequest) => put<void>(`/api/v1/ueba/rules/${id}`, request),

  /** enabled 是 @RequestParam 而不是请求体；写入 body 会被静默忽略，规则将保持原状态 */
  changeRuleEnabled: (id: number, enabled: boolean) =>
    patch<void>(`/api/v1/ueba/rules/${id}/enabled`, undefined, { params: { enabled } }),

  deleteRule: (id: number) => del<void>(`/api/v1/ueba/rules/${id}`),

  runDetection: (request: DetectionRunRequest) =>
    post<DetectionRun>('/api/v1/ueba/detection-runs', request, { timeout: LONG_TIMEOUT }),
};

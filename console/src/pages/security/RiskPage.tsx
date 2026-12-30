import { useCallback, useEffect, useState } from 'react';
import { Button, Input, InputNumber, Modal, Select, Space, Switch, Tooltip, type TableColumnsType } from 'antd';
import { get, post, put, type PageResult } from '@/api/client';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { DataTable } from '@/components/DataTable';
import { PageContainer } from '@/components/PageContainer';
import { PersonSelect } from '@/components/PersonSelect';
import {
  ConfirmAction,
  Hint,
  JsonBlock,
  KeyValue,
  MetricGrid,
  SectionPanel,
  StatusTag,
  TagList,
  ToneTag,
  Toolbar,
  type MetricItem,
} from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastError, toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';

/** RiskEnginePort.RiskFactor */
type RiskFactor = {
  code?: string;
  label?: string;
  weight?: number;
  detail?: string;
};

/** RiskEngineImpl.ExplainResult */
type ExplainResult = {
  score?: number;
  level?: string;
  factors?: RiskFactor[];
  explainText?: string;
  signals?: Record<string, unknown>;
};

/** com.nexusiam.risk.impl.entity.RiskScoreEntity；factors 是 JSON 列，后端按原样字符串返回 */
type RiskScoreRow = {
  id: number;
  subjectType?: string;
  subjectId?: number | null;
  sessionId?: string | null;
  score?: number;
  level?: string;
  explainText?: string | null;
  ip?: string | null;
  geo?: string | null;
  deviceFp?: string | null;
  createdAt?: string;
};

/** com.nexusiam.risk.impl.entity.IpReputationEntity */
type IpReputationRow = {
  id: number;
  /** 0 表示平台级名单，对所有租户生效，只有平台管理员能维护 */
  tenantId?: number | null;
  ipOrCidr?: string;
  listType?: string;
  reason?: string | null;
  source?: string;
  riskDelta?: number | null;
  geoCountry?: string | null;
  isProxy?: number | null;
  isVpn?: number | null;
  isTor?: number | null;
  effectiveAt?: string | null;
  expireAt?: string | null;
  hitCount?: number | null;
  createdAt?: string;
  createdBy?: string | null;
};

/** RiskController.checkIp 的返回：命中的名单条目 + 地理信息 */
type IpCheckResult = {
  ip?: string;
  blocked?: boolean;
  entry?: IpReputationRow | null;
  geo?: {
    country?: string | null;
    countryName?: string | null;
    region?: string | null;
    city?: string | null;
    source?: string | null;
  } | null;
};

type ScoreFilters = {
  userId?: number;
  level?: string;
  ip?: string;
};

/** GET /api/v1/risk/weights 的返回是一份自由 Map，按 key 取值而不是逐字段建模 */
type WeightMap = Record<string, unknown>;

const RISK_LEVELS = [
  { label: '低风险', value: 'LOW' },
  { label: '中风险', value: 'MEDIUM' },
  { label: '高风险', value: 'HIGH' },
  { label: '严重', value: 'CRITICAL' },
];

// RiskController.weights 返回的因子键，顺序即服务端 LinkedHashMap 的写入顺序。
// min/max 与后端 RiskSettingsResolver.INT_KEYS 的校验区间一致：减分项刻意是负区间（负数=降低风险），
// 保底分是 0-100 的地板。tip 用于编辑表单的悬浮说明，把符号约定讲清楚。
type WeightField = { key: string; label: string; min: number; max: number; tip: string };
const WEIGHT_FIELDS: WeightField[] = [
  { key: 'newDevice', label: '新设备', min: 0, max: 100, tip: '命中新设备时增加的风险分，0-100 的整数' },
  { key: 'newIp', label: '新 IP', min: 0, max: 100, tip: '命中新 IP 时增加的风险分，0-100 的整数' },
  { key: 'foreignCountry', label: '境外国家', min: 0, max: 100, tip: '首次出现境外国家时增加的风险分，0-100 的整数' },
  { key: 'impossibleTravel', label: '不可能旅行', min: 0, max: 100, tip: '短时间跨远距离移动时增加的风险分，0-100 的整数' },
  { key: 'vpnProxy', label: 'VPN / 代理', min: 0, max: 100, tip: '命中 VPN / 代理 / Tor 出口时增加的风险分，0-100 的整数' },
  { key: 'oddHour', label: '异常时段', min: 0, max: 100, tip: '偏离该用户历史活跃时段时增加的风险分，0-100 的整数' },
  { key: 'failureBurst', label: '失败突发', min: 0, max: 100, tip: '短时间大量登录失败时增加的风险分，0-100 的整数' },
  { key: 'dormantAccount', label: '休眠账号', min: 0, max: 100, tip: '长期未活跃账号突然登录时增加的风险分，0-100 的整数' },
  { key: 'nonCompliantDevice', label: '非合规设备', min: 0, max: 100, tip: '设备不满足合规基线时增加的风险分，0-100 的整数' },
  { key: 'watchList', label: 'WATCH 名单', min: 0, max: 100, tip: '命中灰名单时增加的风险分，0-100 的整数' },
  { key: 'trustedDeviceCredit', label: '可信设备减分', min: -100, max: 0, tip: '减分项：可信设备降低风险分，必须是 -100 到 0 的负数或 0（负数=降低风险，填正数会被拒绝）' },
  { key: 'allowListCredit', label: 'ALLOW 名单减分', min: -100, max: 0, tip: '减分项：命中白名单降低风险分，必须是 -100 到 0 的负数或 0（负数=降低风险，填正数会被拒绝）' },
  { key: 'denyListFloorScore', label: 'DENY 名单保底分', min: 0, max: 100, tip: '保底分（地板）：命中黑名单时风险分至少为它，0-100 的整数；是下限不是加分' },
];

/** 编辑表单草稿：13 个权重键 + medium/high/critical 三个阈值键合在一个记录里，外加引擎开关。 */
type ModelDraft = { values: Record<string, number | null>; enabled: boolean };

const LIST_TYPE_OPTIONS = [
  { label: '黑名单（DENY）', value: 'DENY' },
  { label: '白名单（ALLOW）', value: 'ALLOW' },
  { label: '灰名单（WATCH）', value: 'WATCH' },
];

const LIST_TYPE_MAP = {
  DENY: { text: '黑名单', color: 'error' },
  ALLOW: { text: '白名单', color: 'success' },
  WATCH: { text: '灰名单', color: 'warning' },
};

const SOURCE_OPTIONS = [
  { label: '人工维护', value: 'MANUAL' },
  { label: '威胁情报', value: 'THREAT_FEED' },
  { label: '自动封禁', value: 'AUTO' },
];

const SOURCE_LABEL: Record<string, string> = {
  MANUAL: '人工',
  THREAT_FEED: '威胁情报',
  AUTO: '自动',
};

const BLOCK_MAP = {
  BLOCKED: { text: '已拦截', color: 'error' },
  PASSED: { text: '放行', color: 'success' },
};

/** 空串会被 axios 原样带上，Spring 把 "" 转 Long / Integer 会直接 400，发请求前先剔掉 */
function prune(values: object): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined && value !== null && value !== '') {
      result[key] = value;
    }
  }
  return result;
}

function numOf(value: unknown): number | null {
  return typeof value === 'number' ? value : null;
}

function labelOf(map: Record<string, string>, value: unknown, fallback = '-'): string {
  const key = String(value ?? '');
  return map[key] || key || fallback;
}

/**
 * 风险评分模型：以部署默认 nexusiam.risk.* 为底，叠加租户存在 nxi_system_config 里的覆盖
 * （键 risk.model.overrides）。GET /weights 返回本租户生效值，并附 defaults（部署默认）与
 * overrides（已显式覆盖的键）。有 risk:write 权限者可在线编辑：PUT /weights 是整份替换语义——
 * 与默认不同的键成为覆盖，相同的键自然回退默认，{} 即全部恢复默认。后端保存即清配置缓存，
 * 下一次评分立刻用新值；读取坏值一律降级默认，不会打断认证。租户取自登录上下文，A 的调整绝不影响 B。
 */
function RiskModelPanel() {
  const { hasPermission } = useSession();
  const canWrite = hasPermission('risk:write');
  const [weights, setWeights] = useState<WeightMap | null>(null);
  const [loading, setLoading] = useState(true);
  const [editing, setEditing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [draft, setDraft] = useState<ModelDraft | null>(null);

  const load = useCallback(() => {
    setLoading(true);
    get<WeightMap>('/api/v1/risk/weights', undefined, { silent: true })
      .then((data) => setWeights(data ?? null))
      .catch(() => setWeights(null))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const defaults = (weights?.defaults ?? {}) as WeightMap;
  const defThresholds = (defaults.thresholds ?? {}) as WeightMap;
  const thresholds = (weights?.thresholds ?? {}) as WeightMap;
  const overrides = (weights?.overrides ?? {}) as WeightMap;
  const enabled = weights?.enabled === true;
  const defEnabled = defaults.enabled === true;
  const hasOverrides = Object.keys(overrides).length > 0;

  // 与部署默认不同的键才标「已调整」，便于识别本租户的变更项
  const differs = (value: unknown, def: unknown): boolean =>
    numOf(value) != null && numOf(def) != null && numOf(value) !== numOf(def);

  const thresholdMetric = (label: string, level: string, hint: string): MetricItem => ({
    label,
    value: numOf(thresholds[level]),
    hint: differs(thresholds[level], defThresholds[level])
      ? `${hint} · 已调整（默认 ${numOf(defThresholds[level])}）`
      : hint,
  });

  const metrics: MetricItem[] = [
    {
      label: '风险引擎',
      value: weights == null ? null : enabled ? '已启用' : '已停用',
      tone: enabled ? undefined : 'warning',
      hint: weights != null && enabled !== defEnabled
        ? `已调整 · 默认${defEnabled ? '启用' : '停用'}`
        : '关闭后认证按最低风险放行',
    },
    thresholdMetric('MEDIUM 阈值', 'medium', '达到即判为中风险'),
    thresholdMetric('HIGH 阈值', 'high', '达到即判为高风险'),
    thresholdMetric('CRITICAL 阈值', 'critical', '达到即判为严重'),
  ];

  const weightItems = WEIGHT_FIELDS.map(({ key, label }) => {
    const value = numOf(weights?.[key]);
    const changed = differs(weights?.[key], defaults[key]);
    return {
      label,
      value:
        value == null ? null : (
          <Space size={6} wrap>
            <span style={{ fontVariantNumeric: 'tabular-nums' }}>{value}</span>
            {changed ? <ToneTag tone="warning">已调整</ToneTag> : null}
            {changed ? <Hint>默认 {numOf(defaults[key])}</Hint> : null}
          </Space>
        ),
    };
  });

  const setField = (key: string, value: number | null) =>
    setDraft((prev) => (prev == null ? prev : { ...prev, values: { ...prev.values, [key]: value } }));

  const openEdit = () => {
    if (weights == null) {
      return;
    }
    const values: Record<string, number | null> = {
      medium: numOf(thresholds.medium),
      high: numOf(thresholds.high),
      critical: numOf(thresholds.critical),
    };
    for (const field of WEIGHT_FIELDS) {
      values[field.key] = numOf(weights[field.key]);
    }
    setDraft({ values, enabled });
    setEditing(true);
  };

  // 表单内「恢复出厂默认」：把草稿重置成部署默认，保存时即产生 {}（全部回退默认）
  const resetDraft = () => {
    const values: Record<string, number | null> = {
      medium: numOf(defThresholds.medium),
      high: numOf(defThresholds.high),
      critical: numOf(defThresholds.critical),
    };
    for (const field of WEIGHT_FIELDS) {
      values[field.key] = numOf(defaults[field.key]);
    }
    setDraft({ values, enabled: defEnabled });
  };

  const save = async () => {
    if (draft == null || weights == null) {
      return;
    }
    // 范围校验与后端 INT_KEYS 同口径：InputNumber 已限制 min/max，这里再兜一次空值/越界
    for (const field of WEIGHT_FIELDS) {
      const value = draft.values[field.key];
      if (value == null || value < field.min || value > field.max) {
        toastError(`「${field.label}」必须是 ${field.min} 到 ${field.max} 的整数`);
        return;
      }
    }
    const medium = draft.values.medium;
    const high = draft.values.high;
    const critical = draft.values.critical;
    if (
      medium == null || high == null || critical == null ||
      medium < 0 || medium > 100 || high < 0 || high > 100 || critical < 0 || critical > 100
    ) {
      toastError('三个等级阈值都必须是 0 到 100 的整数');
      return;
    }
    if (!(medium < high && high < critical)) {
      toastError('等级阈值必须满足 medium < high < critical');
      return;
    }
    // 整份替换：只把与部署默认不同的键写进覆盖文档，相同的键自然回退默认
    const body: Record<string, unknown> = {};
    for (const field of WEIGHT_FIELDS) {
      const value = draft.values[field.key] as number;
      if (value !== numOf(defaults[field.key])) {
        body[field.key] = value;
      }
    }
    const thresholdBody: Record<string, number> = {};
    if (medium !== numOf(defThresholds.medium)) {
      thresholdBody.medium = medium;
    }
    if (high !== numOf(defThresholds.high)) {
      thresholdBody.high = high;
    }
    if (critical !== numOf(defThresholds.critical)) {
      thresholdBody.critical = critical;
    }
    if (Object.keys(thresholdBody).length > 0) {
      body.thresholds = thresholdBody;
    }
    if (draft.enabled !== defEnabled) {
      body.enabled = draft.enabled;
    }

    setSaving(true);
    try {
      const data = await put<WeightMap>('/api/v1/risk/weights', body);
      setWeights(data ?? null);
      setEditing(false);
      toastSuccess('风险评分模型已保存，立即生效');
    } catch {
      // 拦截器已提示
    } finally {
      setSaving(false);
    }
  };

  // 面板级批量恢复：直接 PUT {}，后端删除覆盖行，所有键回退至部署默认
  const resetAll = async () => {
    const data = await put<WeightMap>('/api/v1/risk/weights', {});
    setWeights(data ?? null);
    toastSuccess('已恢复部署默认');
  };

  return (
    <SectionPanel
      title="风险评分模型"
      description="各风险因子的生效权重与分级阈值：租户级覆盖优先，未覆盖的键沿用部署默认 nexusiam.risk.*"
      extra={
        <>
          <Button size="small" loading={loading} onClick={load}>
            刷新
          </Button>
          {canWrite ? (
            <Button size="small" type="primary" disabled={weights == null} onClick={openEdit}>
              编辑
            </Button>
          ) : null}
          {canWrite ? (
            <ConfirmAction
              title="全部恢复部署默认？"
              description="将删除本租户的风险模型覆盖，所有权重与阈值回到 nexusiam.risk.* 默认值，立即生效。"
              onConfirm={resetAll}
              disabled={weights == null || !hasOverrides}
              okText="恢复默认"
            >
              全部恢复默认
            </ConfirmAction>
          ) : null}
        </>
      }
    >
      {weights == null ? (
        <Hint>{loading ? '正在读取风险模型…' : '无法读取风险模型（可能无权限或接口失败）。'}</Hint>
      ) : (
        <>
          <MetricGrid items={metrics} />
          <div style={{ marginTop: 14 }}>
            <KeyValue columns={3} items={weightItems} />
          </div>
          <div style={{ marginTop: 12 }}>
            <Hint>
              带「已调整」标记的键与部署默认不同，其余沿用默认。
              {canWrite
                ? '点「编辑」在线调整本租户的权重与阈值，保存即时生效且只影响本租户。'
                : '当前账号无 risk:write 权限，仅可查看。'}
            </Hint>
          </div>
        </>
      )}

      <Modal
        title="编辑风险评分模型"
        open={editing}
        onCancel={() => setEditing(false)}
        width={760}
        destroyOnHidden
        footer={[
          <Button key="cancel" onClick={() => setEditing(false)}>
            取消
          </Button>,
          <Button key="reset" onClick={resetDraft}>
            恢复出厂默认
          </Button>,
          <Button key="save" type="primary" loading={saving} onClick={() => void save()}>
            保存
          </Button>,
        ]}
      >
        {draft == null ? null : (
          <>
            <Hint>
              调整本租户的生效值；与部署默认相同的键不会存为覆盖。减分项为负数（降低风险），
              保底分是地板（最低分）。阈值必须满足 medium &lt; high &lt; critical。保存后立即生效。
            </Hint>
            <div style={{ marginTop: 12, display: 'flex', alignItems: 'center', gap: 10 }}>
              <Tooltip title="关闭后认证链路直接按最低风险放行，不再采集信号">
                <span style={{ fontSize: 13, borderBottom: '1px dashed var(--nx-line)', cursor: 'help' }}>
                  风险引擎
                </span>
              </Tooltip>
              <Switch
                checked={draft.enabled}
                onChange={(checked) => setDraft((prev) => (prev == null ? prev : { ...prev, enabled: checked }))}
                checkedChildren="启用"
                unCheckedChildren="停用"
              />
              <Hint>默认{defEnabled ? '启用' : '停用'}</Hint>
            </div>

            <div style={{ marginTop: 16 }}>
              <Hint>分级阈值（0-100，必须 medium &lt; high &lt; critical）</Hint>
              <div style={{ marginTop: 8, display: 'grid', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', gap: 12 }}>
                {([['medium', 'MEDIUM'], ['high', 'HIGH'], ['critical', 'CRITICAL']] as const).map(([level, label]) => (
                  <div key={level}>
                    <div style={{ fontSize: 12, color: 'var(--nx-muted)', marginBottom: 4 }}>
                      {label} <Hint>默认 {numOf(defThresholds[level])}</Hint>
                    </div>
                    <InputNumber
                      min={0}
                      max={100}
                      precision={0}
                      style={{ width: '100%' }}
                      value={draft.values[level]}
                      onChange={(value) => setField(level, value)}
                    />
                  </div>
                ))}
              </div>
            </div>

            <div style={{ marginTop: 16 }}>
              <Hint>因子权重（减分项为负数，保底分是地板）</Hint>
              <div style={{ marginTop: 8, display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 12 }}>
                {WEIGHT_FIELDS.map((field) => (
                  <div key={field.key}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', marginBottom: 4 }}>
                      <Tooltip title={field.tip}>
                        <span style={{ fontSize: 12, color: 'var(--nx-muted)', borderBottom: '1px dashed var(--nx-line)', cursor: 'help' }}>
                          {field.label}
                        </span>
                      </Tooltip>
                      <Hint>默认 {numOf(defaults[field.key])}</Hint>
                    </div>
                    <InputNumber
                      min={field.min}
                      max={field.max}
                      precision={0}
                      style={{ width: '100%' }}
                      value={draft.values[field.key]}
                      onChange={(value) => setField(field.key, value)}
                    />
                  </div>
                ))}
              </div>
            </div>
          </>
        )}
      </Modal>
    </SectionPanel>
  );
}

/**
 * 评分解释：GET /explain 只算不落库，适合管理员手工推演"这个 IP 登录会得多少分"。
 * POST /assess 会往 nxi_risk_score 写一条快照，是给 PEP 在认证链路上调用的，
 * 管理页放一个"评估"按钮只会污染快照表，所以这里不提供。
 */
function ExplainPanel() {
  const [ip, setIp] = useState('');
  const [deviceFp, setDeviceFp] = useState('');
  const [userId, setUserId] = useState<number | undefined>(undefined);
  const [appId, setAppId] = useState('');
  const [mfaThreshold, setMfaThreshold] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<ExplainResult | null>(null);

  const explain = async () => {
    setLoading(true);
    try {
      const data = await get<ExplainResult>(
        '/api/v1/risk/explain',
        prune({ ip, deviceFp, userId, appId, mfaThreshold }),
      );
      setResult(data ?? null);
    } catch {
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  const factorColumns: TableColumnsType<RiskFactor> = [
    {
      title: '因子',
      dataIndex: 'code',
      width: 200,
      render: (value: string) => <span className="nx-mono">{value || '-'}</span>,
    },
    { title: '名称', dataIndex: 'label', width: 160 },
    { title: '权重', dataIndex: 'weight', width: 90 },
    { title: '判定依据', dataIndex: 'detail' },
  ];

  const factors = result?.factors ?? [];

  return (
    <SectionPanel
      title="评分解释"
      description="按 IP、用户、设备指纹试算一次风险评分并列出命中的因子，不会写入评分快照"
    >
      <Toolbar>
        <Input
          allowClear
          placeholder="IP（留空取当前请求 IP）"
          style={{ width: 220 }}
          value={ip}
          onChange={(event) => setIp(event.target.value)}
          onPressEnter={() => void explain()}
        />
        <Input
          allowClear
          placeholder="设备指纹"
          style={{ width: 200 }}
          value={deviceFp}
          onChange={(event) => setDeviceFp(event.target.value)}
          onPressEnter={() => void explain()}
        />
        <PersonSelect
          style={{ width: 200 }}
          placeholder="选择用户（留空跳过用户维度）"
          value={userId}
          onChange={(next) => setUserId(next)}
        />
        <Input
          allowClear
          placeholder="应用 ID"
          style={{ width: 120 }}
          value={appId}
          onChange={(event) => setAppId(event.target.value)}
          onPressEnter={() => void explain()}
        />
        <Input
          allowClear
          placeholder="MFA 阈值（0-100）"
          style={{ width: 160 }}
          value={mfaThreshold}
          onChange={(event) => setMfaThreshold(event.target.value)}
          onPressEnter={() => void explain()}
        />
        <Button type="primary" loading={loading} onClick={() => void explain()}>
          解释评分
        </Button>
      </Toolbar>

      {result == null ? (
        <Hint>填写条件后点"解释评分"。只有租户管理员能查询其他用户的评分。</Hint>
      ) : (
        <>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <span style={{ fontSize: 28, fontWeight: 600, fontVariantNumeric: 'tabular-nums' }}>
              {result.score ?? '-'}
            </span>
            <StatusTag value={result.level} fallback="未定级" />
          </div>
          {result.explainText ? (
            <div style={{ marginTop: 8, fontSize: 13, lineHeight: 1.7 }}>{result.explainText}</div>
          ) : null}
          <div style={{ marginTop: 14 }}>
            <Hint>命中的风险因子</Hint>
            {factors.length === 0 ? (
              <div style={{ marginTop: 6 }}>
                <Hint>未命中任何因子，评分为基线值</Hint>
              </div>
            ) : (
              <div style={{ marginTop: 6 }}>
                <DataTable<RiskFactor>
                  size="small"
                  rowKey="code"
                  columns={factorColumns}
                  source={{ records: factors, loading: false, pagination: false }}
                />
              </div>
            )}
          </div>
          <div style={{ marginTop: 14 }}>
            <Hint>采集到的信号</Hint>
            <div style={{ marginTop: 6 }}>
              <JsonBlock value={result.signals ?? {}} maxHeight={240} />
            </div>
          </div>
        </>
      )}
    </SectionPanel>
  );
}

/** 评分快照：GET /api/v1/risk/scores，需要租户管理员。 */
function ScoresPanel() {
  const [draft, setDraft] = useState<ScoreFilters>({});

  const table = usePagedTable<RiskScoreRow, ScoreFilters>(
    async (query) => get<PageResult<RiskScoreRow>>('/api/v1/risk/scores', prune(query)),
    { pageSize: 10 },
  );

  const columns: TableColumnsType<RiskScoreRow> = [
    { title: '评分', dataIndex: 'score', width: 80 },
    {
      title: '等级',
      dataIndex: 'level',
      width: 100,
      render: (value: string) => <StatusTag value={value} fallback="未定级" />,
    },
    {
      title: '主体',
      dataIndex: 'subjectId',
      width: 150,
      render: (_, record) => (
        <div>
          <div>{record.subjectId ?? '-'}</div>
          <Hint>{record.subjectType}</Hint>
        </div>
      ),
    },
    {
      title: '会话',
      dataIndex: 'sessionId',
      width: 200,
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
      title: '来源',
      dataIndex: 'ip',
      width: 170,
      render: (_, record) => (
        <div>
          <div className="nx-mono" style={{ fontSize: 12 }}>
            {record.ip || '-'}
          </div>
          <Hint>{record.geo}</Hint>
        </div>
      ),
    },
    { title: '解释', dataIndex: 'explainText', ellipsis: true },
    { title: '时间', dataIndex: 'createdAt', width: 170, render: (value: string) => formatTime(value) },
  ];

  return (
    <SectionPanel title="近期评分快照" description="认证链路上实际写入的风险评分记录">
      <Toolbar>
        <PersonSelect
          style={{ width: 200 }}
          placeholder="选择用户"
          value={draft.userId}
          onChange={(next) => setDraft({ ...draft, userId: next })}
        />
        <Select
          allowClear
          placeholder="风险等级"
          style={{ width: 130 }}
          options={RISK_LEVELS}
          value={draft.level}
          onChange={(value) => setDraft({ ...draft, level: value })}
        />
        <Input
          allowClear
          placeholder="来源 IP"
          style={{ width: 180 }}
          value={draft.ip ?? ''}
          onChange={(event) => setDraft({ ...draft, ip: event.target.value })}
          onPressEnter={() => table.setQuery(draft)}
        />
        <Button type="primary" onClick={() => table.setQuery(draft)}>
          查询
        </Button>
        <Button
          onClick={() => {
            setDraft({});
            table.resetQuery();
          }}
        >
          重置
        </Button>
        <div style={{ flex: 1 }} />
        <Button onClick={() => void table.reload()}>刷新</Button>
      </Toolbar>

      <DataTable<RiskScoreRow>
        rowKey="id"
        size="small"
        columns={columns}
        source={{
          records: table.records,
          loading: table.loading,
          pagination: table.pagination,
          error: table.error,
          onRetry: table.reload,
        }}
      />
    </SectionPanel>
  );
}

const IP_REPUTATION_FIELDS: CrudField[] = [
  {
    name: 'ipOrCidr',
    label: 'IP 或网段',
    required: true,
    placeholder: '203.0.113.7 或 203.0.113.0/24',
    tooltip: '同租户下同类型名单内不可重复',
  },
  {
    name: 'listType',
    label: '名单类型',
    type: 'select',
    options: LIST_TYPE_OPTIONS,
    required: true,
    initialValue: 'DENY',
    tooltip: 'DENY 会直接拒绝登录，ALLOW / WATCH 只参与风险加减分',
  },
  {
    name: 'riskDelta',
    label: '风险加减分',
    type: 'number',
    initialValue: 0,
    tooltip: '正数加分、负数减分；命中 DENY 名单时还会套用服务端配置的保底分',
  },
  { name: 'source', label: '来源', type: 'select', options: SOURCE_OPTIONS, initialValue: 'MANUAL' },
  { name: 'reason', label: '原因', span: 24, placeholder: '例如：威胁情报上报的口令爆破源' },
  { name: 'geoCountry', label: '国家 / 地区', placeholder: 'ISO 3166-1 alpha-2，如 CN' },
  { name: 'isProxy', label: '代理', type: 'switch', initialValue: false },
  { name: 'isVpn', label: 'VPN', type: 'switch', initialValue: false },
  { name: 'isTor', label: 'Tor 出口', type: 'switch', initialValue: false },
  {
    name: 'effectiveAt',
    label: '生效时间',
    type: 'datetime',
    tooltip: '留空表示立即生效',
  },
  { name: 'expireAt', label: '过期时间', type: 'datetime', tooltip: '留空表示长期有效' },
];

/**
 * IP 信誉库。CrudPage 的 api 只能是单一基路径，所以整页没法用一个 CrudPage 承载，
 * 这一块单独成组件；单 IP 即时查询与缓存刷新挂在它的 toolbarExtra 上。
 */
function IpReputationPanel() {
  const { isPlatformAdmin } = useSession();
  const [keyword, setKeyword] = useState('');
  const [checking, setChecking] = useState(false);
  const [checkResult, setCheckResult] = useState<IpCheckResult | null>(null);

  const runCheck = async () => {
    const value = keyword.trim();
    if (value === '') {
      toastError('请输入要查询的 IP');
      return;
    }
    setChecking(true);
    try {
      setCheckResult(await get<IpCheckResult>('/api/v1/risk/ip-reputation/check', { ip: value }));
    } catch {
      // axios 拦截器已经弹出错误提示
    } finally {
      setChecking(false);
    }
  };

  const refreshCache = async () => {
    try {
      await post('/api/v1/risk/ip-reputation/cache/refresh');
      toastSuccess('IP 信誉本地缓存已刷新');
    } catch {
      // 同上
    }
  };

  const config: CrudConfig<IpReputationRow> = {
    title: 'IP 信誉库',
    description: '黑 / 白 / 灰名单，命中后直接参与风险加减分；DENY 名单里的 IP 会被拒绝登录',
    api: '/api/v1/risk/ip-reputation',
    permission: { write: 'risk:write', delete: 'risk:delete' },
    // 平台级名单（tenant_id=0）对所有租户生效，后端只放行平台管理员维护。
    rowEditable: (record) => record.tenantId !== 0 || isPlatformAdmin,
    rowDeletable: (record) => record.tenantId !== 0 || isPlatformAdmin,
    columns: [
      {
        title: 'IP / 网段',
        dataIndex: 'ipOrCidr',
        width: 180,
        mono: true,
        render: (value, record) =>
          record.tenantId === 0 ? (
            <div>
              <div className="nx-mono">{String(value ?? '-')}</div>
              <Hint>平台级 · 对所有租户生效</Hint>
            </div>
          ) : (
            String(value ?? '-')
          ),
      },
      {
        title: '名单',
        dataIndex: 'listType',
        width: 90,
        render: (value) => <StatusTag value={value == null ? null : String(value)} map={LIST_TYPE_MAP} />,
      },
      { title: '加减分', dataIndex: 'riskDelta', width: 90 },
      { title: '原因', dataIndex: 'reason', width: 220 },
      { title: '来源', dataIndex: 'source', width: 100, render: (value) => labelOf(SOURCE_LABEL, value) },
      { title: '国家', dataIndex: 'geoCountry', width: 90 },
      {
        title: '网络属性',
        dataIndex: 'isProxy',
        width: 150,
        render: (_, record) => {
          const tags: string[] = [];
          if (record.isProxy === 1) {
            tags.push('代理');
          }
          if (record.isVpn === 1) {
            tags.push('VPN');
          }
          if (record.isTor === 1) {
            tags.push('Tor');
          }
          return tags.length > 0 ? <TagList values={tags} /> : <span className="nx-faint">-</span>;
        },
      },
      { title: '生效时间', dataIndex: 'effectiveAt', width: 170, time: true },
      { title: '过期时间', dataIndex: 'expireAt', width: 170, time: true },
      { title: '命中次数', dataIndex: 'hitCount', width: 100 },
      { title: '创建人', dataIndex: 'createdBy', width: 120 },
    ],
    filters: [
      { name: 'listType', label: '名单类型', type: 'select', options: LIST_TYPE_OPTIONS, width: 140 },
      { name: 'source', label: '来源', type: 'input', width: 130 },
    ],
    fields: IP_REPUTATION_FIELDS,
    transform: (values) => {
      const body: Record<string, unknown> = { ...values };
      // CrudPage 的 switch 提交布尔，实体这三列是 TINYINT，显式转成 0/1
      body.isProxy = body.isProxy === true || body.isProxy === 1 ? 1 : 0;
      body.isVpn = body.isVpn === true || body.isVpn === 1 ? 1 : 0;
      body.isTor = body.isTor === true || body.isTor === 1 ? 1 : 0;
      return body;
    },
    toolbarExtra: ({ hasPermission }) => (
      <>
        <Input.Search
          allowClear
          enterButton
          loading={checking}
          placeholder="即时查询单个 IP"
          style={{ width: 260 }}
          value={keyword}
          onChange={(event) => setKeyword(event.target.value)}
          onSearch={() => void runCheck()}
        />
        {hasPermission('risk:write') ? <Button onClick={() => void refreshCache()}>刷新缓存</Button> : null}
      </>
    ),
    detailExtra: (record) => [
      { label: '记录 ID', value: record.id },
      { label: '创建时间', value: formatTime(record.createdAt) },
    ],
  };

  return (
    <>
      <CrudPage<IpReputationRow> {...config} />

      <Modal
        title={`IP 信誉查询 · ${checkResult?.ip ?? ''}`}
        open={checkResult !== null}
        onCancel={() => setCheckResult(null)}
        footer={<Button onClick={() => setCheckResult(null)}>关闭</Button>}
        width={680}
        destroyOnHidden
      >
        {checkResult ? (
          <>
            <KeyValue
              columns={2}
              items={[
                { label: 'IP', value: <span className="nx-mono">{checkResult.ip}</span> },
                {
                  label: '是否拦截',
                  value: (
                    <StatusTag value={checkResult.blocked ? 'BLOCKED' : 'PASSED'} map={BLOCK_MAP} />
                  ),
                },
                {
                  label: '命中名单',
                  value: checkResult.entry?.listType ? (
                    <StatusTag value={checkResult.entry.listType} map={LIST_TYPE_MAP} />
                  ) : (
                    '未命中任何名单'
                  ),
                },
                { label: '命中条目', value: checkResult.entry?.ipOrCidr },
                { label: '加减分', value: checkResult.entry?.riskDelta },
                { label: '名单原因', value: checkResult.entry?.reason },
                { label: '名单来源', value: labelOf(SOURCE_LABEL, checkResult.entry?.source) },
                {
                  label: '地理位置',
                  value: [checkResult.geo?.country, checkResult.geo?.region, checkResult.geo?.city]
                    .filter(Boolean)
                    .join(' · '),
                },
                { label: '地理数据源', value: checkResult.geo?.source },
              ]}
            />
            <div style={{ marginTop: 20 }}>
              <Hint>原始数据</Hint>
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={checkResult} />
              </div>
            </div>
          </>
        ) : null}
      </Modal>
    </>
  );
}

export default function RiskPage() {
  return (
    <>
      <PageContainer
        title="风险与 IP 信誉"
        description="风险评分模型的权重与阈值、单次评分的因子解释、认证链路写下的评分快照，以及 IP 黑白灰名单"
      >
        <RiskModelPanel />
        <ExplainPanel />
        <ScoresPanel />
      </PageContainer>

      <IpReputationPanel />
    </>
  );
}

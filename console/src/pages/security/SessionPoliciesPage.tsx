import { useState } from 'react';
import { Button, Form, Select } from 'antd';
import { get, post, reasonOf } from '@/api/client';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { AppSelect, RoleSelect } from '@/components/EntitySelects';
import { PersonSelect } from '@/components/PersonSelect';
import { useWatchedString } from '@/components/SubjectIdField';
import { Hint, KeyValue, SectionPanel, StatusTag, ToneTag, Toolbar } from '@/components/ui';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';

/** com.nexusiam.session.impl.entity.SessionPolicyEntity；开关类字段在库里是 TINYINT，取 0 或 1 */
interface SessionPolicyRow {
  id: number;
  /** 0 表示平台级策略，对所有租户可见、只有平台管理员能改；是否生效另看 isDefault */
  tenantId?: number | null;
  name?: string;
  scopeType?: string;
  scopeId?: number | null;
  absoluteTimeoutMinutes?: number | null;
  idleTimeoutMinutes?: number | null;
  maxConcurrentSessions?: number | null;
  concurrentStrategy?: string | null;
  rememberMeDays?: number | null;
  hijackDetection?: number | null;
  sloEnabled?: number | null;
  sloMode?: string | null;
  /** TENANT 作用域的默认位。控制器直接返回实体，所以这里是 TINYINT 的 0/1，不是布尔 */
  isDefault?: number | null;
  status?: string;
  createdAt?: string;
  updatedAt?: string;
}

/**
 * com.nexusiam.session.impl.SessionPolicyService.EffectivePolicy。
 *
 * <p>与 {@link SessionPolicyRow} 的差别是这里每一项都已经解析完：Java 侧是 int / boolean，
 * 空列已经用 nexusiam.session.* 的配置默认值补齐，不会再有 TINYINT 的 0/1 与 null 之分。</p>
 */
interface EffectiveSessionPolicy {
  /** 命中的策略主键；为 null 表示一条都没命中，取值全部来自服务端配置默认值 */
  policyId?: number | null;
  name?: string | null;
  scopeType?: string | null;
  absoluteTimeoutMinutes?: number;
  idleTimeoutMinutes?: number;
  maxConcurrentSessions?: number;
  concurrentStrategy?: string | null;
  /** null 只出现在 CONFIG 档：没有「记住我天数」列，沿用服务端配置的倍率 */
  rememberMeDays?: number | null;
  hijackDetection?: boolean;
  sloEnabled?: boolean;
  sloMode?: string | null;
  /** 命中来源：APP:{id} / ROLE:{id} / TENANT:{id} / PLATFORM / CONFIG:{tenantId} */
  source?: string | null;
}

const SCOPE_OPTIONS = [
  { label: '租户级（本租户默认）', value: 'TENANT' },
  { label: '应用级（只对选中的应用生效）', value: 'APP' },
  { label: '角色级（只对拥有选中角色的用户生效）', value: 'ROLE' },
];

const SCOPE_LABEL: Record<string, string> = {
  TENANT: '租户级',
  APP: '应用级',
  ROLE: '角色级',
};

// ConcurrencyPolicy 只接受这三个值，其余一律归一成 KICK_OLDEST
const STRATEGY_OPTIONS = [
  { label: '踢掉最旧会话（KICK_OLDEST）', value: 'KICK_OLDEST' },
  { label: '拒绝本次登录（REJECT_NEW）', value: 'REJECT_NEW' },
  { label: '踢掉最新会话（KICK_NEWEST）', value: 'KICK_NEWEST' },
];

const STRATEGY_LABEL: Record<string, string> = {
  KICK_OLDEST: '踢最旧',
  REJECT_NEW: '拒绝新登录',
  KICK_NEWEST: '踢最新',
};

// SingleLogoutService.normalizeMode：非 FRONT_CHANNEL 一律按 BACK_CHANNEL 处理
const SLO_MODE_OPTIONS = [
  { label: 'Back-Channel（服务端直接通知应用）', value: 'BACK_CHANNEL' },
  { label: 'Front-Channel（浏览器逐个跳转通知）', value: 'FRONT_CHANNEL' },
];

/** 由 SLO_MODE_OPTIONS 反推，试算结果与表单下拉共用同一份措辞 */
const SLO_MODE_LABEL: Record<string, string> = Object.fromEntries(
  SLO_MODE_OPTIONS.map((item) => [item.value, item.label] as const),
);

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
];

/**
 * 作用域类型。切换时必须把「作用域对象」一起清掉。
 *
 * <p>那个字段的取数源随类型换表（{@code nxi_app} ↔ {@code nxi_role}），旧 ID 在新表里指向的是
 * 完全无关的另一行，留着就会被一起提交上去：一条 {@code scope_type='ROLE'} 而 {@code scope_id}
 * 还指着某个应用的策略，列表里显示成「角色级 · scopeId 7」，谁也看不出 7 到底是哪个角色。
 * {@code requireScopeExclusive} 也会拿它去查重，于是冲突提示中出现一个不相关的对象名。</p>
 */
function ScopeTypeControl({
  value,
  onChange,
  disabled,
}: {
  value?: string;
  onChange?: (next: string) => void;
  disabled?: boolean;
}) {
  const form = Form.useFormInstance<Record<string, unknown>>();
  return (
    <Select
      options={SCOPE_OPTIONS}
      value={value}
      disabled={disabled}
      placeholder="选择作用域类型"
      onChange={(next: string) => {
        form.setFieldValue('scopeId', undefined);
        onChange?.(next);
      }}
    />
  );
}

/**
 * 作用域对象：候选来自哪张表由同一个表单里的「作用域类型」决定。
 *
 * <p>TENANT 档不提供输入框，因为 {@code SessionPolicyService.validate} 对 TENANT 一律执行
 * {@code form.setScopeId(null)}，此处填写任何值都不会落库。提供填写后即被丢弃的输入框，
 * 与提供点击后必然报错的按钮属于同一类缺陷。</p>
 */
function ScopeIdControl({
  value,
  onChange,
  disabled,
}: {
  value?: number | null;
  onChange?: (next: number | undefined) => void;
  disabled?: boolean;
}) {
  const form = Form.useFormInstance<Record<string, unknown>>();
  const scopeType = useWatchedString(form, 'scopeType');
  if (scopeType === 'APP') {
    return <AppSelect value={value} onChange={onChange} disabled={disabled} placeholder="选择应用" />;
  }
  if (scopeType === 'ROLE') {
    return <RoleSelect value={value} onChange={onChange} disabled={disabled} placeholder="选择角色" />;
  }
  return <Select disabled placeholder="租户级按作用域类型命中，不需要作用域对象" />;
}

/** 初始值与 nxi_session_policy 的列默认值保持一致，避免新建出比库中默认更宽松的策略 */
const fields: CrudField[] = [
  { name: 'name', label: '策略名称', required: true, tooltip: '同租户内不可重名' },
  {
    name: 'scopeType',
    label: '作用域类型',
    required: true,
    initialValue: 'TENANT',
    tooltip: '决定这条策略按什么维度命中。切换类型会清空下面已选的作用域对象——两档的 ID 来自不同的表，沿用会指向无关的另一行',
    component: <ScopeTypeControl />,
  },
  {
    name: 'scopeId',
    label: '作用域对象',
    tooltip:
      '应用级选应用、角色级选角色；租户级不需要，后端一律置空。'
      + '同一个作用域上只能有一条启用策略，重复时后端会指名拒绝并给出冲突的那一条',
    component: <ScopeIdControl />,
  },
  {
    name: 'absoluteTimeoutMinutes',
    label: '绝对超时（分钟）',
    type: 'number',
    initialValue: 480,
    tooltip: '会话自登录起的最长存活时间，必须大于等于空闲超时',
  },
  {
    name: 'idleTimeoutMinutes',
    label: '空闲超时（分钟）',
    type: 'number',
    initialValue: 30,
    tooltip: '超过这个时长没有访问就失效，心跳续期会重置它',
  },
  {
    name: 'maxConcurrentSessions',
    label: '并发会话上限',
    type: 'number',
    initialValue: 5,
    tooltip: '0 或留空表示不限',
  },
  {
    name: 'concurrentStrategy',
    label: '超限处理策略',
    type: 'select',
    options: STRATEGY_OPTIONS,
    initialValue: 'KICK_OLDEST',
  },
  {
    name: 'rememberMeDays',
    label: '记住我（天）',
    type: 'number',
    initialValue: 0,
    tooltip:
      '勾选「记住我」后会话固定存活这么多天，0 表示本作用域不提供记住我（勾了也按普通会话时长）。'
      + '取值范围 0-3650。只有「一条策略都没命中」时才沿用服务端配置的倍率',
  },
  {
    name: 'hijackDetection',
    label: '劫持检测',
    type: 'switch',
    initialValue: true,
    tooltip: '开启后心跳续期时会比对设备指纹与来源 IP 的突变，两者同时变化即判定可疑并强制下线',
  },
  {
    name: 'sloEnabled',
    label: '允许单点登出',
    type: 'switch',
    initialValue: true,
    tooltip: '关掉后管理员强制下线、批量下线等处置动作不再通知各应用登出，会话本身照常终止',
  },
  { name: 'sloMode', label: '单点登出模式', type: 'select', options: SLO_MODE_OPTIONS, initialValue: 'BACK_CHANNEL' },
  { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, initialValue: 'ACTIVE' },
];

function minutes(value: unknown): string {
  return value == null || value === '' ? '-' : `${String(value)} 分钟`;
}

function onOff(value: unknown, on: string, off: string): string {
  return value === 1 || value === true ? on : off;
}

/**
 * 「生效」列。三种状态，不是两种。
 *
 * <p>「默认但已停用」必须单独显示，不能留空：留空的话管理员看到的是「一条都没生效」，
 * 却看不出为什么——此时解析已经落到平台默认或 nexusiam.session.* 的配置默认值去了，
 * 而配置默认值可能宽松得多。这正是本次要修的「多启用、无法分辨哪个生效」的最后一块。</p>
 *
 * <p>APP/ROLE 行显示「不适用」而不是「-」：那两档按 scopeId 精确命中，
 * 根本没有默认位，一个光秃秃的「-」会让人以为这条策略没配好。</p>
 */
function effectiveBadge(record: SessionPolicyRow, isDefault: boolean) {
  if (record.scopeType !== 'TENANT') {
    return <span className="nx-faint">不适用</span>;
  }
  if (!isDefault) {
    return <span className="nx-faint">-</span>;
  }
  return record.status === 'ACTIVE' ? (
    <ToneTag tone="success">生效中</ToneTag>
  ) : (
    <ToneTag tone="warning">默认·已停用</ToneTag>
  );
}

/** 按后端原样码查中文标签，查不到就回显原码，绝不显示空白 */
function labelOf(map: Record<string, string>, value: unknown, fallback: string): string {
  const key = String(value ?? '');
  return map[key] || key || fallback;
}

const POLICY_STATUS_MAP = {
  ACTIVE: { text: '启用', color: 'success' },
  DISABLED: { text: '停用' },
};

/** 留空的参数不能进 query string：后端两个参数都是 Long，空串会被类型转换直接打回 400 */
function prune(values: object): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined && value !== null && value !== '') {
      result[key] = value;
    }
  }
  return result;
}

/**
 * EffectivePolicy.source 的五种取值。
 *
 * <p>前四种是「命中了库里的某一条」；CONFIG:{tenantId} 出自 SessionPolicyService.fromProperties，
 * 表示一条都没命中，全部取值来自 nexusiam.session.* 的配置默认值，此时 policyId 为 null。</p>
 */
function describeSource(source?: string | null): string {
  const raw = String(source ?? '');
  const separator = raw.indexOf(':');
  const scope = separator < 0 ? raw : raw.slice(0, separator);
  const id = separator < 0 ? '' : raw.slice(separator + 1);
  switch (scope) {
    case 'APP':
      return `应用级策略（scopeId ${id}）`;
    case 'ROLE':
      return `角色级策略（scopeId ${id}）`;
    case 'TENANT':
      return `租户默认策略（租户 ${id}）`;
    case 'PLATFORM':
      return '平台默认策略（tenant_id=0）：本租户没有自己的生效默认策略时才轮到它';
    case 'CONFIG':
      return '没有命中任何策略，将使用系统默认值';
    // 后端将来多认一级也不能显示成空白，原样回显
    default:
      return raw === '' ? '-' : raw;
  }
}

/**
 * 生效策略试算：GET /api/v1/sessions/effective-policy。
 *
 * <p>列表本身读不出「某个用户登录某个应用时到底命中哪一条」：作用域是逐级回退的，
 * 而回退链里还夹着「该用户所属的每一个角色」这一层，界面上根本看不见。这个端点把
 * {@code SessionPolicyService.resolveEffective} 原样跑一遍，并用 source 说明是谁赢了。</p>
 *
 * <p>只读：不落库、不建会话、不动任何一条策略。端点在 ApiAccessRules 里登记为 any(...)，
 * 登录即可访问，所以这里不加权限门禁 —— 普通用户试算自己的会话策略是正当诉求。</p>
 */
function EffectivePolicyPanel() {
  const { user, isPlatformAdmin } = useSession();
  /**
   * SecurityUtils.isTenantAdmin() 的判据是 tenantAdmin || platformAdmin，此处与之一致。
   *
   * <p>SessionController.effectivePolicy 只对租户管理员采纳 userId，其余人一律换成调用者自己的 id。
   * 所以非管理员不该看到这个输入框：摆一个填了也没人读的控件，比不给更糟。</p>
   */
  const isTenantAdmin = user?.tenantAdmin === true || isPlatformAdmin;
  const [appId, setAppId] = useState<number | null>(null);
  const [userId, setUserId] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<EffectiveSessionPolicy | null>(null);
  const [error, setError] = useState<string | null>(null);

  const resolve = async () => {
    setLoading(true);
    // 上一次的失败原因必须在此刻清除，否则请求还在路上就写着「试算失败」
    setError(null);
    try {
      setResult(await get<EffectiveSessionPolicy>('/api/v1/sessions/effective-policy', prune({ appId, userId })));
    } catch (cause) {
      setResult(null);
      setError(reasonOf(cause));
    } finally {
      setLoading(false);
    }
  };

  const items =
    result == null
      ? []
      : [
          { label: '命中来源', value: describeSource(result.source) },
          { label: '策略名称', value: result.name },
          { label: '策略 ID', value: result.policyId ?? '无（未命中任何策略）' },
          {
            label: '作用域类型',
            // 没命中时后端回填的是 TENANT，照实显示会和「没有命中任何策略」自相矛盾
            value: result.policyId == null ? '不适用' : labelOf(SCOPE_LABEL, result.scopeType, '-'),
          },
          { label: '绝对超时', value: minutes(result.absoluteTimeoutMinutes) },
          { label: '空闲超时', value: minutes(result.idleTimeoutMinutes) },
          {
            label: '并发上限',
            value:
              result.maxConcurrentSessions == null
                ? '-'
                : Number(result.maxConcurrentSessions) <= 0
                  ? '不限'
                  : String(result.maxConcurrentSessions),
          },
          { label: '超限处理', value: labelOf(STRATEGY_LABEL, result.concurrentStrategy, '-') },
          {
            label: '记住我',
            // null 与 0 含义不同：null 表示配置档没有该列（倍率仍在生效），0 表示管理员显式关闭
            value:
              result.rememberMeDays == null
                ? '沿用服务端倍率'
                : result.rememberMeDays > 0
                  ? `${result.rememberMeDays} 天`
                  : '不启用',
          },
          { label: '劫持检测', value: onOff(result.hijackDetection, '开启', '关闭') },
          {
            label: '单点登出',
            value: onOff(result.sloEnabled, labelOf(SLO_MODE_LABEL, result.sloMode, '-'), '关闭'),
          },
        ];

  return (
    <SectionPanel
      title="生效策略试算"
      description="应用级 > 角色级 > 租户级 > 平台级 > 服务端配置默认值"
    >
      <Toolbar>
        <AppSelect
          style={{ width: 220 }}
          placeholder="选择应用（留空跳过应用级）"
          value={appId}
          onChange={(next) => setAppId(next ?? null)}
        />
        {isTenantAdmin ? (
          <PersonSelect
            style={{ width: 220 }}
            placeholder="选择用户（留空跳过角色级）"
            value={userId ?? undefined}
            onChange={(next) => setUserId(next ?? null)}
          />
        ) : null}
        <Button type="primary" loading={loading} onClick={() => void resolve()}>
          试算
        </Button>
      </Toolbar>
      <Hint>
        {isTenantAdmin
          ? '角色级策略要按用户所属角色逐个匹配，只有选了用户才可能命中；两个都留空即解析本租户的默认策略。'
          : '后端只采纳租户管理员提交的 userId，其余人一律按调用者自己的账号解析，所以这里不提供用户选择：试算的就是你自己的策略，角色级按你所属的角色匹配。'}
      </Hint>
      {error != null ? (
        <div style={{ marginTop: 12 }}>
          <Hint>试算失败：{error}</Hint>
        </div>
      ) : result == null ? (
        <div style={{ marginTop: 12 }}>
          <Hint>填好条件后点「试算」。这一步不会写入任何数据。</Hint>
        </div>
      ) : (
        <div style={{ marginTop: 12 }}>
          <KeyValue columns={3} items={items} />
        </div>
      )}
    </SectionPanel>
  );
}

export default function SessionPoliciesPage() {
  const { isPlatformAdmin } = useSession();
  /** 平台级策略（tenant_id=0）对所有租户「可见」，但只有平台管理员能改；这里用与后端同一个判据。 */
  const isPlatformRow = (record: SessionPolicyRow) => record.tenantId === 0;
  /**
   * 「设为默认」的可见条件必须与后端的可执行条件一致。
   *
   * <p>第一条与 {@code rowEditable} / {@code rowDeletable} 同源：平台级策略只有平台管理员能改，
   * 少了它就会给租户管理员渲染一个必然 403 的按钮。APP/ROLE 作用域不给（那两档按 scopeId
   * 精确命中，默认位对它们没有含义），已经是默认的不提供（点击属于空操作），停用的也不给
   * （后端会以 OPERATION_NOT_ALLOWED 拒绝）。给一个必然报错或必然无效的按钮，
   * 与给一个必然 403 的按钮是同一类缺陷。</p>
   */
  const markable = (record: SessionPolicyRow) =>
    (!isPlatformRow(record) || isPlatformAdmin)
    && record.scopeType === 'TENANT'
    && record.status === 'ACTIVE'
    && Number(record.isDefault) !== 1;
  const config: CrudConfig<SessionPolicyRow> = {
    title: '会话策略',
    description:
      '超时、并发上限、劫持检测与单点登出配置。优先级：应用级 > 角色级 > 租户默认 > 平台默认 > 服务端配置文件默认值',
    api: '/api/v1/session-policies',
    permission: { write: 'session:write', delete: 'session:delete' },
    notice: <EffectivePolicyPanel />,
    rowEditable: (record) => !isPlatformRow(record) || isPlatformAdmin,
    rowDeletable: (record) => !isPlatformRow(record) || isPlatformAdmin,
    columns: [
      {
        title: '策略名称',
        dataIndex: 'name',
        width: 180,
        render: (value, record) =>
          isPlatformRow(record) ? (
            <div>
              <div>{String(value ?? '-')}</div>
              <Hint>平台级 · 对所有租户可见</Hint>
            </div>
          ) : (
            String(value ?? '-')
          ),
      },
      {
        title: '作用域',
        dataIndex: 'scopeType',
        width: 140,
        render: (value, record) => (
          <div>
            <div>{labelOf(SCOPE_LABEL, value, '-')}</div>
            {record.scopeId == null ? <Hint>全租户</Hint> : <Hint>scopeId {record.scopeId}</Hint>}
          </div>
        ),
      },
      { title: '绝对超时', dataIndex: 'absoluteTimeoutMinutes', width: 110, render: minutes },
      { title: '空闲超时', dataIndex: 'idleTimeoutMinutes', width: 110, render: minutes },
      {
        title: '并发上限',
        dataIndex: 'maxConcurrentSessions',
        width: 100,
        render: (value) => (value == null ? '-' : Number(value) <= 0 ? '不限' : String(value)),
      },
      {
        title: '超限处理',
        dataIndex: 'concurrentStrategy',
        width: 110,
        render: (value) => labelOf(STRATEGY_LABEL, value, '-'),
      },
      {
        title: '记住我',
        dataIndex: 'rememberMeDays',
        width: 100,
        render: (value) => (value == null || Number(value) <= 0 ? '不启用' : `${String(value)} 天`),
      },
      {
        title: '劫持检测',
        dataIndex: 'hijackDetection',
        width: 90,
        render: (value) => onOff(value, '开启', '关闭'),
      },
      {
        title: '单点登出',
        dataIndex: 'sloEnabled',
        width: 150,
        render: (value, record) =>
          onOff(value, record.sloMode === 'FRONT_CHANNEL' ? 'Front-Channel' : 'Back-Channel', '关闭'),
      },
      {
        title: '状态',
        dataIndex: 'status',
        width: 90,
        render: (value) => <StatusTag value={value == null ? null : String(value)} map={POLICY_STATUS_MAP} />,
      },
      {
        title: '生效',
        dataIndex: 'isDefault',
        width: 120,
        render: (value, record) => effectiveBadge(record, Number(value) === 1),
      },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [{ name: 'scopeType', label: '作用域类型', type: 'select', options: SCOPE_OPTIONS, width: 220 }],
    fields,
    transform: (values) => {
      const body: Record<string, unknown> = { ...values };
      // CrudPage 的 switch 提交布尔，实体这两列是 TINYINT，显式转成 0/1 不依赖 Jackson 的标量强转
      body.hijackDetection = body.hijackDetection === true || body.hijackDetection === 1 ? 1 : 0;
      body.sloEnabled = body.sloEnabled === true || body.sloEnabled === 1 ? 1 : 0;
      if (String(body.scopeType ?? 'TENANT') === 'TENANT') {
        body.scopeId = null;
      }
      return body;
    },
    actions: [
      {
        key: 'mark-default',
        label: '设为默认',
        permission: 'session:write',
        danger: false,
        visible: markable,
        confirm: {
          title: '把这条策略设为默认会话策略？',
          description:
            ''
        },
        run: async (record) => {
          await post(`/api/v1/session-policies/${record.id}/default`);
          toastSuccess('已设为默认策略');
        },
      },
    ],
    detailExtra: (record) => [
      { label: '策略 ID', value: record.id },
      { label: '策略归属', value: isPlatformRow(record) ? '平台级（对所有租户可见）' : '租户级' },
      {
        label: '是否默认策略',
        value:
          record.scopeType !== 'TENANT'
            ? '不适用（APP/ROLE 作用域按 scopeId 精确命中，没有默认位）'
            : Number(record.isDefault) !== 1
              ? '否'
              : record.status === 'ACTIVE'
                ? '是（生效的就是这一条）'
                : '是，但已停用：当前不生效，解析会继续向下找平台默认或配置文件默认值',
      },
      { label: '作用域 ID', value: record.scopeId },
      { label: '创建时间', value: record.createdAt },
    ],
  };

  return <CrudPage<SessionPolicyRow> {...config} />;
}

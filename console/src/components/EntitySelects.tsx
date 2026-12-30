import { useMemo, type CSSProperties } from 'react';
import { Select } from 'antd';
import { get, type PageResult } from '@/api/client';
import { appLabelOf, loadAppOptions, type AppOption } from '@/api/app';
import { Hint } from '@/components/ui';
import {
  NumberFallback,
  StringTagsFallback,
  TagsFallback,
  TOKEN_SEPARATORS,
  deniedHint,
  joinCsv,
  notFoundOf,
  splitCsv,
  useOptionSource,
} from '@/components/optionSource';

/**
 * 平台内部实体的下拉选择器集合。
 *
 * <p>这些控件都是<b>自加载</b>的：选项清单在组件内部取，调用方只需要换掉原来的
 * {@code <InputNumber>} 或 {@code <Input>}，不必在页面里再添一份 useState + useEffect。
 * 之前同一份应用下拉在四个页面里各手写了一遍，就是因为它不是自加载的。</p>
 *
 * <p>降级口径统一走 {@link useOptionSource}：只有 403 退回手填 ID 并说明缺哪个权限码，
 * 网络与 5xx 保留下拉、把原因写进空态。</p>
 *
 * <p>清单一次取 200 条，与既有的 ProtocolBridgesPage / AppGrantsPage / nhi 三页一致。
 * 超出这一页的对象在候选里查不到，所以每个控件都会为「当前值不在清单里」补一条
 * 占位项，明确写出这是个 ID 而不是留一个来路不明的裸数字。</p>
 */

const PAGE_SIZE = 200;

interface Spec<T> {
  /** 中文名，用于降级提示与空态，如「应用」 */
  what: string;
  /** 取得该清单所需的权限码，必须与后端 ApiAccessRules 里 module(路径, 模块) 推出的 {模块}:read 一致 */
  permission: string;
  /** <b>必须是模块级常量</b>：{@link useOptionSource} 以它为 effect 依赖，每次渲染新建就会无限重发 */
  load: () => Promise<T[]>;
  idOf: (item: T) => number;
  labelOf: (item: T) => string;
  /** 清单确实为空时的空态文案。必须说清是「没有」而不是「读不到」 */
  empty: string;
}

/** 带编码的词表才能按编码取值（角色互斥约束、联邦允许的角色都存编码） */
type CodedSpec<T> = Spec<T> & { codeOf: (item: T) => string | undefined };

interface Common {
  placeholder?: string;
  disabled?: boolean;
  style?: CSSProperties;
}

interface NumberOption {
  label: string;
  value: number;
}

interface StringOption {
  label: string;
  value: string;
}

function paged<T>(url: string): () => Promise<T[]> {
  return () =>
    get<PageResult<T>>(url, { pageNum: 1, pageSize: PAGE_SIZE }, { silent: true }).then((page) => page?.records ?? []);
}

/** 「名字（编码）」这一类最通用的标签拼法，两样都缺就只剩 ID */
function named(code?: string, name?: string): string | undefined {
  if (name && code) {
    return `${name}（${code}）`;
  }
  return name ?? code;
}

/** 当前值不在已加载的清单里时补的占位项，避免下拉里出现一个来路不明的裸数字 */
function unknownOption(value: number): NumberOption {
  return { label: `ID ${value}（不在已加载的清单里）`, value };
}

function withUnknown(options: NumberOption[], value: number | null | undefined): NumberOption[] {
  if (value == null || options.some((option) => option.value === value)) {
    return options;
  }
  return [unknownOption(value), ...options];
}

function withUnknownMany(options: NumberOption[], values: number[]): NumberOption[] {
  const missing = values.filter((value) => !options.some((option) => option.value === value));
  return missing.length === 0 ? options : [...missing.map(unknownOption), ...options];
}

function unknownToken(token: string): StringOption {
  return { label: `${token}（不在已加载的清单里）`, value: token };
}

// ---------------------------------------------------------------------------
// 词表
// ---------------------------------------------------------------------------

interface RoleRef {
  id: number;
  code?: string;
  name?: string;
  appId?: number;
}

interface TenantRef {
  id: number;
  code?: string;
  name?: string;
  displayName?: string;
  federationEnabled?: boolean;
}

interface GroupRef {
  id: number;
  code?: string;
  name?: string;
}

interface SigningKeyRef {
  id: number;
  kid?: string;
  algorithm?: string;
  status?: string;
}

interface WebhookRef {
  id: number;
  name?: string;
  url?: string;
}

interface ServiceAccountRef {
  id: number;
  name?: string;
  clientId?: string;
}

interface AgentRef {
  id: number;
  name?: string;
  agentId?: string;
}

interface DelegationRef {
  id: number;
  delegationId?: string;
  delegatorName?: string;
  delegateName?: string;
}

interface MfaPolicyRef {
  id: number;
  name?: string;
  mode?: string;
  platform?: boolean;
}

interface IdSourceRef {
  id: number;
  code?: string;
  name?: string;
  type?: string;
  /** 这个源同步哪些对象；上游组织落地按它的 external_id 反查部门，不含 ORG 时永远解不出 */
  dataTypes?: string[] | null;
  status?: string;
}

export const APP_SPEC: Spec<AppOption> = {
  what: '应用',
  permission: 'app:read',
  load: loadAppOptions,
  idOf: (app) => app.id,
  labelOf: appLabelOf,
  empty: '本租户还没有创建任何应用',
};

export const ROLE_SPEC: CodedSpec<RoleRef> = {
  what: '角色',
  permission: 'role:read',
  load: paged<RoleRef>('/api/v1/roles'),
  idOf: (role) => role.id,
  // 角色现在按应用分命名空间，两个应用可以有同名同码的角色，标出归属才分得清
  labelOf: (role) => {
    const base = named(role.code, role.name) ?? `#${role.id}`;
    return role.appId != null && role.appId !== 0 ? `${base} · 应用 ${role.appId}` : base;
  },
  codeOf: (role) => role.code,
  empty: '本租户还没有角色',
};

export const TENANT_SPEC: Spec<TenantRef> = {
  what: '租户',
  permission: 'tenant:read',
  load: paged<TenantRef>('/api/v1/tenants'),
  idOf: (tenant) => tenant.id,
  labelOf: (tenant) => named(tenant.code, tenant.displayName ?? tenant.name) ?? `#${tenant.id}`,
  empty: '还没有任何租户',
};

export const GROUP_SPEC: Spec<GroupRef> = {
  what: '用户组',
  permission: 'group:read',
  load: paged<GroupRef>('/api/v1/user-groups'),
  idOf: (group) => group.id,
  labelOf: (group) => named(group.code, group.name) ?? `#${group.id}`,
  empty: '本租户尚无用户组',
};

/**
 * 身份同步器（身份源）。
 *
 * <p>用于上游 IdP 的「部门标识来源」：该项需回答「按哪个源的 {@code external_id}
 * 反查 {@code nxi_org}」，选错源即选用了不匹配的部门编号。</p>
 *
 * <p>标签上标注 {@code dataTypes} 而不是只标名称：后端保存期只拦截「源不存在 / 已停用」，
 * 只同步用户、不同步组织的源可以保存，但其组织解析必然全部落空，
 * 属于长期无人发现的静默失效，必须在选择时即可见。</p>
 */
export const ID_SOURCE_SPEC: Spec<IdSourceRef> = {
  what: '身份源',
  permission: 'idsource:read',
  load: paged<IdSourceRef>('/api/v1/identity-sources'),
  idOf: (source) => source.id,
  labelOf: (source) => {
    const base = named(source.code, source.name) ?? `#${source.id}`;
    const withType = source.type ? `${base} · ${source.type}` : base;
    const syncsOrg = (source.dataTypes ?? []).map((item) => String(item).toUpperCase()).includes('ORG');
    // dataTypes 整体为空属于历史数据（该列引入前为全量同步），不能视为「不同步组织」
    return source.dataTypes?.length && !syncsOrg ? `${withType}（不同步组织）` : withType;
  },
  empty: '本租户尚未配置任何身份源',
};

/** 只列启用中的源：保存期硬拦指向已停用身份源的落地配置（组织解析会全部落空回落到根）。 */
const ACTIVE_SOURCE = (source: IdSourceRef) => source.status === 'ACTIVE';

export const SIGNING_KEY_SPEC: Spec<SigningKeyRef> = {
  what: '签名密钥',
  permission: 'key:read',
  load: paged<SigningKeyRef>('/api/v1/keys'),
  idOf: (key) => key.id,
  labelOf: (key) => [key.kid ?? `#${key.id}`, key.algorithm, key.status].filter(Boolean).join(' · '),
  empty: '还没有任何签名密钥',
};

export const WEBHOOK_SPEC: Spec<WebhookRef> = {
  what: 'Webhook 订阅',
  permission: 'webhook:read',
  load: paged<WebhookRef>('/api/v1/webhooks'),
  idOf: (hook) => hook.id,
  labelOf: (hook) => hook.name ?? hook.url ?? `#${hook.id}`,
  empty: '还没有任何 Webhook 订阅',
};

export const SERVICE_ACCOUNT_SPEC: Spec<ServiceAccountRef> = {
  what: '服务账号',
  permission: 'service-account:read',
  load: paged<ServiceAccountRef>('/api/v1/service-accounts'),
  idOf: (account) => account.id,
  labelOf: (account) => named(account.clientId, account.name) ?? `#${account.id}`,
  empty: '本租户还没有服务账号',
};

export const AGENT_SPEC: Spec<AgentRef> = {
  what: 'Agent',
  permission: 'agent:read',
  load: paged<AgentRef>('/api/v1/agents'),
  idOf: (agent) => agent.id,
  labelOf: (agent) => named(agent.agentId, agent.name) ?? `#${agent.id}`,
  empty: '本租户还没有 Agent 身份',
};

const MFA_POLICY_SPEC: Spec<MfaPolicyRef> = {
  what: 'MFA 策略',
  permission: 'mfa:read',
  // /all 直接返回 List，不是分页结构
  load: () => get<MfaPolicyRef[]>('/api/v1/mfa-policies/all', undefined, { silent: true }).then((list) => list ?? []),
  idOf: (policy) => policy.id,
  labelOf: (policy) => {
    const base = named(policy.mode, policy.name) ?? `#${policy.id}`;
    return policy.platform ? `${base} · 平台级` : base;
  },
  empty: '还没有任何 MFA 策略',
};

const DELEGATION_SPEC: Spec<DelegationRef> = {
  what: '权限委派',
  permission: 'delegation:read',
  load: paged<DelegationRef>('/api/v1/delegations'),
  idOf: (delegation) => delegation.id,
  labelOf: (delegation) =>
    `${delegation.delegatorName ?? '?'} → ${delegation.delegateName ?? '?'}（${delegation.delegationId ?? delegation.id}）`,
  empty: '还没有任何委派记录',
};

// ---------------------------------------------------------------------------
// 内部渲染：单值 / 多值 / CSV / 编码 CSV / 带手输的 tags
// ---------------------------------------------------------------------------

function buildOptions<T>(spec: Spec<T>, items: T[]): NumberOption[] {
  return items.map((item) => ({ value: spec.idOf(item), label: spec.labelOf(item) }));
}

function OneControl<T>({
  spec,
  value,
  onChange,
  placeholder,
  disabled,
  style,
  allowClear = true,
  min = 1,
  extra,
  filter,
}: Common & {
  spec: Spec<T>;
  value?: number | null;
  onChange?: (next: number | undefined) => void;
  allowClear?: boolean;
  /** 403 降级到数字输入时的下限，与 extra 里最小那一档保持一致 */
  min?: number;
  /** 固定追加在真实清单前面的选项，如 app_id = 0（IAM 平台自身） */
  extra?: NumberOption[];
  /** 过滤候选。<b>必须是稳定引用</b>，否则每次渲染都重算一遍选项 */
  filter?: (item: T) => boolean;
}) {
  const source = useOptionSource(spec.load);
  const { items } = source;
  const options = useMemo(() => {
    const picked = filter ? items.filter(filter) : items;
    const built = buildOptions(spec, picked);
    return withUnknown(extra ? [...extra, ...built] : built, value);
    // filter 与 extra 都要求调用方给稳定引用，这里只跟 items 走
  }, [spec, items, value, extra, filter]);

  if (source.denied) {
    return (
      <NumberFallback
        value={value}
        onChange={onChange}
        disabled={disabled}
        style={style}
        min={min}
        placeholder={placeholder ?? `${spec.what} ID`}
        hint={deniedHint(spec.what, spec.permission)}
      />
    );
  }

  return (
    <Select
      showSearch
      allowClear={allowClear}
      optionFilterProp="label"
      disabled={disabled}
      style={style ?? { width: '100%' }}
      placeholder={placeholder ?? `选择${spec.what}`}
      value={value ?? undefined}
      onChange={(next: number | undefined | null) => onChange?.(next == null ? undefined : Number(next))}
      notFoundContent={notFoundOf(source, spec.empty, '无匹配项')}
      options={options}
    />
  );
}

function ManyControl<T>({
  spec,
  value,
  onChange,
  placeholder,
  disabled,
  style,
  extra,
}: Common & {
  spec: Spec<T>;
  value?: number[];
  onChange?: (next: number[]) => void;
  extra?: NumberOption[];
}) {
  const source = useOptionSource(spec.load);
  const { items } = source;
  const selected = value ?? [];
  const options = useMemo(() => {
    const built = buildOptions(spec, items);
    return withUnknownMany(extra ? [...extra, ...built] : built, value ?? []);
  }, [spec, items, value, extra]);

  if (source.denied) {
    return (
      <TagsFallback
        value={selected}
        onChange={onChange}
        disabled={disabled}
        style={style}
        placeholder={placeholder ?? `输入${spec.what} ID 后回车，可填多个`}
        hint={deniedHint(spec.what, spec.permission)}
      />
    );
  }

  return (
    <Select
      mode="multiple"
      showSearch
      allowClear
      optionFilterProp="label"
      disabled={disabled}
      style={style ?? { width: '100%' }}
      placeholder={placeholder ?? `选择${spec.what}，可多选`}
      value={selected}
      onChange={(next: number[]) => onChange?.(next.map(Number).filter((id) => Number.isFinite(id)))}
      notFoundContent={notFoundOf(source, spec.empty, '无匹配项')}
      options={options}
    />
  );
}

/** 库里存的是一列 CSV 的多选：值进出都是字符串，换控件不改变提交报文 */
function CsvControl<T>({
  value,
  onChange,
  ...rest
}: Common & {
  spec: Spec<T>;
  value?: string;
  onChange?: (next: string) => void;
  extra?: NumberOption[];
}) {
  const selected = useMemo(() => splitCsv(value).map(Number).filter((id) => Number.isFinite(id)), [value]);
  return <ManyControl {...rest} value={selected} onChange={(next) => onChange?.(joinCsv(next))} />;
}

/**
 * 库里存的是一列「编码」CSV 的多选。
 *
 * <p>选项的 value 是编码而不是主键，因此不能复用 {@link CsvControl}。
 * 手输仍然放开（tags 模式）：编码是接入方自己约定的词表，
 * 只让选已存在的角色会禁掉「先写策略、后建角色」这种完全合法的配置顺序。</p>
 */
function CodeCsvControl<T>({
  spec,
  value,
  onChange,
  placeholder,
  disabled,
  style,
}: Common & {
  spec: CodedSpec<T>;
  value?: string;
  onChange?: (next: string) => void;
}) {
  const source = useOptionSource(spec.load);
  const { items } = source;
  const selected = splitCsv(value);
  const options = useMemo(() => {
    const built: StringOption[] = [];
    const seen = new Set<string>();
    items.forEach((item) => {
      const code = spec.codeOf(item);
      if (code && !seen.has(code)) {
        seen.add(code);
        built.push({ value: code, label: spec.labelOf(item) });
      }
    });
    return [...selected.filter((token) => !seen.has(token)).map(unknownToken), ...built];
  }, [spec, items, value]);

  if (source.denied) {
    return (
      <StringTagsFallback
        value={selected}
        onChange={(next) => onChange?.(joinCsv(next))}
        disabled={disabled}
        style={style}
        placeholder={placeholder ?? `输入${spec.what}编码后回车，可填多个`}
        hint={deniedHint(spec.what, spec.permission)}
      />
    );
  }

  return (
    <Select
      mode="tags"
      showSearch
      allowClear
      optionFilterProp="label"
      tokenSeparators={TOKEN_SEPARATORS}
      disabled={disabled}
      style={style ?? { width: '100%' }}
      placeholder={placeholder ?? `选择或输入${spec.what}编码，可多个`}
      value={selected}
      onChange={(next: string[]) => onChange?.(joinCsv(next))}
      notFoundContent={notFoundOf(source, spec.empty, '无匹配项')}
      options={options}
    />
  );
}

/**
 * 与 {@link CodeCsvControl} 同一种「仅接受编码」的候选，但值是字符串数组而不是逗号串。
 *
 * <p>库里存 JSON 数组的编码列（告警规则的 {@code notifyRoleCodes}）用这个：
 * 派发时是拿编码去 {@code role.code} 精确匹配的，所以候选里绝不能混进主键——
 * 填个 ID 进去不会报错，只会在告警真的触发时一个收件人都展不开。</p>
 *
 * <p>手输同样放开（tags 模式），理由与 {@link CodeCsvControl} 一致。</p>
 */
function CodeTagsControl<T>({
  spec,
  value,
  onChange,
  placeholder,
  disabled,
  style,
}: Common & {
  spec: CodedSpec<T>;
  value?: string[];
  onChange?: (next: string[]) => void;
}) {
  const source = useOptionSource(spec.load);
  const { items } = source;
  const selected = value ?? [];
  const options = useMemo(() => {
    const built: StringOption[] = [];
    const seen = new Set<string>();
    items.forEach((item) => {
      const code = spec.codeOf(item);
      if (code && !seen.has(code)) {
        seen.add(code);
        built.push({ value: code, label: spec.labelOf(item) });
      }
    });
    return [...selected.filter((token) => !seen.has(token)).map(unknownToken), ...built];
  }, [spec, items, value]);

  if (source.denied) {
    return (
      <StringTagsFallback
        value={selected}
        onChange={onChange}
        disabled={disabled}
        style={style}
        placeholder={placeholder ?? `输入${spec.what}编码后回车，可填多个`}
        hint={deniedHint(spec.what, spec.permission)}
      />
    );
  }

  return (
    <Select
      mode="tags"
      showSearch
      allowClear
      optionFilterProp="label"
      tokenSeparators={TOKEN_SEPARATORS}
      disabled={disabled}
      style={style ?? { width: '100%' }}
      placeholder={placeholder ?? `选择或输入${spec.what}编码，可多个`}
      value={selected}
      onChange={(next: string[]) => onChange?.(next.map((token) => token.trim()).filter((token) => token !== ''))}
      notFoundContent={notFoundOf(source, spec.empty, '无匹配项')}
      options={options}
    />
  );
}

/**
 * ID 与编码都收的那一类字段（{@code mutuallyExclusive}、{@code defaultRoles}）。
 *
 * <p>后端两种写法都接受，所以候选里同时给「按 ID」和「按编码」两份，
 * 并且保留 tags 手输——收成纯下拉会禁掉后端认可的合法值。</p>
 */
function IdOrCodeTagsControl<T>({
  spec,
  value,
  onChange,
  placeholder,
  disabled,
  style,
}: Common & {
  spec: CodedSpec<T>;
  /** 值是字符串数组（antd tags 的原生形态） */
  value?: string[];
  onChange?: (next: string[]) => void;
}) {
  const source = useOptionSource(spec.load);
  const { items } = source;
  const selected = value ?? [];
  const options = useMemo(() => {
    const byId: StringOption[] = items.map((item) => ({
      value: String(spec.idOf(item)),
      label: `${spec.labelOf(item)} · ID ${spec.idOf(item)}`,
    }));
    const byCode: StringOption[] = [];
    items.forEach((item) => {
      const code = spec.codeOf(item);
      if (code) {
        byCode.push({ value: code, label: `${spec.labelOf(item)} · 编码 ${code}` });
      }
    });
    const known = new Set([...byId, ...byCode].map((option) => option.value));
    return [...selected.filter((token) => !known.has(token)).map(unknownToken), ...byId, ...byCode];
  }, [spec, items, value]);

  if (source.denied) {
    return (
      <StringTagsFallback
        value={selected}
        onChange={onChange}
        disabled={disabled}
        style={style}
        placeholder={placeholder ?? `输入${spec.what} ID 或编码后回车`}
        hint={deniedHint(spec.what, spec.permission)}
      />
    );
  }

  return (
    <Select
      mode="tags"
      showSearch
      allowClear
      optionFilterProp="label"
      tokenSeparators={TOKEN_SEPARATORS}
      disabled={disabled}
      style={style ?? { width: '100%' }}
      placeholder={placeholder ?? `选择或输入${spec.what} ID / 编码，可多个`}
      value={selected}
      onChange={(next: string[]) => onChange?.(next.map((token) => token.trim()).filter((token) => token !== ''))}
      notFoundContent={notFoundOf(source, spec.empty, '无匹配项')}
      options={options}
    />
  );
}

// ---------------------------------------------------------------------------
// 对外导出的控件
// ---------------------------------------------------------------------------

/**
 * {@code app_id = 0} 是 IAM 平台自身的命名空间（后端 {@code AppScopes.PLATFORM_APP_ID}），
 * 是一个真实取值而不是「未选择」：该列 NOT NULL，控制台自身的鉴权恒定只展开这一档。
 */
export const PLATFORM_APP_OPTION: NumberOption = { label: 'IAM 平台自身（app_id = 0）', value: 0 };

/** 模块级常量：每次渲染新建一个数组会让 OneControl 的选项 memo 失效 */
const PLATFORM_APP_EXTRA: NumberOption[] = [PLATFORM_APP_OPTION];
const PLATFORM_TENANT_EXTRA: NumberOption[] = [{ label: '平台级共享（tenant_id = 0）', value: 0 }];

const ACTIVE_KEY = (key: SigningKeyRef) => key.status === 'ACTIVE';
const FEDERATION_ENABLED = (tenant: TenantRef) => tenant.federationEnabled === true;

/** 单个应用。{@code platform} 打开时把「IAM 平台自身」作为一个可选项显式给出 */
export function AppSelect({
  platform = false,
  min,
  ...props
}: Common & {
  value?: number | null;
  onChange?: (next: number | undefined) => void;
  platform?: boolean;
  min?: number;
}) {
  return (
    <OneControl
      spec={APP_SPEC}
      extra={platform ? PLATFORM_APP_EXTRA : undefined}
      min={min ?? (platform ? 0 : 1)}
      {...props}
    />
  );
}

/** 多个应用，值是逗号分隔字符串（{@code allowedAppIds} 这一类库列） */
export function AppCsvSelect({
  platform = false,
  ...props
}: Common & { value?: string; onChange?: (next: string) => void; platform?: boolean }) {
  return <CsvControl spec={APP_SPEC} extra={platform ? PLATFORM_APP_EXTRA : undefined} {...props} />;
}

/**
 * 多个应用，值是数字数组（审查活动的 APP 范围这一类）。
 *
 * <p>不提供 {@code platform}：APP 范围的快照查的是应用授权表，IAM 平台自身那一档（app_id = 0）
 * 在里面没有行，选上去只会得到一个「暂无明细」的空活动。</p>
 */
export function AppMultiSelect(props: Common & { value?: number[]; onChange?: (next: number[]) => void }) {
  return <ManyControl spec={APP_SPEC} {...props} />;
}

/** 单个角色 */
export function RoleSelect(props: Common & { value?: number | null; onChange?: (next: number | undefined) => void }) {
  return <OneControl spec={ROLE_SPEC} {...props} />;
}

/** 多个角色，值是数字数组 */
export function RoleMultiSelect(props: Common & { value?: number[]; onChange?: (next: number[]) => void }) {
  return <ManyControl spec={ROLE_SPEC} {...props} />;
}

/** 多个角色 ID，值是逗号分隔字符串（{@code inheritRoleIds}、审批流命中条件） */
export function RoleCsvSelect(props: Common & { value?: string; onChange?: (next: string) => void }) {
  return <CsvControl spec={ROLE_SPEC} {...props} />;
}

/** 多个角色编码，值是逗号分隔字符串（跨租户联邦的 {@code allowedRoleCodes}） */
export function RoleCodeCsvSelect(props: Common & { value?: string; onChange?: (next: string) => void }) {
  return <CodeCsvControl spec={ROLE_SPEC} {...props} />;
}

/** 多个角色编码，值是字符串数组（告警规则的 {@code notifyRoleCodes}） */
export function RoleCodeTags(props: Common & { value?: string[]; onChange?: (next: string[]) => void }) {
  return <CodeTagsControl spec={ROLE_SPEC} {...props} />;
}

/** ID 与编码都收的角色多选（{@code mutuallyExclusive}、上游身份源的 {@code defaultRoles}） */
export function RoleIdOrCodeTags(props: Common & { value?: string[]; onChange?: (next: string[]) => void }) {
  return <IdOrCodeTagsControl spec={ROLE_SPEC} {...props} />;
}

/**
 * 单个租户。
 *
 * <p>{@code platform} 打开时追加「平台级共享（tenant_id = 0）」——签名密钥用它区分
 * 平台级与租户级；{@code federationOnly} 只列已开启跨租户联邦的租户，
 * 因为后端要求被访问方必须开启，给一个开不了的选项等于让管理员白填一次；
 * {@code exclude} 用来挡住「本端租户 = 对端租户」这种自己联邦自己的配置。</p>
 */
export function TenantSelect({
  platform = false,
  federationOnly = false,
  exclude,
  placeholder,
  ...props
}: Common & {
  value?: number | null;
  onChange?: (next: number | undefined) => void;
  platform?: boolean;
  federationOnly?: boolean;
  /** 单个租户 ID；当前值等于它时仍会以占位项显示出来，编辑旧数据不会被清空 */
  exclude?: number | null;
}) {
  const filter = useMemo(() => {
    if (!federationOnly && exclude == null) {
      return undefined;
    }
    return (tenant: TenantRef) =>
      (!federationOnly || FEDERATION_ENABLED(tenant)) && tenant.id !== exclude;
  }, [federationOnly, exclude]);

  return (
    <OneControl
      spec={TENANT_SPEC}
      extra={platform ? PLATFORM_TENANT_EXTRA : undefined}
      min={platform ? 0 : 1}
      filter={filter}
      placeholder={placeholder ?? (platform ? '留空 = 当前租户' : undefined)}
      {...props}
    />
  );
}

/** 单个用户组 */
export function GroupSelect(props: Common & { value?: number | null; onChange?: (next: number | undefined) => void }) {
  return <OneControl spec={GROUP_SPEC} {...props} />;
}

/**
 * 单个身份源。只列启用的：保存期本来就不允许指向一个已停用的源（组织解析会全部落空），
 * 把它列出来只是让人选上一个存不下来的值。
 */
export function IdSourceSelect(
  props: Common & { value?: number | null; onChange?: (next: number | undefined) => void },
) {
  return <OneControl spec={ID_SOURCE_SPEC} filter={ACTIVE_SOURCE} {...props} />;
}

/**
 * 单个签名密钥，只列 ACTIVE 的。
 *
 * <p>刻意不按算法过滤：XML-DSig 支持哪些算法是后端 {@code SamlIdpService} 说了算，
 * 前端另立一份词表只会与它漂移。算法名直接标在选项上，管理员自己看得见；
 * 选了不支持的，后端会指名拒绝，不是静默忽略。</p>
 */
export function SigningKeySelect(
  props: Common & { value?: number | null; onChange?: (next: number | undefined) => void },
) {
  return <OneControl spec={SIGNING_KEY_SPEC} filter={ACTIVE_KEY} {...props} />;
}

/** 单个 Webhook 订阅 */
export function WebhookSelect(
  props: Common & { value?: number | null; onChange?: (next: number | undefined) => void },
) {
  return <OneControl spec={WEBHOOK_SPEC} {...props} />;
}

/** 单个服务账号 */
export function ServiceAccountSelect(
  props: Common & { value?: number | null; onChange?: (next: number | undefined) => void },
) {
  return <OneControl spec={SERVICE_ACCOUNT_SPEC} {...props} />;
}

/** 单个 Agent 身份 */
export function AgentSelect(props: Common & { value?: number | null; onChange?: (next: number | undefined) => void }) {
  return <OneControl spec={AGENT_SPEC} {...props} />;
}

/** 单个 MFA 策略 */
export function MfaPolicySelect(
  props: Common & { value?: number | null; onChange?: (next: number | undefined) => void },
) {
  return <OneControl spec={MFA_POLICY_SPEC} {...props} />;
}

/**
 * 父委派选择器。值是 {@code delegationId}（字符串标识），<b>不是数字主键</b>——
 * {@code nxi_delegation.parent_delegation_id} 存的就是那个字符串，填数字主键后端匹配不上。
 */
export function DelegationSelect({
  value,
  onChange,
  placeholder,
  disabled,
  style,
}: Common & { value?: string; onChange?: (next: string | undefined) => void }) {
  const source = useOptionSource(DELEGATION_SPEC.load);
  const { items } = source;
  const options = useMemo(() => {
    const built: StringOption[] = items
      .filter((item) => item.delegationId)
      .map((item) => ({ value: item.delegationId as string, label: DELEGATION_SPEC.labelOf(item) }));
    if (value && !built.some((option) => option.value === value)) {
      return [unknownToken(value), ...built];
    }
    return built;
  }, [items, value]);

  if (source.denied) {
    return (
      <div>
        <Select
          mode="tags"
          style={style ?? { width: '100%' }}
          disabled={disabled}
          tokenSeparators={TOKEN_SEPARATORS}
          placeholder={placeholder ?? '输入父委派标识后回车'}
          value={value ? [value] : []}
          onChange={(next: string[]) => onChange?.(next.length === 0 ? undefined : next[next.length - 1].trim())}
        />
        <div style={{ marginTop: 4 }}>
          <Hint>{deniedHint(DELEGATION_SPEC.what, DELEGATION_SPEC.permission)}</Hint>
        </div>
      </div>
    );
  }

  return (
    <Select
      showSearch
      allowClear
      optionFilterProp="label"
      disabled={disabled}
      style={style ?? { width: '100%' }}
      placeholder={placeholder ?? '选择父委派'}
      value={value ?? undefined}
      onChange={(next: string | undefined) => onChange?.(next == null ? undefined : String(next))}
      notFoundContent={notFoundOf(source, DELEGATION_SPEC.empty, '无匹配项')}
      options={options}
    />
  );
}

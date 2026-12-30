import { del, get, post, type PageResult } from './client';

/**
 * 上游身份源（企业身份联邦 / 社会化登录）接口。
 *
 * 后端 com.nexusiam.sso.federation。列表与增删改走 CrudPage 的通用约定，
 * 这里只放 CrudPage 表达不了的三类调用：类型契约、连通性自检、以及登录页与
 * 个人中心用的匿名/自助端点。
 */

/** 后端 ProviderFieldSpec：config 里每个键的控件类型与是否凭据。 */
export interface ProviderFieldSpec {
  name: string;
  label?: string;
  /** text / password / textarea / select / switch / number */
  widget?: string;
  required?: boolean;
  /** 为 true 时落库加密、出参只回显 ****** */
  secret?: boolean;
  placeholder?: string;
  help?: string;
  defaultValue?: string;
  options?: string[] | null;
}

/** 后端 ProviderCatalogVO：一种上游类型的完整配置契约。 */
export interface ProviderCatalog {
  type: string;
  label?: string;
  description?: string;
  /** STANDARD / ENTERPRISE / SOCIAL */
  group?: string;
  available?: boolean;
  unavailableReason?: string | null;
  fields?: ProviderFieldSpec[] | null;
  defaultScope?: string | null;
  supportsPkce?: boolean;
  authorizeEndpointSample?: string | null;
  redirectUriTemplate?: string | null;
  defaultButtonText?: string | null;
}

/** 后端 UpstreamIdpVO：config 是脱敏副本，secretFields 列出已配置了值的凭据键。 */
export interface UpstreamIdp {
  id: number;
  tenantId?: number;
  code?: string;
  name?: string;
  type?: string;
  typeLabel?: string;
  logo?: string | null;
  icon?: string | null;
  config?: Record<string, unknown> | null;
  secretFields?: string[] | null;
  secretConfigured?: boolean;
  attributeMapping?: Record<string, string> | null;
  accountLinkPolicy?: string;
  autoProvision?: boolean;
  /** 可信邮箱域名白名单，仅 AUTO_BY_EMAIL 下生效；以 . 开头表示含子域 */
  trustedEmailDomains?: string[] | null;
  targetOrgId?: number | null;
  /**
   * 组织落地模式：OFF 不落地（存量默认）/ FIRST_ONLY 仅首次建号时挂 /
   * FOLLOW 每次登录对齐 / PRIMARY_ONLY 只改主组织。
   */
  orgLandingMode?: string;
  /** 部门标识按哪个身份源的 external_id 反查本地组织 */
  orgSourceId?: number | null;
  /** 上游返回体里部门标识的 claim 点路径（数组与逗号分隔串都认）；解不出时回落到 targetOrgId，这不是一个开关 */
  orgClaimPath?: string | null;
  defaultRoles?: string[] | null;
  jitEnabled?: boolean;
  showOnLoginPage?: boolean;
  sortNo?: number | null;
  buttonText?: string | null;
  buttonColor?: string | null;
  status?: string;
  lastUsedAt?: string | null;
  createdAt?: string;
  updatedAt?: string;
  createdBy?: string;
  /** 需要登记到上游应用里的回调地址 */
  redirectUri?: string;
  authorizeUrl?: string;
  /**
   * 本平台的 SP entityID，仅 type=SAML 时有值。
   * 它是断言 Audience 里逐字比对的串，必须原样填进上游 IdP。
   */
  spEntityId?: string | null;
  /**
   * SP 元数据的绝对地址（已带 ?tenant=），仅 type=SAML 时有值。
   * 上游是服务端拉取，不带登录态，少了 tenant 参数第二个租户会拉到默认租户的内容。
   */
  spMetadataUrl?: string | null;
  linkCount?: number | null;
}

/** 后端 UpstreamTestResultVO：连不上不是异常，success=false + 结构化原因。 */
export interface UpstreamTestResult {
  success: boolean;
  latencyMs?: number;
  endpoint?: string | null;
  upstreamStatus?: number | null;
  upstreamMessage?: string | null;
  message?: string;
  steps?: UpstreamTestStep[] | null;
  detail?: Record<string, unknown> | null;
  checkedAt?: string;
}

export interface UpstreamTestStep {
  name?: string;
  success: boolean;
  latencyMs?: number;
  endpoint?: string | null;
  status?: number | null;
  message?: string | null;
}

/** 后端 UserLinkVO。 */
export interface UserLink {
  id: number;
  tenantId?: number;
  userId?: number;
  username?: string;
  userDisplayName?: string;
  providerType?: string;
  providerId?: number | null;
  providerCode?: string | null;
  providerName?: string | null;
  openId?: string | null;
  unionId?: string | null;
  displayName?: string | null;
  email?: string | null;
  avatar?: string | null;
  rawProfile?: string | null;
  /** AUTO / MANUAL / ADMIN */
  bindMode?: string;
  /** ACTIVE / DISABLED */
  status?: string;
  lastLoginAt?: string | null;
  createdAt?: string;
  updatedAt?: string;
  /** 解绑安全校验：该用户是否还有其它可用登录方式 */
  unbindable?: boolean;
  unbindBlockReason?: string | null;
}

/** 后端 PublicProviderVO：登录页按钮只需要这几个展示字段。 */
export interface PublicProvider {
  code: string;
  name?: string;
  type?: string;
  logo?: string | null;
  icon?: string | null;
  buttonText?: string | null;
  buttonColor?: string | null;
  sortNo?: number | null;
  /** 站内相对路径，可能已经带了 ?tenant= */
  authorizeUrl?: string;
}

export interface UpstreamIdpQuery {
  pageNum?: number;
  pageSize?: number;
  keyword?: string;
  type?: string;
  status?: string;
  accountLinkPolicy?: string;
  /** 后端是 Integer 0/1 */
  showOnLoginPage?: number;
}

export interface UserLinkQuery {
  pageNum?: number;
  pageSize?: number;
  keyword?: string;
  userId?: number;
  idpId?: number;
  providerType?: string;
  externalId?: string;
  status?: string;
}

export const upstreamApi = {
  /**
   * 上游类型契约。silent：唯一的调用方（上游身份提供方页）会把失败原因连同重试按钮
   * 常驻在页面上 —— 契约读不到时类型下拉与字段契约全是空的，一句转瞬即逝的提示不够。
   */
  catalogs: () => get<ProviderCatalog[]>('/api/v1/upstream-idps/catalogs', undefined, { silent: true }),

  page: (query: UpstreamIdpQuery) => get<PageResult<UpstreamIdp>>('/api/v1/upstream-idps', query),

  /** 真实访问一次上游端点，超时按外部网络放宽 */
  test: (id: number) =>
    post<UpstreamTestResult>(`/api/v1/upstream-idps/${id}/test`, {}, { timeout: 120_000 }),

  linkPage: (query: UserLinkQuery) => get<PageResult<UserLink>>('/api/v1/user-links', query),

  /**
   * 管理员强制解绑。
   *
   * force=true 会绕过「这是用户唯一登录方式」的保护，解完人就再也登不进来，
   * 所以调用方必须先走 ConfirmAction 并把理由说清楚。
   */
  unlink: (id: number, force: boolean) => del<void>(`/api/v1/user-links/${id}`, { force }),

  /** 自助端点：只看自己的关联，后端不接受 force */
  myLinks: () => get<UserLink[]>('/api/v1/user-links/mine', undefined, { silent: true }),

  unlinkMine: (id: number) => del<void>(`/api/v1/user-links/mine/${id}`),

  /**
   * 登录页可用上游。
   *
   * 静默调用：这个接口匿名可达，失败时登录页只是少一排按钮，
   * 不该在用户输入口令的地方弹错误提示，更不该被 401 拦截器送去刷新页面。
   */
  publicProviders: (tenant?: string) =>
    get<PublicProvider[]>('/sso/upstream/providers', tenant ? { tenant } : undefined, { silent: true }),
};

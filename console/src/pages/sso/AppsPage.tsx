import { useCallback, useEffect, useLayoutEffect, useMemo, useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import {
  Alert,
  Button,
  Col,
  Drawer,
  Form,
  Input,
  InputNumber,
  Modal,
  Row,
  Select,
  Space,
  Switch,
  Tag,
  Typography,
  type TableColumnsType,
} from 'antd';
import { del, get, patch, post, put, reasonOf, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { TenantSelect } from '@/components/EntitySelects';
import { PageContainer } from '@/components/PageContainer';
import { ConfirmAction, Hint, JsonBlock, KeyValue, SectionPanel, StatusTag, Toolbar } from '@/components/ui';
import { useEditorForm } from '@/hooks/useEditorForm';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';
import { jsonRule } from '@/utils/json';
import { AppUsageDrawer, type AppUsageTarget } from '@/pages/sso/AppUsageDrawer';
import { AppOnboardingDrawer, type AppOnboardingTarget } from '@/pages/sso/AppOnboardingDrawer';

/** com.nexusiam.app.vo.AppListVO */
interface AppRow {
  id: number;
  tenantId?: number;
  code?: string;
  name?: string;
  protocol?: string;
  status?: string;
  logo?: string;
  homeUrl?: string;
  category?: string;
  sortNo?: number | null;
  visibleInPortal?: boolean;
  clientId?: string;
  authorizationMode?: string;
  ssoInitiation?: string;
  updatedAt?: string;
}

/** com.nexusiam.app.vo.AppDetailVO */
interface AppDetail extends AppRow {
  description?: string;
  samlSpId?: number | null;
  casServiceId?: number | null;
  mfaPolicyId?: number | null;
  provisioningEnabled?: boolean;
  provisioningConfig?: Record<string, unknown> | null;
  config?: Record<string, unknown> | null;
  redirectUris?: string[] | null;
  postLogoutRedirectUris?: string[] | null;
  secretFingerprint?: string | null;
  secretUpdatedAt?: string | null;
  previousSecretFingerprint?: string | null;
  previousSecretExpireAt?: string | null;
  /** 仅创建 / 轮换密钥的那一次响应里有值，之后任何接口都不再返回 */
  clientSecret?: string | null;
  createdAt?: string;
  createdBy?: string;
  updatedBy?: string;
}

interface AppSecret {
  appId?: number;
  code?: string;
  clientId?: string;
  clientSecret?: string;
  secretFingerprint?: string;
  previousSecretFingerprint?: string;
  previousSecretExpireAt?: string;
  rotatedAt?: string;
}

interface OptionRow {
  id: number;
  name?: string;
  entityId?: string;
  serviceUrlPattern?: string;
}

/** com.nexusiam.mfa.impl.vo.MfaPolicyVO；只取应用表单绑定下拉要用的几个字段 */
interface MfaPolicyOption {
  id: number;
  name?: string;
  mode?: string;
  status?: string;
  /**
   * 平台级策略（tenant_id=0）。/all 现在<b>会</b>返回它——过去只返回本租户的行，
   * 于是种子下发的三条平台策略在这个下拉里根本不存在，「给应用绑平台默认策略」这件事做不到，
   * 表现出来就是负责人说的「在应用配置平台默认策略时似乎没有生效」。
   */
  platform?: boolean;
}

/** MFA 策略下拉的一项。value 为 null 表示「不绑定」，toPayload 会把它提交成 null，真的清掉库里的绑定 */
type MfaPolicyChoice = { label: string; value: number | null; title?: string };

interface AppQueryState {
  keyword?: string;
  protocol?: string;
  status?: string;
  category?: string;
  authorizationMode?: string;
  /** 平台管理员专用：留空 = 当前租户，0 = 平台级（目录同步准入之一，另一条是为应用按数据集授 directory:<数据集>:read） */
  tenantId?: number;
}

/** com.nexusiam.app.support.AppProtocol */
const PROTOCOL_OPTIONS = [
  { label: 'OIDC / OAuth 2.0', value: 'OIDC' },
  { label: 'SAML 2.0', value: 'SAML2' },
  { label: 'CAS 2.0 / 3.0', value: 'CAS' },
  { label: 'JWT 直发（用会话换令牌）', value: 'JWT' },
  { label: '反向代理（Header 注入）', value: 'PROXY' },
  { label: 'Forward Auth（子请求鉴权）', value: 'FORWARD_AUTH' },
  { label: 'OAuth2 反向代理', value: 'OAUTH2_PROXY' },
  { label: 'API（纯凭据，无浏览器 SSO）', value: 'API' },
];

const PROTOCOL_LABEL = Object.fromEntries(PROTOCOL_OPTIONS.map((item) => [item.value, item.label]));

/** AppService.AUTHORIZATION_MODES */
const AUTHORIZATION_MODE_OPTIONS = [
  { label: '显式授权（需 app-grant 记录）', value: 'EXPLICIT' },
  { label: '策略裁决（走 authz 策略引擎）', value: 'POLICY' },
  { label: '全员可访问', value: 'ALL' },
];

/** AppService.SSO_INITIATIONS */
const SSO_INITIATION_OPTIONS = [
  { label: '仅应用发起（SP-Initiated）', value: 'SP' },
  { label: '仅门户发起（IdP-Initiated）', value: 'IDP' },
  { label: '两者皆可', value: 'BOTH' },
];

/**
 * AppService.CFG_SUB_SOURCE / OidcSubjectResolver.SOURCES。
 *
 * 与上面两个枚举同一形态：前端硬编码选项、后端 normalizeEnum 校验，不建词表端点。
 * 既有两个同形态的枚举都没有端点，为它单开一个就是在三处不一致里多出第四种做法。
 */
const SUB_SOURCE_OPTIONS = [
  { label: '数据库主键（默认，与 SAML / CAS 断言一致）', value: 'ID' },
  { label: '用户 UUID（推荐对外）', value: 'UUID' },
  { label: '邮箱地址', value: 'EMAIL' },
];

/** 后端 SamlIdpService.requireIdpInitiatable：三个条件缺一个就不给入口，而不是提供一个点击后报错的链接 */
const IDP_INITIATED_MODES = new Set(['IDP', 'BOTH']);

/** SamlIdpController: GET /saml2/sso/initiate/{appCode}，与前端同源，相对路径在 dev 代理与生产都成立 */
function idpInitiateHref(record: AppRow): string | null {
  const code = record.code?.trim();
  if (!code) {
    return null;
  }
  if (String(record.protocol ?? '') !== 'SAML2') {
    return null;
  }
  if (String(record.status ?? '') !== 'ACTIVE') {
    return null;
  }
  if (!IDP_INITIATED_MODES.has(String(record.ssoInitiation ?? ''))) {
    return null;
  }
  return `/saml2/sso/initiate/${encodeURIComponent(code)}`;
}

/** AppService.STATUS_TRANSITIONS：ARCHIVED 是终态，不能再改回去 */
const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
  { label: '已归档', value: 'ARCHIVED' },
];

const APP_STATUS_MAP = {
  ACTIVE: { text: '启用', color: 'success' },
  DISABLED: { text: '停用' },
  ARCHIVED: { text: '已归档', color: 'warning' },
};

/**
 * 这几个协议会签发 client_id / client_secret，AppProtocol.requiresClientCredential()。
 * 同一个集合也是「注册客户端」的判据：OidcClientRegistrar.sync 只在该方法为真时
 * 按协议参数构造注册客户端，其余协议存进去的授权类型 / scope / 追加声明没有任何代码会读。
 */
const CREDENTIAL_PROTOCOLS = new Set(['OIDC', 'OAUTH2_PROXY', 'API']);

/**
 * AppProtocol.issuesDirectTokens()：会真的签发令牌、并且读 {@code jwtTtlSeconds} 的协议。
 *
 * <p>目前只有 JWT 一个。它刻意<b>不进</b> {@link CREDENTIAL_PROTOCOLS}：该组的含义是
 * 「向授权服务器注册了客户端」，而 JWT 协议不注册客户端，授权类型、scope、追加声明对它
 * 均不适用，显示这些项会让管理员误认为修改有效。它读取的是另一个键：
 * {@code jwtTtlSeconds}（AppService.CFG_JWT_TTL_SECONDS）。</p>
 *
 * <p>端点 {@code POST /api/v1/apps/{code}/jwt} 用当前会话换取令牌，因此该面板还需给出
 * 接入方必需的三项信息：调用地址、验签公钥的位置、以及「该令牌不是 access_token」。</p>
 */
const DIRECT_TOKEN_PROTOCOLS = new Set(['JWT']);

/**
 * 会读「后端／前端通道登出端点」这两个地址的协议。
 *
 * <p>SAML2 与 CAS 刻意不在里面：{@code SingleLogoutService.buildTarget} 对这两个协议分别读
 * {@code nxi_saml_sp.slo_url} 与 {@code nxi_cas_service.logout_url}，使用的是各自的服务方登记记录，
 * 写在应用上的地址一个字节都不会被看到。给这两个协议渲染输入框，就是给管理员一个填了必然无效的字段。</p>
 *
 * <p>其余六个协议都会读：前三个（OIDC / OAUTH2_PROXY / API）由 {@code OidcClientRegistrar} 写进
 * {@code oauth2_registered_client.client_settings}，后三个（JWT / PROXY / FORWARD_AUTH）没有注册客户端，
 * {@code SingleLogoutService} 直接从 {@code nxi_app.jwt_config} 里按同名键读。</p>
 */
const LOGOUT_ENDPOINT_PROTOCOLS = new Set(['OIDC', 'JWT', 'PROXY', 'FORWARD_AUTH', 'OAUTH2_PROXY', 'API']);

/**
 * jwt_config 里真正有读者的键，逐个核对过后端：
 * OidcClientRegistrar 的 CFG_* 常量（授权类型、范围、认证方式、四个有效期、两个开关、两组追加声明）、
 * AppService.CFG_REDIRECT_URIS / CFG_POST_LOGOUT_URIS（回调白名单有各自的输入框，不在协议参数里渲染）、
 * AppService.CFG_BACKCHANNEL_LOGOUT_URI / CFG_FRONTCHANNEL_LOGOUT_URI（两个登出端点同上，也各有输入框，
 * 读者是 SingleLogoutService 与 OidcClientRegistrar.clientSettings）、
 * AppService.CFG_SUB_SOURCE（sub 来源，同样有自己的下拉框；由 clientSettings 镜像进
 * oauth2_registered_client.client_settings，签发期 OidcSubjectResolver.sourceOf 从那里读，一次库都不查），
 * AppService.CFG_JWT_TTL_SECONDS（JWT 直发令牌有效期，读者是 JwtDirectTokenService）、
 * AppService.CFG_RATE_LIMIT_RPM（本应用协议端点的每分钟上限，读者是 AppRateLimitFilter），
 * 以及 AppService.CREDENTIAL_KEY —— 密钥材料存在同一个 JSON 里，读接口已经剔除，
 * 列在这里只是防止它万一出现在返回里时被当成「不生效的键」摆给管理员看。
 * 不在该清单内的键一律没有读取方，只按只读列出并原样写回。
 */
const READ_CONFIG_KEYS = new Set([
  'grantTypes',
  'scopes',
  'clientAuthenticationMethods',
  'accessTokenTtlSeconds',
  'refreshTokenTtlSeconds',
  'authorizationCodeTtlSeconds',
  'deviceCodeTtlSeconds',
  'requireProofKey',
  'requireAuthorizationConsent',
  'idTokenExtraClaims',
  'accessTokenExtraClaims',
  'redirectUris',
  'postLogoutRedirectUris',
  'backchannelLogoutUri',
  'frontchannelLogoutUri',
  'subSource',
  'jwtTtlSeconds',
  'rateLimitRpm',
  '_credential',
]);

/**
 * jwt-bearer（RFC 7523）的规范值，<b>不作为可选项提供</b>。
 * SAS 1.3.3 的 {@code OAuth2TokenEndpointConfigurer} 仅为 authorization_code / refresh_token /
 * client_credentials / device_code / token-exchange 注册转换器与 AuthenticationProvider，
 * 不含 jwt-bearer，登记该类型的客户端将始终收到 {@code unsupported_grant_type}。
 *
 * <p>保留该常量用于识别历史配置：已保存的应用可能仍含此项，回填时须归一为同一字面量，
 * 并标记为不支持以便管理员就地移除。</p>
 */
const JWT_BEARER_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:jwt-bearer';

/**
 * 后端认得的授权类型写法 → 落到 oauth2_registered_client 里的规范值。
 *
 * <p>OidcClientRegistrar 按 trim().toLowerCase() 查表，几种拼法都收，
 * 但注册客户端里存的是 AuthorizationGrantType.getValue()。下拉框只提供规范值，
 * 历史配置里的别名在回填时归一，否则同一个应用会在两次保存之间来回改写 grantTypes。
 * 刻意不收录 password：SAS 1.0 起就没有它的 AuthenticationProvider，登记进去也换不到令牌。</p>
 */
const GRANT_TYPE_CANONICAL: Record<string, string> = {
  authorization_code: 'authorization_code',
  refresh_token: 'refresh_token',
  client_credentials: 'client_credentials',
  device_code: 'urn:ietf:params:oauth:grant-type:device_code',
  'urn:ietf:params:oauth:grant-type:device_code': 'urn:ietf:params:oauth:grant-type:device_code',
  jwt_bearer: JWT_BEARER_GRANT_TYPE,
  'jwt-bearer': JWT_BEARER_GRANT_TYPE,
  [JWT_BEARER_GRANT_TYPE]: JWT_BEARER_GRANT_TYPE,
  token_exchange: 'urn:ietf:params:oauth:grant-type:token-exchange',
  'token-exchange': 'urn:ietf:params:oauth:grant-type:token-exchange',
  'urn:ietf:params:oauth:grant-type:token-exchange': 'urn:ietf:params:oauth:grant-type:token-exchange',
};

const GRANT_TYPE_OPTIONS = [
  { label: '授权码 authorization_code', value: 'authorization_code' },
  { label: '刷新令牌 refresh_token', value: 'refresh_token' },
  { label: '客户端凭据 client_credentials', value: 'client_credentials' },
  { label: '设备码 device_code', value: 'urn:ietf:params:oauth:grant-type:device_code' },
  { label: '令牌交换 token-exchange（RFC 8693）', value: 'urn:ietf:params:oauth:grant-type:token-exchange' },
];

/**
 * 客户端认证方式。none 表示公共客户端（SPA / 移动端 / CLI），没有密钥，
 * 令牌端点靠 PKCE 的 code_verifier 证明身份。选择 none 后后端会强制开启 PKCE
 * 并拒绝 client_credentials 授权类型。
 */
const CLIENT_AUTH_METHOD_OPTIONS = [
  { label: 'client_secret_basic（HTTP Basic 请求头）', value: 'client_secret_basic' },
  { label: 'client_secret_post（表单参数）', value: 'client_secret_post' },
  { label: 'none（公共客户端，无密钥，强制 PKCE）', value: 'none' },
];

/**
 * 常用 scope。scope 本身是自由字符串，所以选择框用 tags 模式，
 * 这里只把平台认得语义的那几个列出来：tokenCustomizer 与 /userinfo 按 profile / email / phone
 * 三个 scope 放行对应的标准声明族，permissions 放行 access_token 上的权限码清单，
 * 同意页文案表另有 openid 与 offline_access。
 * address 刻意不列：平台没有任何一列能填进 address 声明，选它只是让管理员以为放行了住址。
 */
const SCOPE_OPTIONS = [
  { label: 'openid', value: 'openid', title: '签发 id_token 的前提；OIDC 与 OAuth2 反向代理协议由后端无条件补上' },
  { label: 'profile', value: 'profile', title: '放行 name、nickname、picture、locale、gender、birthdate、zoneinfo 这一族标准声明' },
  { label: 'email', value: 'email', title: '放行 email、email_verified' },
  { label: 'phone', value: 'phone', title: '放行 phone_number、phone_number_verified' },
  {
    label: 'permissions',
    value: 'permissions',
    title:
      '放行 access_token 上的 permissions 声明：本应用命名空间下的权限码清单。'
      + '光登记这个 scope 还不够，还得在下面的「access_token 追加声明」里把 permissions 选上，两道都过才会下发',
  },
  { label: 'offline_access', value: 'offline_access', title: '长期刷新令牌；授权类型含 refresh_token 时由后端自动补上' },
];

/** RFC 6749 允许的 scope 字符集，与 OidcClientRegistrar.SCOPE_PATTERN 逐字对应 */
const SCOPE_PATTERN = /^[\u0021\u0023-\u005B\u005D-\u007E]+$/;

/** 授权范围留空时后端补的这四个，与 OidcClientRegistrar.DEFAULT_SCOPES 逐字对应 */
const DEFAULT_SCOPES = ['openid', 'profile', 'email', 'phone'];

interface TtlField {
  name: 'accessTokenTtlSeconds' | 'refreshTokenTtlSeconds' | 'authorizationCodeTtlSeconds' | 'deviceCodeTtlSeconds';
  label: string;
  min: number;
  max: number;
  /** 留空时后端采用的默认值，直接当 placeholder 显示 */
  fallback: number;
  /** 该值的适用条件；不说明即留下一个填写后不生效的配置项 */
  applies: string;
}

/** 取值范围逐项取自 OidcClientRegistrar 的 MIN/MAX 常量，超出会在保存时被后端拒绝 */
const TTL_FIELDS: TtlField[] = [
  {
    name: 'accessTokenTtlSeconds',
    label: '访问令牌有效期',
    min: 60,
    max: 86_400,
    fallback: 3_600,
    applies: '每次签发 access_token 都按这个值算到期时间。',
  },
  {
    name: 'refreshTokenTtlSeconds',
    label: '刷新令牌有效期',
    min: 600,
    max: 7_776_000,
    fallback: 604_800,
    applies: '授权类型里没有 refresh_token 就不会签发刷新令牌，这个值也就用不上。',
  },
  {
    name: 'authorizationCodeTtlSeconds',
    label: '授权码有效期',
    min: 30,
    max: 600,
    fallback: 300,
    applies: '授权码是一次性凭据，RFC 6749 要求它尽量短命，所以上限压到 10 分钟。',
  },
  {
    name: 'deviceCodeTtlSeconds',
    label: '设备码有效期',
    min: 60,
    max: 3_600,
    fallback: 600,
    applies: '仅授权类型含设备码时适用，需覆盖用户移动到另一台设备输入码的时间。',
  },
];

/**
 * JWT 直发有效期的默认值与取值范围，逐项取自 AppService 的 JWT_TTL_* 常量。
 *
 * <p>不并入 {@link TTL_FIELDS}：那四个键由 OidcClientRegistrar 写入注册客户端，
 * 而 JWT 协议没有注册客户端，两批键的读取方不同；合并会使「访问令牌有效期」
 * 在 JWT 应用上看起来控制直发令牌。</p>
 */
const JWT_TTL_DEFAULT_SECONDS = 3_600;
const JWT_TTL_MIN_SECONDS = 60;
const JWT_TTL_MAX_SECONDS = 86_400;

/** AppService.RATE_LIMIT_RPM_MAX。0 不是「每分钟 0 次」而是「不限」，所以输入框的下限是 0 */
const RATE_LIMIT_RPM_MAX = 1_000_000;

/** 一条说明加一个去处：link 与 to 要么都有、要么都没有 */
interface ProtocolConfigNote {
  text: string;
  link?: string;
  to?: string;
}

/**
 * 不读协议参数的协议各自的说明与去处。
 *
 * <p>给这几个协议摆一个 JSON 框会让管理员照着 OIDC 的键名填写，
 * 保存不报错但没有任何效果 —— OidcClientRegistrar.sync 只在 AppProtocol.requiresClientCredential()
 * 为真时按协议参数构造注册客户端，TokenClaimService 又只识别注册客户端上的 nexusiam.app_id 归属标记，
 * 于是 SAML2 / CAS / PROXY / FORWARD_AUTH 存进去的那批键一个读者都没有。</p>
 *
 * <p><b>JWT 不在这张表里了</b>：它现在真的会签发令牌（{@code POST /api/v1/apps/{code}/jwt}），
 * 表单里有一整块自己的面板。把它留在这里会让管理员看到「该协议不读取协议参数」，
 * 而实际上有效期与 sub 来源都在生效。</p>
 */
const PROTOCOL_CONFIG_NOTE: Record<string, ProtocolConfigNote> = {
  SAML2: {
    text: 'SAML 2.0 不使用协议参数：断言的收件人、签名与属性释放都取自关联的 SP 注册项。',
    link: 'SAML 服务提供方',
    to: '/sso/saml-sps',
  },
  CAS: {
    text: 'CAS 不使用协议参数：service 校验规则与属性释放都取自关联的 CAS 服务注册项。',
    link: 'CAS 服务',
    to: '/sso/cas-services',
  },
  PROXY: {
    text: '反向代理不使用协议参数：header 注入与放行条件都配在代理路由上。',
    link: '反向代理路由',
    to: '/sso/proxy-routes',
  },
  FORWARD_AUTH: {
    text: 'Forward Auth 不使用协议参数：子请求鉴权的放行条件与 header 注入都配在代理路由上。',
    link: '反向代理路由',
    to: '/sso/proxy-routes',
  },
};

/**
 * 通配写法存得下、匹配不上：唯一会按 *.example.com 展开的 AppService.validateRedirectUri
 * 没有任何调用方，注册客户端那边 concreteUris 又在写入前把通配项剔掉。
 * 所以 tooltip 里不能写成「支持通配」，那等于承诺一条不存在的链路。
 */
const REDIRECT_URI_TOOLTIP =
  '每行一个。必须是 http/https 绝对地址且不含 fragment；非本机地址必须使用 https（反向代理与 Forward Auth 协议例外）。*.example.com 形式的通配写法能存下来，但没有任何链路按通配匹配';

/** OIDC 家族还多一层：授权服务器只收具体地址，通配项在写入前就被剔掉 */
const REDIRECT_URI_WILDCARD_NOTE =
  '允许localhost回环地址';

/** com.nexusiam.app.vo.OidcClaimCatalogVO.Claim */
interface OidcClaim {
  /** JWT 里的声明名，也就是写进 jwt_config 的字面量 */
  claim: string;
  label: string;
  /** 值从哪一列 / 哪个主体属性来，让管理员看清自己正在放行什么 */
  source: string;
  /** 非空表示必须授予该 scope 才下发 */
  scope: string | null;
  standard: boolean;
  /** 非空表示只能配在这一种令牌的追加声明里，配在另一种上保存会被后端拒绝 */
  tokenType: string | null;
}

/** 与后端 OidcClaimCatalog.TOKEN_TYPE_ID_TOKEN / TOKEN_TYPE_ACCESS_TOKEN 逐字对应 */
const TOKEN_TYPE_LABELS: Record<string, string> = {
  id_token: 'id_token 追加声明',
  access_token: 'access_token 追加声明',
};

function tokenTypeLabel(tokenType: string | null): string {
  if (tokenType == null) {
    return '两种令牌的追加声明';
  }
  return TOKEN_TYPE_LABELS[tokenType] ?? `${tokenType} 追加声明`;
}

/** 与 OidcClaimOption.appliesTo 同一套判定：tokenType 为空表示两种令牌都可配 */
function appliesTo(claim: OidcClaim, tokenType: string): boolean {
  return claim.tokenType == null || claim.tokenType === tokenType;
}

/** com.nexusiam.app.vo.OidcClaimCatalogVO.ClaimGroup */
interface OidcClaimGroup {
  group: string;
  claims: OidcClaim[];
}

/** com.nexusiam.app.vo.OidcClaimCatalogVO */
interface OidcClaimCatalog {
  /** 由签发器决定、不能按应用增删，只读渲染；其中受 scope 约束的那几个条件写在 scope 上 */
  defaultClaims: OidcClaim[];
  /** 可以追加的声明，分组顺序由后端决定，不重排 */
  selectable: OidcClaimGroup[];
}

interface AppFormValues {
  code: string;
  name: string;
  /** 归属租户：只在创建时提交。留空 = 当前租户，0 = 平台级（目录同步准入之一） */
  tenantId?: number | null;
  description?: string;
  protocol: string;
  logo?: string;
  homeUrl?: string;
  category?: string;
  sortNo?: number | null;
  visibleInPortal?: boolean;
  clientId?: string;
  samlSpId?: number | null;
  casServiceId?: number | null;
  authorizationMode?: string;
  ssoInitiation?: string;
  mfaPolicyId?: number | null;
  provisioningEnabled?: boolean;
  /** 以下逐个对应 jwt_config 里有读者的键；留空即表示「不写这个键，用后端默认值」 */
  grantTypes?: string[];
  scopes?: string[];
  clientAuthenticationMethods?: string[];
  accessTokenTtlSeconds?: number | null;
  refreshTokenTtlSeconds?: number | null;
  authorizationCodeTtlSeconds?: number | null;
  deviceCodeTtlSeconds?: number | null;
  /**
   * JWT 直发令牌有效期。只对 {@link DIRECT_TOKEN_PROTOCOLS} 生效，不在 {@link TTL_FIELDS} 里 ——
   * 那一组的四个键都由 OidcClientRegistrar 写进注册客户端，而这个应用根本没有注册客户端。
   */
  jwtTtlSeconds?: number | null;
  /**
   * 本应用协议端点的每分钟请求上限。只对 {@link CREDENTIAL_PROTOCOLS} 生效 ——
   * AppRateLimitFilter 挂在授权服务器过滤链上，拦的是令牌 / 内省 / 吊销 / 授权 / 设备码，
   * 而这些端点只识别注册客户端的 client_id。
   *
   * <p>走请求体同名字段而不是 config：留空提交 0（= 不限），与两个登出端点同一套两态语义。</p>
   */
  rateLimitRpm?: number | null;
  requireProofKey?: boolean;
  requireAuthorizationConsent?: boolean;
  idTokenExtraClaims?: string[];
  accessTokenExtraClaims?: string[];
  provisioningConfigText?: string;
  redirectUrisText?: string;
  postLogoutRedirectUrisText?: string;
  /** 两个登出端点走请求体同名字段（不进 config），留空即「清掉」，后端不会当成「保留原值」 */
  backchannelLogoutUri?: string;
  frontchannelLogoutUri?: string;
  /** 同上一个走请求体同名字段。留空即不写这个键，后端按默认的 ID 档处理 */
  subSource?: string;
}

function timeCell(value: unknown): ReactNode {
  if (value == null || value === '') {
    return <span className="nx-faint">-</span>;
  }
  return (
    <span style={{ whiteSpace: 'nowrap', fontVariantNumeric: 'tabular-nums' }}>{formatTime(String(value))}</span>
  );
}

function linesOf(text?: string): string[] {
  if (!text) {
    return [];
  }
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== '');
}

function textOf(list?: string[] | null): string {
  return (list ?? []).join('\n');
}

function jsonOf(value: unknown): string {
  if (value == null) {
    return '';
  }
  if (typeof value === 'string') {
    return value;
  }
  if (typeof value === 'object' && Object.keys(value as object).length === 0) {
    return '';
  }
  return JSON.stringify(value, null, 2);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** 与 OidcClientRegistrar.stringList 一致：只收字符串、逐项 trim、丢掉空白项 */
function readStringList(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value
    .filter((item): item is string => typeof item === 'string')
    .map((item) => item.trim())
    .filter((item) => item !== '');
}

/**
 * 与 OidcClientRegistrar.secondsOf 一致：数字与数字字符串均接受，其余形状按「未配置」处理。
 * 后端取得 Number 时执行 intValue()（截断小数），因此这里也截断：
 * 表单显示的值必须即保存后生效的值，相差一位小数即导致界面与令牌不一致。
 */
function readSeconds(value: unknown): number | undefined {
  const parsed =
    typeof value === 'number'
      ? value
      : typeof value === 'string' && value.trim() !== ''
        ? Number(value.trim())
        : Number.NaN;
  return Number.isFinite(parsed) ? Math.trunc(parsed) : undefined;
}

/** 与 OidcClientRegistrar.boolOf 一致：Boolean.parseBoolean 只把 "true"（不分大小写）当真 */
function readBoolean(value: unknown, fallback: boolean): boolean {
  if (typeof value === 'boolean') {
    return value;
  }
  if (typeof value === 'string' && value.trim() !== '') {
    return value.trim().toLowerCase() === 'true';
  }
  return fallback;
}

/** config 里的单值字符串键；不是字符串就当没配过，绝不让 undefined 混进受控输入框 */
function readText(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

/**
 * 登出端点地址的就地校验，镜像后端 {@code AppService.validateLogoutEndpointUri}。
 *
 * <p>后端本身会拒绝，这里提前拦截的原因是：通配规则的报错文案很长，
 * 而管理员往往在修改名称或回调地址之后才点保存，收到 400 后需回溯定位是哪个输入框引起。</p>
 *
 * <p>比回调白名单严格之处是<b>不接受通配</b>：回调地址由授权服务器做精确匹配，
 * 通配项最多导致匹配失败；登出端点是平台主动向外发送请求的目标（后端通道会 POST 一张签名的
 * 登出令牌，前端通道会让用户的浏览器携带会话访问），地址允许通配即等于允许把凭据
 * 投递到该后缀下的任意主机。</p>
 */
function validateLogoutEndpoint(value: unknown): Promise<void> {
  const uri = readText(value);
  if (uri === '') {
    return Promise.resolve();
  }
  if (uri.includes('*')) {
    return Promise.reject(new Error('不接受通配地址：平台会向该地址实际发送登出通知'));
  }
  if (uri.includes('#')) {
    return Promise.reject(new Error('不允许包含 fragment'));
  }
  if (!/^https?:\/\/[^\s/?#]/i.test(uri)) {
    return Promise.reject(new Error('必须是 http:// 或 https:// 开头的绝对地址'));
  }
  return Promise.resolve();
}

/** 留空时后端按协议取的默认授权类型，OidcClientRegistrar.resolveGrantTypes */
function defaultGrantTypesOf(protocol: string): string[] {
  // API 是机器对机器调用，没有用户参与，授权码模式对它没有意义
  return protocol === 'API' ? ['client_credentials'] : ['authorization_code', 'refresh_token'];
}

/** 本次保存真正会生效的授权类型：表单留空时即为后端的协议默认值 */
function effectiveGrantTypes(protocol: string, value?: string[] | null): string[] {
  const selected = readStringList(value);
  return selected.length === 0 ? defaultGrantTypesOf(protocol) : selected;
}

/** 归一到规范写法；词表外的值原样留着，让管理员在框里看得见、删得掉 */
function canonicalGrantTypes(list: string[]): string[] {
  return list.map((item) => GRANT_TYPE_CANONICAL[item.toLowerCase()] ?? item);
}

/**
 * 写一个字符串数组键。空数组删键而不是提交 []：后端把「键不存在」与「空数组」都当成没配，
 * 留着空数组只会让 jwt_config 里堆满无意义的键，下一个读它的人还得猜哪个是有效的。
 */
function putList(config: Record<string, unknown>, key: string, value?: string[] | null): void {
  const list = Array.from(new Set(readStringList(value)));
  if (list.length === 0) {
    delete config[key];
    return;
  }
  config[key] = list;
}

function putSeconds(config: Record<string, unknown>, key: string, value?: number | null): void {
  const seconds = readSeconds(value);
  if (seconds === undefined) {
    delete config[key];
    return;
  }
  config[key] = seconds;
}

/** jwt_config 里没有读者的键，只读列出并原样写回 */
function unreadConfigEntries(config: Record<string, unknown>): Array<[string, unknown]> {
  return Object.entries(config).filter(([key]) => !READ_CONFIG_KEYS.has(key));
}

/**
 * 组装协议参数对象。
 *
 * <p>必须从库中读回的 config 出发：{@code AppService.buildConfig} 在 request.config 非空时
 * 是<b>整体替换</b>（仅从旧值中保留 _credential），少提交一个键即等于删除一段配置。
 * 表单已渲染的键按控件值覆盖，未渲染的键原样带回：那些键后端不读取，
 * 但可能由其他位置或历史版本写入，控制台不应代管理员决定删除。</p>
 *
 * <p>redirectUris / postLogoutRedirectUris / backchannelLogoutUri / frontchannelLogoutUri / subSource
 * 五个都不在这里处理：它们走请求体的同名字段，后端用请求中的值写回 config，
 * 两处都提交会导致无法确定以哪一侧为准。</p>
 */
function buildProtocolConfig(values: AppFormValues, stored: Record<string, unknown>): Record<string, unknown> {
  const config: Record<string, unknown> = { ...stored };
  putList(config, 'grantTypes', canonicalGrantTypes(readStringList(values.grantTypes)));
  putList(config, 'scopes', values.scopes);
  putList(config, 'clientAuthenticationMethods', readStringList(values.clientAuthenticationMethods).map((item) => item.toLowerCase()));
  TTL_FIELDS.forEach((field) => putSeconds(config, field.name, values[field.name]));
  const methods = readStringList(values.clientAuthenticationMethods).map((item) => item.toLowerCase());
  const publicClient = methods.length === 1 && methods[0] === 'none';
  config.requireProofKey = publicClient || values.requireProofKey === true;
  config.requireAuthorizationConsent = values.requireAuthorizationConsent === true;
  putList(config, 'idTokenExtraClaims', values.idTokenExtraClaims);
  putList(config, 'accessTokenExtraClaims', values.accessTokenExtraClaims);
  return config;
}

/**
 * JWT 直发面板只写一个键：{@code jwtTtlSeconds}。
 *
 * <p>仍然从库中的 config 出发：{@code AppService.buildConfig} 在 request.config 非空时是
 * <b>整体替换</b>，少提交一个键即等于删除一段配置。JWT 的 jwt_config 中可能包含
 * 两个登出端点（SingleLogoutService 会读取）与从其他协议切换时保留的历史键。
 * 后端会删除非 JWT 协议的 {@code jwtTtlSeconds}，也会删除不适用的 subSource，
 * 因此这里只负责写入，不负责清理。</p>
 */
function buildJwtConfig(values: AppFormValues, stored: Record<string, unknown>): Record<string, unknown> {
  const config: Record<string, unknown> = { ...stored };
  putSeconds(config, 'jwtTtlSeconds', values.jwtTtlSeconds);
  return config;
}

function toPayload(values: AppFormValues, storedConfig: Record<string, unknown>): Record<string, unknown> {
  const body: Record<string, unknown> = {
    code: values.code?.trim(),
    name: values.name?.trim(),
    description: values.description?.trim() || null,
    protocol: values.protocol,
    logo: values.logo?.trim() || null,
    homeUrl: values.homeUrl?.trim() || null,
    category: values.category?.trim() || null,
    sortNo: values.sortNo ?? null,
    visibleInPortal: values.visibleInPortal === true,
    authorizationMode: values.authorizationMode || null,
    ssoInitiation: values.ssoInitiation || null,
    mfaPolicyId: values.mfaPolicyId ?? null,
    provisioningEnabled: values.provisioningEnabled === true,
    redirectUris: linesOf(values.redirectUrisText),
    postLogoutRedirectUris: linesOf(values.postLogoutRedirectUrisText),
    // 必须归一为「总是存在的字符串」：antd 的空 Input 提交值为 undefined，
    // JSON.stringify 会丢弃整个键，而后端把 null 读作「保留库中已有的值」，
    // 因此管理员清空输入框并保存后字段不会被清除。
    // 空串才是后端识别的「清除」信号（putOrRemoveLogoutUri 会把键从 config 中删除）。
    // 这两个字段无条件提交，不按协议 gate：SAML2 / CAS 下输入框是隐藏的，
    // 但 formValuesOf 仍把库中已有的值回填并原样带回，因此不会误删任何配置。
    backchannelLogoutUri: values.backchannelLogoutUri?.trim() ?? '',
    frontchannelLogoutUri: values.frontchannelLogoutUri?.trim() ?? '',
    // sub 来源与上面两个同一形态：走请求体同名字段，空串是后端识别的「清除」信号
    // （putOrRemoveSubSource 会把键从 jwt_config 中删除，签发期回落默认的 ID 档）。
    // 同样不按协议 gate：非凭据协议下后端本就无条件删除该键，回填为原样带回，不会误删其他配置。
    subSource: values.subSource?.trim() ?? '',
    // 每分钟上限同形：走请求体同名字段，0 是后端认的「不限」（putOrRemoveRateLimitRpm 删键）。
    // 也不按协议 gate：非凭据协议下后端本来就会无条件删掉这个键，回填又是原样带回，不会误删别的。
    rateLimitRpm: values.rateLimitRpm ?? 0,
  };
  // 归属租户只在创建时生效（AppService.create 读它，update 不读）；
  // 编辑时 formValuesOf 不给这个字段，所以更新报文里不会出现它
  if (values.tenantId != null) {
    body.tenantId = values.tenantId;
  }
  // client_id 建好就不该改：改了等于让所有已签发的授权码与 refresh_token 失效
  if (values.clientId && values.clientId.trim() !== '') {
    body.clientId = values.clientId.trim();
  }
  if (values.protocol === 'SAML2') {
    body.samlSpId = values.samlSpId ?? null;
  }
  if (values.protocol === 'CAS') {
    body.casServiceId = values.casServiceId ?? null;
  }
  if (CREDENTIAL_PROTOCOLS.has(values.protocol)) {
    body.config = buildProtocolConfig(values, storedConfig);
  } else if (DIRECT_TOKEN_PROTOCOLS.has(values.protocol)) {
    // JWT 只写 jwtTtlSeconds，但仍需把库中的 config 整体带回（见 buildJwtConfig）
    body.config = buildJwtConfig(values, storedConfig);
  }
  // buildProtocolConfig 组装的那批键（授权类型、有效期、两组追加声明）对非凭据协议没有任何读取方，
  // 因此不提交 config：request.config 为 null 时 AppService.buildConfig 执行 putAll(existing)，库中值原样保留。
  // 注意 jwt_config 本身对 JWT / PROXY / FORWARD_AUTH 并非无读取方：SingleLogoutService 会从中
  // 读取两个登出端点，但那两项走上面的一等字段，不依赖这里的 config 提交
  if (values.provisioningConfigText && values.provisioningConfigText.trim() !== '') {
    body.provisioningConfig = JSON.parse(values.provisioningConfigText);
  }
  return body;
}

function formValuesOf(detail: AppDetail): AppFormValues {
  const config = isRecord(detail.config) ? detail.config : {};
  return {
    code: detail.code ?? '',
    name: detail.name ?? '',
    description: detail.description ?? '',
    protocol: detail.protocol ?? 'OIDC',
    logo: detail.logo ?? '',
    homeUrl: detail.homeUrl ?? '',
    category: detail.category ?? '',
    sortNo: detail.sortNo ?? 0,
    visibleInPortal: detail.visibleInPortal !== false,
    clientId: detail.clientId ?? '',
    samlSpId: detail.samlSpId ?? null,
    casServiceId: detail.casServiceId ?? null,
    authorizationMode: detail.authorizationMode ?? 'EXPLICIT',
    ssoInitiation: detail.ssoInitiation ?? 'SP',
    mfaPolicyId: detail.mfaPolicyId ?? null,
    provisioningEnabled: detail.provisioningEnabled === true,
    grantTypes: canonicalGrantTypes(readStringList(config.grantTypes)),
    scopes: readStringList(config.scopes),
    clientAuthenticationMethods: readStringList(config.clientAuthenticationMethods).map((item) => item.toLowerCase()),
    accessTokenTtlSeconds: readSeconds(config.accessTokenTtlSeconds),
    refreshTokenTtlSeconds: readSeconds(config.refreshTokenTtlSeconds),
    authorizationCodeTtlSeconds: readSeconds(config.authorizationCodeTtlSeconds),
    deviceCodeTtlSeconds: readSeconds(config.deviceCodeTtlSeconds),
    jwtTtlSeconds: readSeconds(config.jwtTtlSeconds),
    rateLimitRpm: readSeconds(config.rateLimitRpm),
    requireProofKey: readBoolean(config.requireProofKey, false),
    requireAuthorizationConsent: readBoolean(config.requireAuthorizationConsent, true),
    idTokenExtraClaims: readStringList(config.idTokenExtraClaims),
    accessTokenExtraClaims: readStringList(config.accessTokenExtraClaims),
    provisioningConfigText: jsonOf(detail.provisioningConfig),
    redirectUrisText: textOf(detail.redirectUris),
    postLogoutRedirectUrisText: textOf(detail.postLogoutRedirectUris),
    // 这两个键存在 config 里，但提交时走请求体同名字段，所以回填也从 config 读、提交往 body 写
    backchannelLogoutUri: readText(config.backchannelLogoutUri),
    frontchannelLogoutUri: readText(config.frontchannelLogoutUri),
    // 同上。空值归一成 undefined 而不是空串：Select 拿到 '' 会渲染一个空选中项，
    // 管理员看不出这到底是「没配」还是「配了一个没人认的值」，占位提示才是真话。
    subSource: readText(config.subSource) || undefined,
  };
}

function isDetailPublicClient(detail: AppDetail): boolean {
  const config = isRecord(detail.config) ? detail.config : {};
  const methods = readStringList(config.clientAuthenticationMethods).map((item) => item.toLowerCase());
  return methods.length === 1 && methods[0] === 'none';
}

interface OidcClaimCatalogState {
  /** null = 还没取到（加载中或失败）；失败时不能将其视为「该租户没有可配声明」 */
  catalog: OidcClaimCatalog | null;
  loading: boolean;
  error: string | null;
  reload: () => void;
}

/**
 * 取 OIDC 令牌声明目录。
 *
 * <p>与 useIamFields 一样刻意不做跨渲染缓存：可追加声明里含租户自定义属性，
 * 管理员刚在「扩展属性」里加了一个字段、转头来配应用，缓存会让他以为没加成功。</p>
 *
 * <p>只在弹窗打开且协议真的会读 jwt_config 时才发请求：SAML / CAS 应用的表单里
 * 根本没有声明下拉框，为它拉一份词表纯属白发一次请求。</p>
 */
function useOidcClaimCatalog(enabled: boolean): OidcClaimCatalogState {
  const [catalog, setCatalog] = useState<OidcClaimCatalog | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    if (!enabled) {
      return;
    }
    let cancelled = false;
    setLoading(true);
    // 上一次的失败原因必须在此刻清除：重试与新开表单都会走到这里，
    // 留着旧原因会在请求进行中仍显示「目录加载失败」
    setError(null);
    // silent：原因就地渲染成一行中文加一个重试按钮。两个声明下拉框共用一次请求，
    // 使用全局 toast 会重复提示
    get<OidcClaimCatalog>('/api/v1/apps/oidc-claims', undefined, { silent: true }).then(
      (data) => {
        if (cancelled) {
          return;
        }
        setCatalog({ defaultClaims: data?.defaultClaims ?? [], selectable: data?.selectable ?? [] });
        setError(null);
        setLoading(false);
      },
      (cause: unknown) => {
        if (cancelled) {
          return;
        }
        setCatalog(null);
        setError(reasonOf(cause));
        setLoading(false);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [enabled, nonce]);

  const reload = useCallback(() => setNonce((value) => value + 1), []);
  return { catalog, loading, error, reload };
}

/** com.nexusiam.app.vo.AppTemplateCatalogVO.Preset */
interface AppTemplatePreset {
  code: string;
  name: string;
  description?: string;
  protocol: string;
  /** null / 缺省 = 该协议不读这个键，或「不写这个键、用后端默认值」 */
  grantTypes?: string[] | null;
  scopes?: string[] | null;
  clientAuthenticationMethods?: string[] | null;
  requireProofKey?: boolean | null;
  requireAuthorizationConsent?: boolean | null;
  notes?: string[] | null;
}

/** com.nexusiam.app.vo.AppTemplateCatalogVO.Template：配置已由服务端从所属形态摊平 */
interface AppTemplateItem extends AppTemplatePreset {
  archetype: string;
  archetypeName?: string;
  redirectUriHints?: string[] | null;
}

interface AppTemplateGroup {
  category: string;
  items?: AppTemplateItem[] | null;
}

/** com.nexusiam.app.vo.AppTemplateCatalogVO */
interface AppTemplateCatalog {
  archetypes?: AppTemplatePreset[] | null;
  templates?: AppTemplateGroup[] | null;
}

interface AppTemplateCatalogState {
  /** null = 还没取到（加载中或失败），不能将其视为「没有可用模板」 */
  catalog: AppTemplateCatalog | null;
  loading: boolean;
  error: string | null;
  reload: () => void;
}

/**
 * 取应用接入模板目录。只在新建时拉：编辑一个已存在的应用时预填模板会覆盖它现在的协议参数，
 * 而管理员打开编辑弹窗的目的是查看当前值。
 *
 * <p>失败态与 useOidcClaimCatalog 同形：silent + 就地一行原因加重试。模板是可选的加速器，
 * 拉不到时表单仍能从空白填完，所以不该为此弹一个挡住操作的全局 toast。</p>
 */
function useAppTemplateCatalog(enabled: boolean): AppTemplateCatalogState {
  const [catalog, setCatalog] = useState<AppTemplateCatalog | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    if (!enabled) {
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    get<AppTemplateCatalog>('/api/v1/apps/templates', undefined, { silent: true }).then(
      (data) => {
        if (cancelled) {
          return;
        }
        setCatalog({ archetypes: data?.archetypes ?? [], templates: data?.templates ?? [] });
        setError(null);
        setLoading(false);
      },
      (cause: unknown) => {
        if (cancelled) {
          return;
        }
        setCatalog(null);
        setError(reasonOf(cause));
        setLoading(false);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [enabled, nonce]);

  const reload = useCallback(() => setNonce((value) => value + 1), []);
  return { catalog, loading, error, reload };
}

/** 一条声明的完整说明：中文名、声明名、值从哪来、受哪个 scope 约束、该 scope 本应用登记了没有 */
function describeClaim(claim: OidcClaim, registeredScopes: string[]): string {
  let scope = '';
  if (claim.scope) {
    scope = registeredScopes.includes(claim.scope)
      ? `；仅在授予 scope ${claim.scope} 时下发`
      : `；仅在授予 scope ${claim.scope} 时下发，而本应用的授权范围里还没有登记它，选上也不会生效`;
  }
  return `${claim.label}（${claim.claim}）· 值来自 ${claim.source}${scope}`;
}

/**
 * scope 是自由文本，但字符集由 RFC 6749 规定；后端只返回一条「非法的 scope」。
 *
 * <p>下拉框中的预设项一定合法，不合法的均来自外部粘贴的历史值或手工输入，
 * 因此逐项列出不合法的项，避免管理员在整屏字段中自行定位。</p>
 */
const SCOPES_RULE = {
  validator: (_: unknown, value: unknown): Promise<void> => {
    const invalid = readStringList(value).filter((item) => !SCOPE_PATTERN.test(item));
    return invalid.length === 0
      ? Promise.resolve()
      : Promise.reject(
          new Error(`scope 只能用 RFC 6749 允许的可见 ASCII 字符，不能含空格、双引号或反斜杠：${invalid.join('、')}`),
        );
  },
};

/**
 * 追加声明的保存前校验，与 OidcClientRegistrar.validateExtraClaims 同一套判定：
 * 词表外、签发器自己决定的、以及只能配在另一种令牌上的，三类都在这里点出来。
 *
 * <p>后端本来就会拒绝，但拒绝发生在一次完整的保存请求之后：管理员填完一屏才发现
 * 白填，而错误提示里那串声明名还得自己对照着找是哪个框。签发器自己决定的那批声明
 * 单独说一句，因为它的处理方式和词表外不同 —— 那些声明配在这里没有任何效果，删掉配置项即可。</p>
 *
 * <p>受 scope 约束而本应用没登记该 scope 的那一类，这里<b>刻意不拦</b>：
 * 后端也不拦，界面上比后端严会出现「存得下却填不进」的怪事。
 * 它由下拉框里的行内提示与选中后的那行说明来讲清楚。</p>
 */
function extraClaimsRule(catalog: OidcClaimCatalog | null, label: string, tokenType: string) {
  return {
    validator: (_: unknown, value: unknown): Promise<void> => {
      const selected = readStringList(value);
      if (catalog == null || selected.length === 0) {
        // 目录没取到时不拦：此时无从判断词表，交给后端的校验说话
        return Promise.resolve();
      }
      const issuerOwned = new Set(catalog.defaultClaims.map((item) => item.claim));
      const byClaim = new Map<string, OidcClaim>();
      catalog.selectable.forEach((group) => group.claims.forEach((item) => byClaim.set(item.claim, item)));
      const blocked = selected.filter((name) => issuerOwned.has(name));
      const unknown = selected.filter((name) => !issuerOwned.has(name) && !byClaim.has(name));
      const wrongToken: string[] = [];
      selected.forEach((name) => {
        const claim = byClaim.get(name);
        if (claim !== undefined && claim.tokenType != null && claim.tokenType !== tokenType) {
          wrongToken.push(`${claim.claim}（只能配在${tokenTypeLabel(claim.tokenType)}里）`);
        }
      });
      const parts: string[] = [];
      if (blocked.length > 0) {
        parts.push(`${blocked.join('、')} 由签发器决定，配置在此处不会产生任何效果，请从配置中移除`);
      }
      if (unknown.length > 0) {
        parts.push(`${unknown.join('、')} 不是本租户可追加的声明，请移除`);
      }
      if (wrongToken.length > 0) {
        parts.push(`${wrongToken.join('、')} 配置在该栏不会产生任何效果，请移到对应的栏或移除`);
      }
      return parts.length === 0 ? Promise.resolve() : Promise.reject(new Error(`${label}：${parts.join('；')}`));
    },
  };
}

interface ClaimOptionRow {
  label: string;
  value: string;
  title?: string;
  /** 词表里的声明才有；词表外的历史值只按名字显示 */
  claim?: OidcClaim;
  /** 受 scope 约束，而本应用的授权范围里还没有登记那个 scope：选得到、存得下、签发时不下发 */
  scopeMissing?: boolean;
}

interface ClaimGroupRow {
  label: string;
  options: ClaimOptionRow[];
}

/** 分组下拉框里的一行：要么是分组标题，要么是一条声明 */
type ClaimRow = ClaimOptionRow | ClaimGroupRow;

/** antd 只拿叶子行去调 filterOption 与 optionRender，但类型上两种行都可能出现 */
function isClaimOptionRow(row: ClaimRow | undefined): row is ClaimOptionRow {
  return row !== undefined && 'value' in row;
}

/**
 * 分组顺序照后端给的顺序（标准声明、IAM 自有声明、自定义属性），不重排：
 * 重排会让分节顺序随词表增删而变，管理员每次都得多找一遍。
 *
 * <p>只限另一种令牌的声明不出现在选项里 —— 后端保存时会拒，界面上摆一个必然被拒的选项
 * 等于让人白填一屏。但<b>已经选中</b>的那一类必须留在下拉框里，单独成组：
 * jwt_config 可能是绕过表单直接写进库的，此时界面上要看得出它是哪一条、能删掉，
 * 而不是变成一个没有说明的孤立标签。</p>
 */
function claimGroups(
  catalog: OidcClaimCatalog | null,
  selected: string[],
  tokenType: string,
  registeredScopes: string[],
): ClaimGroupRow[] {
  const byClaim = new Map<string, OidcClaim>();
  (catalog?.selectable ?? []).forEach((group) => group.claims.forEach((item) => byClaim.set(item.claim, item)));
  const groups: ClaimGroupRow[] = (catalog?.selectable ?? [])
    .map((group) => ({
      label: group.group,
      options: group.claims
        .filter((claim) => appliesTo(claim, tokenType))
        .map((claim) => ({
          label: claim.label || claim.claim,
          value: claim.claim,
          title: describeClaim(claim, registeredScopes),
          scopeMissing: Boolean(claim.scope) && !registeredScopes.includes(claim.scope as string),
          claim,
        })),
    }))
    // 词表里某个分组被令牌类型过滤空了就整组不显示：留一个空分节标题只是噪音
    .filter((group) => group.options.length > 0);
  if (catalog == null) {
    // 目录没取到就无从判断谁在词表外，此时上方的失败原因已明确说明
    return groups;
  }
  const wrongToken: ClaimOptionRow[] = [];
  const outside: ClaimOptionRow[] = [];
  selected.forEach((name) => {
    const claim = byClaim.get(name);
    if (claim === undefined) {
      // 词表外的历史值单独成组：保存时后端会明确拒绝，界面上必须看得出是哪几个、能删掉
      outside.push({
        label: name,
        value: name,
        title: '不在本租户可追加的声明词表内，保存会被拒绝，请移除',
      });
      return;
    }
    if (!appliesTo(claim, tokenType)) {
      wrongToken.push({
        label: claim.label || claim.claim,
        value: claim.claim,
        title: `只能配置在${tokenTypeLabel(claim.tokenType)}中，配置在该栏保存会被拒绝，请移除`,
        claim,
      });
    }
  });
  const tail: ClaimGroupRow[] = [];
  if (wrongToken.length > 0) {
    tail.push({ label: '只能配在另一种令牌', options: wrongToken });
  }
  if (outside.length > 0) {
    tail.push({ label: '词表外', options: outside });
  }
  return tail.length === 0 ? groups : [...groups, ...tail];
}

/** 搜索要同时命中中文名、声明名与来源；antd 自带的 optionFilterProp 只能看一个属性 */
function matchesClaim(input: string, value: unknown, byClaim: Map<string, OidcClaim>): boolean {
  const keyword = input.trim().toLowerCase();
  if (keyword.length === 0) {
    return true;
  }
  if (typeof value !== 'string') {
    return false;
  }
  const claim = byClaim.get(value);
  const haystack = claim ? `${claim.label} ${claim.claim} ${claim.source}` : value;
  return haystack.toLowerCase().includes(keyword);
}

function renderClaimRow(row: ClaimOptionRow): ReactNode {
  const claim = row.claim;
  if (!claim) {
    return (
      <span title={row.title}>
        <span className="nx-mono">{row.value}</span>
        <span className="nx-faint" style={{ marginLeft: 8, fontSize: 12 }}>
          词表外
        </span>
      </span>
    );
  }
  return (
    <span title={row.title} style={{ display: 'block' }}>
      <span>{claim.label}</span>
      <span className="nx-mono nx-faint" style={{ marginLeft: 8, fontSize: 12 }}>
        {claim.claim}
      </span>
      {claim.scope ? (
        <span className="nx-faint" style={{ marginLeft: 8, fontSize: 12 }}>
          {row.scopeMissing ? `需 scope ${claim.scope}（本应用未登记）` : `需 scope ${claim.scope}`}
        </span>
      ) : null}
      {claim.tokenType ? (
        <span className="nx-faint" style={{ marginLeft: 8, fontSize: 12 }}>
          仅 {claim.tokenType}
        </span>
      ) : null}
      <span className="nx-muted" style={{ display: 'block', fontSize: 12 }}>
        {claim.source}
      </span>
    </span>
  );
}

interface ClaimSelectProps {
  catalog: OidcClaimCatalog | null;
  loading: boolean;
  /** 该栏配置的令牌类型；仅适用于另一种令牌的声明不作为可选项出现 */
  tokenType: string;
  /** 本应用已登记的授权范围，用于标识「可选但不会下发」的受 scope 约束声明 */
  registeredScopes: string[];
  value?: string[];
  onChange?: (value: string[]) => void;
  placeholder?: string;
}

/**
 * 「按应用追加令牌声明」的下拉框。value / onChange 由外层 Form.Item 注入。
 *
 * <p>词表来自后端 GET /api/v1/apps/oidc-claims，与保存时的校验、签发时的取值是同一份：
 * 能选到的必然能存下、能存下的必然能签发。自由文本框做不到这一点，
 * 而拼错声明名的故障现象只是「令牌里少一个字段」，谁也看不出原因。</p>
 *
 * <p>「能存下的必然能签发」有一个例外，且刻意只提示不拦：受 scope 约束的声明，
 * 如果本应用的授权范围里没有登记那个 scope，它存得下、后端也不拒，但签发时永远拿不到。
 * 拦下来会让界面比后端严（后端接受的值填不进表单），所以在选项行与下面那行说明里点名，
 * 让管理员自己决定是补 scope 还是删掉这条声明。</p>
 */
function ClaimSelect({
  catalog,
  loading,
  tokenType,
  registeredScopes,
  value,
  onChange,
  placeholder,
}: ClaimSelectProps) {
  const selected = useMemo(() => readStringList(value), [value]);
  const groups = useMemo(
    () => claimGroups(catalog, selected, tokenType, registeredScopes),
    [catalog, selected, tokenType, registeredScopes],
  );
  const byClaim = useMemo(() => {
    const map = new Map<string, OidcClaim>();
    (catalog?.selectable ?? []).forEach((group) => group.claims.forEach((item) => map.set(item.claim, item)));
    return map;
  }, [catalog]);
  const deadScopes = useMemo(() => {
    const list: string[] = [];
    selected.forEach((name) => {
      const claim = byClaim.get(name);
      if (claim !== undefined && claim.scope && !registeredScopes.includes(claim.scope)) {
        list.push(`${claim.claim} 需要 scope ${claim.scope}`);
      }
    });
    return list;
  }, [selected, byClaim, registeredScopes]);

  return (
    <>
      <Select<string[], ClaimRow>
        mode="multiple"
        showSearch
        style={{ width: '100%' }}
        loading={loading}
        value={selected}
        maxTagCount="responsive"
        onChange={(next) => onChange?.(Array.isArray(next) ? next : [])}
        options={groups}
        placeholder={placeholder}
        filterOption={(input, option) =>
          matchesClaim(input, isClaimOptionRow(option) ? option.value : undefined, byClaim)
        }
        notFoundContent={
          loading ? (
            <span className="nx-muted">正在加载令牌声明目录…</span>
          ) : catalog == null ? (
            <span className="nx-muted">令牌声明目录未取到，原因见上方</span>
          ) : (
            <span className="nx-muted">本租户没有可追加到这种令牌上的声明</span>
          )
        }
        optionRender={(option) => (isClaimOptionRow(option.data) ? renderClaimRow(option.data) : null)}
      />
      {deadScopes.length > 0 ? (
        <div className="nx-faint" style={{ marginTop: 4, fontSize: 12 }}>
          {deadScopes.join('；')}，但本应用的授权范围中尚未登记对应的 scope，这些声明不会随令牌下发。
          请在上方「授权范围 scopes」中补充，或将其从该栏移除。
        </div>
      ) : null}
    </>
  );
}

/** 目录加载失败时在表单中显示原因：空下拉框最容易被理解为「该租户没有可配声明」 */
function ClaimCatalogFailure({ error, reload }: { error: string | null; reload: () => void }) {
  if (error == null) {
    return null;
  }
  return (
    <div
      style={{
        marginBottom: 16,
        padding: '10px 12px',
        border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
        background: 'var(--nx-fill)',
      }}
    >
      <Hint>令牌声明目录加载失败：{error}。下面两个声明下拉框因此是空的，这不代表本租户没有可追加的声明。</Hint>
      <Button size="small" style={{ marginTop: 8 }} onClick={reload}>
        重试
      </Button>
    </div>
  );
}

/**
 * 默认下发的声明，只读：语义是只增不减，这里勾选与取消都不会改变签发结果。
 *
 * <p>必须拆成两行：其中六个受 scope 约束，合并为一行标为「永远在令牌中」不准确，
 * 只请求 openid 的客户端取不到它们，而 access_token 中不包含它们。
 * 管理员依据该段文字决定是否在应用侧申请 scope。</p>
 */
function AlwaysSentClaims({ claims, registeredScopes }: { claims: OidcClaim[]; registeredScopes: string[] }) {
  if (claims.length === 0) {
    return null;
  }
  const unconditional = claims.filter((claim) => !claim.scope);
  const scopeGated = claims.filter((claim) => claim.scope);
  return (
    <div style={{ marginBottom: 16 }}>
      <Hint>下面这些声明由签发器决定，不能按应用增删，配置只能往上追加：</Hint>
      <ClaimTags claims={unconditional} registeredScopes={registeredScopes} />
      {scopeGated.length > 0 ? (
        <div style={{ marginTop: 10 }}>
          <Hint>
            这几个同样不能配置，但只随 id_token 与 /userinfo 下发，而且要客户端本次取得对应的 scope；
            access_token 里没有它们：
          </Hint>
          <ClaimTags claims={scopeGated} registeredScopes={registeredScopes} showScope />
        </div>
      ) : null}
    </div>
  );
}

function ClaimTags({
  claims,
  registeredScopes,
  showScope = false,
}: {
  claims: OidcClaim[];
  registeredScopes: string[];
  showScope?: boolean;
}) {
  if (claims.length === 0) {
    return null;
  }
  return (
    <div style={{ marginTop: 6 }}>
      <Space size={4} wrap>
        {claims.map((claim) => (
          <Tag
            key={claim.claim}
            className="nx-mono"
            style={{ marginInlineEnd: 0 }}
            title={describeClaim(claim, registeredScopes)}
          >
            {claim.claim}
            {showScope && claim.scope ? <span style={{ color: 'var(--nx-faint)' }}> · 需 {claim.scope}</span> : null}
          </Tag>
        ))}
      </Space>
    </div>
  );
}

/**
 * jwt_config 里没有读者的键，只读列出。
 *
 * <p>不给编辑入口是刻意的：这些键要么拼错了、要么是别处写下的，
 * 给一个能改的框等于承认它有用。保存时原样写回，删不删由直连 API 的人决定。</p>
 */
function UnreadConfigKeys({ entries }: { entries: Array<[string, unknown]> }) {
  if (entries.length === 0) {
    return null;
  }
  return (
    <div>
      <Hint>协议参数里还有这些键没有任何代码读取 —— 不会生效，保存时原样保留：</Hint>
      <div style={{ marginTop: 6 }}>
        <Space size={4} wrap>
          {entries.map(([key, value]) => (
            <Tag
              key={key}
              className="nx-mono"
              style={{ marginInlineEnd: 0 }}
              title={`${key} = ${JSON.stringify(value)}`}
            >
              {key}
            </Tag>
          ))}
        </Space>
      </div>
    </div>
  );
}

/**
 * 「sub 来源」：OIDC 面板与 JWT 直发面板共用同一项配置。
 *
 * <p>抽成一个组件而不是复制两遍：这个键在两处是<b>同一个</b> jwt_config 键、同一道重复邮箱校验，
 * 文案一旦分叉，管理员会以为它们管的是两件事。</p>
 *
 * <p>警示条常驻而不进 tooltip：它说的是「这么配会让接入方的账号关联断掉」，
 * 该后果须常驻可见；置于悬浮提示中会导致保存后才被发现。</p>
 */
function SubSourceField({ value }: { value?: string }) {
  return (
    <>
      <Form.Item
        name="subSource"
        label="sub 来源"
        extra="sub 是接入方识别用户的唯一键，id_token、access_token、/userinfo 与 JWT 直发令牌取同一个值。改动只对之后签发的令牌生效，已签发令牌不变；留空按数据库主键处理。"
      >
        <Select allowClear options={SUB_SOURCE_OPTIONS} placeholder="默认：数据库主键（ID）" />
      </Form.Item>
      {value === 'EMAIL' ? (
        <Alert
          type="warning"
          showIcon
          style={{ marginTop: -8, marginBottom: 16 }}
          title="邮箱不是稳定标识"
          description="邮箱可改也可被回收复用：改邮箱会断开接入方按 sub 建立的账号关联，对方系统里会多出一个账号；邮箱被重新分配给他人时，接入方会把原用户的数据交给新持有人。没有邮箱的用户回落到 UUID（后端记一条 WARN）。本租户存在重复邮箱时保存会被拒绝——两个用户共用一个 sub 属于账号混淆。"
        />
      ) : null}
    </>
  );
}

/**
 * JWT 直发的接入信息：调用地址、验签公钥的位置、以及「这张令牌不是什么」。
 *
 * <p>三样都是接入方接通时需要的信息，放在应用详情里便于按应用编码查阅。</p>
 *
 * <p><b>两个地址都必须是本租户的域名。</b>{@code POST /api/v1/apps/{code}/jwt} 按
 * {@code TenantContext} 查应用，{@code GET /api/v1/keys/jwks} 按请求域名解析租户
 * （{@code JwksController} 的类注释：「不接受调用方指定，避免跨租户枚举」）。
 * 在平台域名上取 JWKS 只会拿到平台级密钥，验签必然失败，而这看起来像「密钥配错了」。</p>
 */
function JwtIntegrationGuide({ code }: { code: string }) {
  const origin = window.location.origin;
  const endpoint = `/api/v1/apps/${encodeURIComponent(code || '{code}')}/jwt`;
  const jwks = '/api/v1/keys/jwks';
  const snippet = [
    '# 1) 用当前登录会话换一张令牌：带会话 Cookie 与 X-XSRF-TOKEN 头',
    `curl -X POST '${origin}${endpoint}' \\`,
    `  -H 'X-XSRF-TOKEN: <XSRF-TOKEN Cookie 的值>'`,
    '',
    '# 2) 按响应里的 keyId（JWT 头部的 kid）在本租户域名上取公钥验签',
    `curl '${origin}${jwks}'`,
  ].join('\n');
  return (
    <Space orientation="vertical" size={10} style={{ width: '100%' }}>
      <div>
        <Hint>调用地址（必须用本租户的域名，带上当前用户的会话）</Hint>
        <Typography.Paragraph copyable={{ text: `${origin}${endpoint}` }} style={{ margin: '4px 0 0' }}>
          <span className="nx-mono" style={{ wordBreak: 'break-all' }}>
            POST {origin}{endpoint}
          </span>
        </Typography.Paragraph>
      </div>
      <div>
        <Hint>验签公钥（按令牌头部的 kid 选条目）</Hint>
        <Typography.Paragraph copyable={{ text: `${origin}${jwks}` }} style={{ margin: '4px 0 0' }}>
          <span className="nx-mono" style={{ wordBreak: 'break-all' }}>
            {origin}{jwks}
          </span>
        </Typography.Paragraph>
        <Hint>
          这个端点按请求域名解析租户、不接受调用方指定：在平台域名上取到的是平台级密钥，
          用租户域名签出的令牌在那里验不过。
        </Hint>
      </div>
      <pre
        className="nx-mono"
        style={{
          margin: 0,
          padding: 12,
          background: 'var(--nx-fill)',
          border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
          overflowX: 'auto',
          fontSize: 12,
          lineHeight: 1.7,
        }}
      >
        {snippet}
      </pre>
      <Hint>
        令牌里的 aud 是应用编码而不是 client_id；它不带 scope、permissions 与 profile 族声明，
        因此不要将其当作 OAuth2 的 access_token 判权。靠 nxi_token_type = JWT_DIRECT 分辨它。
      </Hint>
      <Hint>
        签出去就收不回来：令牌自包含、下游离线验签，停用账号或强制下线都不会让已签出的令牌提前失效。
        有效期（60–86400 秒）是唯一的刹车，按场景取短；要能立刻作废，只能让下游改成在线校验（introspection）
        并自己维护 jti 黑名单。
      </Hint>
      <Hint>
        验签除了签名、iss、aud、exp，还要核对 tenant_id 是本租户：租户没有自己的密钥时会回落平台级密钥，
        只验签名与 aud 分不出两个租户的同名应用（iss 本身也是全局值）。
      </Hint>
    </Space>
  );
}

/**
 * 应用注册表：SSO 的入口。
 *
 * <p>client_secret 只在创建与轮换的那一次响应中出现，服务端存储的是哈希，
 * 此后任何接口都取不回明文，因此这里用一次性弹窗展示而不是放入详情抽屉：
 * 抽屉可反复打开，可反复查看的明文密钥不符合「一次性」约束。</p>
 */
export default function AppsPage() {
  const { hasPermission, isPlatformAdmin } = useSession();
  const canWrite = hasPermission('app:write');
  const canDelete = hasPermission('app:delete');

  const [form, shouldSyncForm] = useEditorForm<AppFormValues>();
  const [filters, setFilters] = useState<AppQueryState>({});
  const [editing, setEditing] = useState<{ mode: 'create' | 'edit'; id?: number } | null>(null);
  const [initial, setInitial] = useState<AppFormValues | null>(null);
  const [opening, setOpening] = useState(false);
  const [saving, setSaving] = useState(false);
  const [detail, setDetail] = useState<AppDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [usageTarget, setUsageTarget] = useState<AppUsageTarget | null>(null);
  const [onboardingTarget, setOnboardingTarget] = useState<AppOnboardingTarget | null>(null);
  const [secret, setSecret] = useState<AppSecret | null>(null);
  const [statusTarget, setStatusTarget] = useState<{ row: AppRow; status: string } | null>(null);
  const [statusReason, setStatusReason] = useState('');
  const [statusSaving, setStatusSaving] = useState(false);
  const [rotateTarget, setRotateTarget] = useState<AppRow | null>(null);
  const [rotateReason, setRotateReason] = useState('');
  const [rotateGraceDays, setRotateGraceDays] = useState<number | null>(7);
  const [rotating, setRotating] = useState(false);
  const [spOptions, setSpOptions] = useState<OptionRow[]>([]);
  const [casOptions, setCasOptions] = useState<OptionRow[]>([]);
  /**
   * 本租户可见的 MFA 策略（含平台级），供应用绑定时的下拉使用（GET /api/v1/mfa-policies/all）。
   *
   * <p>null = 还没取到（加载中或失败），语义与 {@link OidcClaimCatalogState.catalog} 一致：
   * 拿空数组当「本租户没有 MFA 策略」会在失败时给管理员一个错误的空态。</p>
   */
  const [mfaPolicies, setMfaPolicies] = useState<MfaPolicyOption[] | null>(null);
  /** 非 null 时是失败原因，此时 MFA 策略退回手填 ID，理由就地渲染成表单里的一行说明 */
  const [mfaPolicyError, setMfaPolicyError] = useState<string | null>(null);
  /**
   * 打开弹窗那一刻库里存的 jwt_config。
   *
   * <p>表单只渲染后端会读的键，而 AppService.buildConfig 是整体替换，
   * 因此保存时必须从该原样出发再覆盖已渲染的键。它刻意不进 FormStore：
   * 进了就等于给「没有读者的键」开一个可改的入口，而改与不改的结果完全一样，
   * 摆出来只会让人以为它有用。</p>
   */
  const [storedConfig, setStoredConfig] = useState<Record<string, unknown>>({});
  /**
   * 选中的接入模板 key（{@code archetype:码} 或 {@code template:码}）。
   *
   * <p>刻意不进 FormStore：它不是应用的字段，提交报文里不该出现它；而且进了 store 就会被
   * 上面那个 useLayoutEffect 在每次重开弹窗时回填成上一个应用的模板，界面上于是显示着
   * 一个与当前表单值无关的选中项。</p>
   */
  const [templateCode, setTemplateCode] = useState<string | null>(null);
  // 表单值驱动条件字段，不用另存一份 state —— 两份真值会不一致
  const protocol = Form.useWatch('protocol', form) ?? 'OIDC';
  const readsProtocolConfig = CREDENTIAL_PROTOCOLS.has(protocol);
  // 会真的签发令牌、但走自己那条入口的协议（目前只有 JWT）：它读 jwt_config 里的有效期与 sub 来源，
  // 只是没有一个「注册客户端」可供展示，所以既不进 readsProtocolConfig，也不是「该协议不读协议参数」
  const isDirectToken = DIRECT_TOKEN_PROTOCOLS.has(protocol);
  const watchedCode = Form.useWatch('code', form) ?? '';
  const watchedAuthMethods = Form.useWatch('clientAuthenticationMethods', form);
  const isPublicClient = useMemo(() => {
    const methods = readStringList(watchedAuthMethods).map((item) => item.toLowerCase());
    return methods.length === 1 && methods[0] === 'none';
  }, [watchedAuthMethods]);
  // EMAIL 档下面那条警示是常驻的（不是 tooltip）：它说的是「这么配会让接入方的账号关联断掉」，
  // 该后果须常驻可见；置于悬浮提示中会导致保存后才被发现。
  const subSource = Form.useWatch('subSource', form);
  // 只有真的会读 jwt_config 的协议才需要声明词表，SAML / CAS 的表单里没有声明下拉框
  const claimCatalog = useOidcClaimCatalog(editing !== null && readsProtocolConfig);
  const templateCatalog = useAppTemplateCatalog(editing?.mode === 'create');
  const templateIndex = useMemo(() => {
    // 形态没有回调线索与形态名，具名模板有；用交叉类型而不是 as 断言，取值处就不必再猜形状
    const map = new Map<string, AppTemplatePreset & { archetypeName?: string; redirectUriHints?: string[] | null }>();
    (templateCatalog.catalog?.archetypes ?? []).forEach((item) => map.set(`archetype:${item.code}`, item));
    (templateCatalog.catalog?.templates ?? []).forEach((group) =>
      (group.items ?? []).forEach((item) => map.set(`template:${item.code}`, item)));
    return map;
  }, [templateCatalog.catalog]);
  const templateOptions = useMemo(() => {
    const groups: { label: string; options: { value: string; label: string }[] }[] = [];
    const archetypes = templateCatalog.catalog?.archetypes ?? [];
    if (archetypes.length > 0) {
      groups.push({
        label: '按接入形态',
        options: archetypes.map((item) => ({ value: `archetype:${item.code}`, label: item.name })),
      });
    }
    (templateCatalog.catalog?.templates ?? []).forEach((group) => {
      groups.push({
        label: group.category,
        options: (group.items ?? []).map((item) => ({ value: `template:${item.code}`, label: item.name })),
      });
    });
    return groups;
  }, [templateCatalog.catalog]);
  const selectedTemplate = templateCode ? templateIndex.get(templateCode) ?? null : null;
  // 受 scope 约束的声明需与该列表对照：应用未登记的 scope，对应声明可保存但永不下发。
  // 留空时按后端补充的四个计算，否则会对实际生效的 nickname 报「未登记 scope」
  const watchedScopes = Form.useWatch('scopes', form);
  const registeredScopes = useMemo(() => {
    const scopes = readStringList(watchedScopes);
    return scopes.length === 0 ? DEFAULT_SCOPES : scopes;
  }, [watchedScopes]);
  const unreadConfig = useMemo(() => unreadConfigEntries(storedConfig), [storedConfig]);
  // 兜底也需给出明确说明：后端增加协议而该表未同步时，界面上不能显示空白框而被误认为未配置完成
  const configNote: ProtocolConfigNote = PROTOCOL_CONFIG_NOTE[protocol] ?? {
    text: '该协议不读取协议参数：jwt_config 里的键没有任何代码会读。',
  };

  /**
   * 每次打开弹窗时把表单 store 对齐到本次应该有的值。
   *
   * <p>不能靠 {@code <Form initialValues={initial}>} 传：rc-motion 的 asyncVisible 只有首次打开时是
   * undefined，之后每次重开都会把弹窗内容**推迟一个 commit** 再挂载，于是本 effect 跑在
   * {@code <Form>} 重挂载之前；而 {@code resetFields()} 按 FormStore 自身的 initialValues 回填，
   * {@code destroyForm} 清 store 却不清 initialValues，该值仍是上一个应用的。紧接着 {@code <Form>}
   * 挂载执行 {@code setInitialValues(新值, init=true)}，做的是 {@code merge(新值, store)}，
   * 旧 store 会覆盖新值 —— 新增窗口里就出现了上一个应用的编码、回调白名单与协议参数。</p>
   *
   * <p>所以这里让 FormStore 的 initialValues 恒为空对象，值一律用 setFieldsValue 显式写入，
   * 结果与挂载时序无关。关闭时同样跑一遍 resetFields，清掉上次保存失败留下的校验红字。</p>
   *
   * <p>用 useLayoutEffect 而非 useEffect：后者在绘制后才跑，会闪一帧旧数据。
   * initial 只在打开弹窗的那个处理函数里被赋值，用户输入期间不会变化，入依赖是安全的。</p>
   */
  useLayoutEffect(() => {
    if (!shouldSyncForm(editing != null)) {
      return;
    }
    form.resetFields();
    if (editing && initial) {
      form.setFieldsValue(initial);
    }
  }, [editing, initial, form, shouldSyncForm]);

  const table = usePagedTable<AppRow, AppQueryState>(
    (query) => get<PageResult<AppRow>>('/api/v1/apps', query),
    { pageSize: 20 },
  );

  // 下拉数据只在打开表单时才需要，且当前管理员未必有 sso:read，失败就静默降级成手填 ID
  useEffect(() => {
    if (!canWrite) {
      return;
    }
    void get<PageResult<OptionRow>>('/api/v1/saml-sps', { pageNum: 1, pageSize: 200 }, { silent: true })
      .then((page) => setSpOptions(page?.records ?? []))
      .catch(() => setSpOptions([]));
    void get<PageResult<OptionRow>>('/api/v1/cas-services', { pageNum: 1, pageSize: 200 }, { silent: true })
      .then((page) => setCasOptions(page?.records ?? []))
      .catch(() => setCasOptions([]));
    // MFA 策略列表挂在 mfa 模块下，要的是 mfa:read，而应用表单的门禁是 app:write：
    // 只管应用、不管认证强度的管理员在这里必然吃 403。silent 拦掉全局提示，
    // 失败原因就地渲染在字段下方，并退回原来那个手填 ID 的输入框，绝不拖累整个应用表单。
    void get<MfaPolicyOption[]>('/api/v1/mfa-policies/all', undefined, { silent: true }).then(
      (list) => {
        setMfaPolicies(list ?? []);
        setMfaPolicyError(null);
      },
      (cause: unknown) => {
        setMfaPolicies(null);
        setMfaPolicyError(reasonOf(cause));
      },
    );
  }, [canWrite]);

  const boundMfaPolicyId = Number(Form.useWatch('mfaPolicyId', form));
  const hasBoundMfaPolicy = Number.isInteger(boundMfaPolicyId) && boundMfaPolicyId > 0;
  /**
   * 已经绑上、却不在 /all 返回里的策略 ID。
   *
   * <p>过去这里有三种来路，其中一种是「平台级策略」——因为 /all 那时按当前租户过滤、根本不列它。
   * 现在 /all 与分页查询同一口径，平台级策略会正常出现在下拉里，于是只剩两种：策略已被删除，
   * 或者当初就填错了一个号。两种都会被 {@code MfaPolicyService.resolveEffective} 静默跳过、
   * 回落到租户默认，前端分不清是哪一种，所以下面那行说明把两种都点出来，不替后端猜。</p>
   */
  const unlistedBoundId =
    mfaPolicies != null && hasBoundMfaPolicy && !mfaPolicies.some((policy) => policy.id === boundMfaPolicyId)
      ? boundMfaPolicyId
      : null;

  /**
   * 「不绑定」是一项真实取值，不是「未选择」：toPayload 无条件提交 {@code mfaPolicyId ?? null}，
   * AppService.applyRequest 直接执行 {@code setMfaPolicyId(request.getMfaPolicyId())} 覆盖，
   * 因此 null 会清除库中的绑定，认证强度回落到 租户默认 > 平台默认 > 内置兜底。
   */
  const mfaPolicyOptions = useMemo(() => {
    const options: MfaPolicyChoice[] = [{ label: '不绑定 MFA 策略（按租户默认解析）', value: null }];
    (mfaPolicies ?? []).forEach((policy) => {
      // 内置兜底策略的 id 是 0，库中不存在该行，findById 对 id<=0 直接返回 null：
      // 列入下拉即提供一个后端必然静默忽略的取值
      if (policy.id <= 0) {
        return;
      }
      // 停用的策略不过滤，但必须就地说明其不会执行：后端对任何一档都跳过停用的策略并继续向下解析。
      // 不过滤是因为「先绑定、稍后启用」是合理的配置顺序，已有的绑定也需原样回显；
      // 不说明即等于在下拉中提供一个后端会忽略的取值
      const inactive = policy.status !== 'ACTIVE';
      options.push({
        label: `${policy.name ?? '-'}（ID ${policy.id}${inactive ? '，已停用' : ''}）`,
        value: policy.id,
        title: `模式 ${policy.mode ?? '-'} · 状态 ${policy.status ?? '-'}${policy.platform === true ? ' · 平台级' : ''}${
          inactive ? ' · 已停用的策略不会执行，绑定了登录也会回落到租户默认策略' : ''
        }`,
      });
    });
    if (unlistedBoundId != null) {
      options.push({
        label: `策略 ID ${unlistedBoundId}（可选的 MFA 策略列表里没有它）`,
        value: unlistedBoundId,
        title: '保留原绑定。解析不到时后端不报错，登录会静默回落到租户默认策略',
      });
    } else if (mfaPolicies == null && hasBoundMfaPolicy) {
      // 列表还在路上：先按原样回显已绑定的 ID，别让它在这一瞬显示成一个没人认得的空值
      options.push({ label: `策略 ID ${boundMfaPolicyId}`, value: boundMfaPolicyId });
    }
    return options;
  }, [mfaPolicies, unlistedBoundId, hasBoundMfaPolicy, boundMfaPolicyId]);

  /** 字段下方那行说明：失败、空列表、绑了一个列表外的 ID，三种情况各说各的真话 */
  const mfaPolicyNote: ReactNode | undefined =
    mfaPolicyError != null ? (
      <Hint>
        MFA 策略列表读取失败（{mfaPolicyError}），因此退回手填策略 ID。该列表挂在 mfa 模块下、要的是
        mfa:read，与应用表单的 app:write 是两个权限，缺前者就会是 403。填一个解析不到的 ID
        后端不会报错，登录时会静默回落到租户默认策略。
      </Hint>
    ) : mfaPolicies != null && mfaPolicies.length === 0 ? (
      <Hint>
        还没有可选的 MFA 策略（本租户与平台级都没有），这里只能选「不绑定」。
        要按应用区分认证强度，先到「认证安全 · MFA 策略」新建一条。
      </Hint>
    ) : unlistedBoundId != null ? (
      <Hint>
        当前绑定的策略 ID {unlistedBoundId} 不在可选的 MFA 策略列表里（该列表含本租户与平台级策略）：
        可能是策略已被删除，或者当初就填错了一个号——两种都会在登录时被静默跳过、回落到租户默认策略。
        原样保存不会改动这个绑定。
      </Hint>
    ) : undefined;

  /**
   * 授权模式在五个协议入口上执行（SAML 的 SP / IdP 发起、OIDC 授权码、CAS、Forward Auth、JWT 直发），
   * 五个协议、六条入口共用同一个判定实现（AppAccessGuard），所以这里写的不是一个「上限」而是一个真挡人的闸。
   * EXPLICIT 又是 DDL 默认值，于是「新建应用没加任何授权行」的后果是谁都登不进去（平台管理员也不例外：
   * 这一条与全站权限检查的「平台管理员免检」刻意相反，理由见 AppAccessGuard.explicit 的注释）——
   * 这一点必须写在表单里，否则下一次出现的现象叫「对接方说登不进来」。
   */
  const authorizationModeNote: ReactNode | undefined = undefined;

  /**
   * 按模板预填协议参数。
   *
   * <p>只写后端能担保正确的那几个键，<b>不碰回调白名单</b>：第三方应用的回调路径由对方版本与
   * 部署方式决定，模板里那几条是待核对的线索。把猜的路径自动写进白名单不会报错，
   * 只会让登录在跳转那一刻失败，而现场看到的现象是「对接方说登不进来」。</p>
   *
   * <p>协议参数整组覆盖而不是逐键 merge：从 OIDC 模板切到 SAML 模板时，上一组授权类型与
   * PKCE 必须一起清掉，否则表单里留着一批对新协议无读者的值。清空对非凭据协议无害 ——
   * toPayload 本来就不为它们提交 config。</p>
   */
  const applyTemplate = (key?: string) => {
    setTemplateCode(key ?? null);
    const preset = key ? templateIndex.get(key) : undefined;
    if (!preset) {
      return;
    }
    form.setFieldsValue({
      protocol: preset.protocol,
      grantTypes: preset.grantTypes ?? [],
      scopes: preset.scopes ?? [],
      clientAuthenticationMethods: preset.clientAuthenticationMethods ?? [],
      requireProofKey: preset.requireProofKey ?? false,
      requireAuthorizationConsent: preset.requireAuthorizationConsent ?? true,
    });
    // 名称只在还空着时补：管理员已自行输入名称时不应被模板覆盖
    if (!form.getFieldValue('name')) {
      form.setFieldsValue({ name: preset.name });
    }
  };

  const openCreate = () => {
    setStoredConfig({});
    setTemplateCode(null);
    setInitial({
      code: '',
      name: '',
      protocol: 'OIDC',
      sortNo: 0,
      visibleInPortal: true,
      authorizationMode: 'EXPLICIT',
      ssoInitiation: 'SP',
      provisioningEnabled: false,
      // 两个开关没有「留空」这个状态，初始值就是后端的默认值
      requireProofKey: false,
      requireAuthorizationConsent: true,
    });
    setEditing({ mode: 'create' });
  };

  const openEdit = async (row: AppRow) => {
    setOpening(true);
    setTemplateCode(null);
    try {
      const detailVO = await get<AppDetail>(`/api/v1/apps/${row.id}`);
      // 先留一份原样：读接口已经剔除了 _credential，剩下的键一个都不能在保存时丢掉
      setStoredConfig(isRecord(detailVO.config) ? detailVO.config : {});
      const values = formValuesOf(detailVO);
      setInitial(values);
      setEditing({ mode: 'edit', id: row.id });
    } catch {
      // 拦截器已提示
    } finally {
      setOpening(false);
    }
  };

  const openDetail = async (row: AppRow) => {
    setDetailLoading(true);
    setDetail({ ...row });
    try {
      setDetail(await get<AppDetail>(`/api/v1/apps/${row.id}`));
    } catch {
      // 详情拉不到时保留列表里已有的字段，抽屉不至于全空
    } finally {
      setDetailLoading(false);
    }
  };

  const submit = async () => {
    if (!editing) {
      return;
    }
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setSaving(true);
    try {
      const body = toPayload(values, storedConfig);
      if (editing.mode === 'create') {
        const created = await post<AppDetail>('/api/v1/apps', body);
        toastSuccess('应用已创建');
        setEditing(null);
        if (created?.clientSecret) {
          setSecret({
            appId: created.id,
            code: created.code,
            clientId: created.clientId,
            clientSecret: created.clientSecret,
            secretFingerprint: created.secretFingerprint ?? undefined,
          });
        }
      } else {
        await put<AppDetail>(`/api/v1/apps/${editing.id}`, body);
        toastSuccess('已保存');
        setEditing(null);
      }
      await table.reload();
    } catch {
      // 拦截器已提示，保留表单内容让用户改完重试
    } finally {
      setSaving(false);
    }
  };

  const rotate = async () => {
    if (!rotateTarget) {
      return;
    }
    setRotating(true);
    try {
      const result = await post<AppSecret>(`/api/v1/apps/${rotateTarget.id}/secret/rotate`, {
        graceDays: rotateGraceDays ?? null,
        reason: rotateReason.trim() || null,
      });
      setRotateTarget(null);
      setRotateReason('');
      setSecret(result);
      await table.reload();
    } catch {
      // 拦截器已提示
    } finally {
      setRotating(false);
    }
  };

  const changeStatus = async () => {
    if (!statusTarget) {
      return;
    }
    setStatusSaving(true);
    try {
      await patch(`/api/v1/apps/${statusTarget.row.id}/status`, {
        status: statusTarget.status,
        reason: statusReason.trim() || null,
      });
      toastSuccess('状态已更新');
      setStatusTarget(null);
      setStatusReason('');
      await table.reload();
    } catch {
      // 拦截器已提示
    } finally {
      setStatusSaving(false);
    }
  };

  const columns = useMemo<TableColumnsType<AppRow>>(() => {
    const built: TableColumnsType<AppRow> = [
      {
        title: '应用',
        dataIndex: 'name',
        width: 240,
        render: (value: unknown, record) => (
          <div>
            <div>{String(value ?? '-')}</div>
            <Hint>
              <span className="nx-mono">{record.code}</span>
            </Hint>
          </div>
        ),
      },
      {
        title: '协议',
        dataIndex: 'protocol',
        width: 180,
        render: (value: unknown) => PROTOCOL_LABEL[String(value ?? '')] ?? String(value ?? '-'),
      },
      {
        title: 'client_id',
        dataIndex: 'clientId',
        width: 220,
        render: (value: unknown) =>
          value == null || value === '' ? <span className="nx-faint">-</span> : <span className="nx-mono">{String(value)}</span>,
      },
      {
        title: '授权模式',
        dataIndex: 'authorizationMode',
        width: 110,
        render: (value: unknown) =>
          AUTHORIZATION_MODE_OPTIONS.find((item) => item.value === value)?.label.split('（')[0] ?? String(value ?? '-'),
      },
      {
        title: 'SSO 发起方',
        dataIndex: 'ssoInitiation',
        width: 110,
        render: (value: unknown) => String(value ?? '-'),
      },
      {
        title: '门户',
        dataIndex: 'visibleInPortal',
        width: 80,
        // 门户页（个人中心 → 我的应用）按这个标记筛选，另外还要过启用与授权判定
        render: (value: unknown) => (value === true ? '展示' : '隐藏'),
      },
      {
        title: '状态',
        dataIndex: 'status',
        width: 90,
        render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={APP_STATUS_MAP} />,
      },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, render: timeCell },
      {
        title: '操作',
        key: '__actions',
        fixed: 'right',
        width: canWrite ? 460 : 260,
        render: (_: unknown, record) => {
          const initiateHref = idpInitiateHref(record);
          return (
            <Space size={2} wrap>
              <Button type="link" size="small" onClick={() => void openDetail(record)}>
                详情
              </Button>
              {/* 用量是聚合计数，不比详情更敏感，因此与「详情」同为 app:read，不再加一道权限 */}
              <Button
                type="link"
                size="small"
                onClick={() => setUsageTarget({ id: record.id, code: record.code, name: record.name })}
              >
                用量
              </Button>
              {/* 读的是同一份应用配置，只是换成接入方视角排版，因此与「详情」同为 app:read */}
              <Button
                type="link"
                size="small"
                onClick={() => setOnboardingTarget({ id: record.id, code: record.code, name: record.name })}
              >
                接入指引
              </Button>
              {initiateHref ? (
                <Button type="link" size="small" href={initiateHref} target="_blank" rel="noreferrer">
                  单点登录
                </Button>
              ) : null}
              {canWrite ? (
                <>
                  <Button type="link" size="small" loading={opening} onClick={() => void openEdit(record)}>
                    编辑
                  </Button>
                  {CREDENTIAL_PROTOCOLS.has(String(record.protocol)) ? (
                    <Button type="link" size="small" onClick={() => setRotateTarget(record)}>
                      轮换密钥
                    </Button>
                  ) : null}
                  {record.status === 'ACTIVE' ? (
                    <Button type="link" size="small" onClick={() => setStatusTarget({ row: record, status: 'DISABLED' })}>
                      停用
                    </Button>
                  ) : null}
                  {record.status === 'DISABLED' ? (
                    <Button type="link" size="small" onClick={() => setStatusTarget({ row: record, status: 'ACTIVE' })}>
                      启用
                    </Button>
                  ) : null}
                  {record.status !== 'ARCHIVED' ? (
                    <Button type="link" size="small" danger onClick={() => setStatusTarget({ row: record, status: 'ARCHIVED' })}>
                      归档
                    </Button>
                  ) : null}
                </>
              ) : null}
              {canDelete ? (
                <ConfirmAction
                  title="确认删除该应用？"
                  description="删除后该应用的 SSO 立即失效，已签发的令牌无法再通过校验。"
                  onConfirm={async () => {
                    await del(`/api/v1/apps/${record.id}`);
                    toastSuccess('已删除');
                    await table.reload();
                  }}
                >
                  删除
                </ConfirmAction>
              ) : null}
            </Space>
          );
        },
      },
    ];
    return built;
    // table.reload 由 usePagedTable 用 useCallback 稳定持有
  }, [canWrite, canDelete, opening, table]);

  const detailInitiateHref = detail ? idpInitiateHref(detail) : null;

  const detailItems = detail
      ? [
        { label: '应用 ID', value: detail.id },
        { label: '应用编码', value: detail.code },
        { label: '协议', value: PROTOCOL_LABEL[String(detail.protocol ?? '')] ?? detail.protocol },
        ...(DIRECT_TOKEN_PROTOCOLS.has(String(detail.protocol ?? ''))
            ? [
              {
                label: 'JWT 直发端点',
                value: (
                  <span className="nx-mono" style={{ wordBreak: 'break-all' }}>
                    POST /api/v1/apps/{detail.code}/jwt
                  </span>
                ),
              },
            ]
            : []),
        { label: '状态', value: <StatusTag value={detail.status ?? null} map={APP_STATUS_MAP} /> },
        // JWT 直发不注册 OAuth2 客户端：这里不留 client_id 与密钥指纹的空行，否则抽屉前半部分
        // 看起来像「密钥还没生成」，而实际是这个协议根本没有客户端
        ...(DIRECT_TOKEN_PROTOCOLS.has(String(detail.protocol ?? ''))
            ? [{ label: '客户端', value: '该协议不注册 OAuth2 客户端：没有 client_id / client_secret' }]
            : [
              { label: 'client_id', value: detail.clientId },
              ...(isDetailPublicClient(detail)
                  ? [{ label: '客户端类型', value: '公共客户端（无密钥，强制 PKCE）' }]
                  : [
                    { label: '密钥指纹', value: detail.secretFingerprint },
                    { label: '密钥更新时间', value: detail.secretUpdatedAt },
                    { label: '上一个密钥指纹', value: detail.previousSecretFingerprint },
                    { label: '上一个密钥过期时间', value: detail.previousSecretExpireAt },
                  ]),
            ]),
        ...(CREDENTIAL_PROTOCOLS.has(String(detail.protocol ?? ''))
            ? [
              {
                label: '每分钟请求上限',
                value: readSeconds(detail.config?.rateLimitRpm) ? readSeconds(detail.config?.rateLimitRpm) : '不限',
              },
            ]
            : []),
        { label: 'SAML SP ID', value: detail.samlSpId },
        {
          label: 'IdP-Initiated 入口',
          value: detailInitiateHref ? (
            <Typography.Link href={detailInitiateHref} target="_blank" rel="noreferrer">
              <span className="nx-mono">{detailInitiateHref}</span>
            </Typography.Link>
          ) : (
            <span className="nx-faint">
              未开放：需要协议为 SAML 2.0、状态为启用，且「SSO 发起方」为 IDP 或 BOTH
            </span>
          ),
        },
        { label: 'CAS 服务 ID', value: detail.casServiceId },
        { label: 'MFA 策略 ID', value: detail.mfaPolicyId },
        {
          label: '开通同步',
          value:
            detail.provisioningEnabled === true ? (
              <Space size={8}>
                <span>已启用</span>
                <Link to={`/sso/apps/${detail.id}/provisioning`}>查看投递日志</Link>
              </Space>
            ) : (
              '未启用'
            ),
        },
        { label: '门户排序', value: detail.sortNo },
        { label: '应用主页', value: detail.homeUrl },
        { label: '描述', value: detail.description },
        { label: '创建人', value: detail.createdBy },
        { label: '更新人', value: detail.updatedBy },
        { label: '创建时间', value: detail.createdAt },
      ]
    : [];

  return (
    <PageContainer
      title="应用"
      description="接入应用"
      extra={
        canWrite ? (
          <Button type="primary" onClick={openCreate}>
            新增应用
          </Button>
        ) : null
      }
    >
      <Toolbar>
        <Input.Search
          allowClear
          placeholder="名称 / 编码 / client_id"
          style={{ width: 220 }}
          value={filters.keyword ?? ''}
          onChange={(event) => setFilters({ ...filters, keyword: event.target.value })}
          onSearch={() => table.setQuery(filters)}
        />
        <Select
          allowClear
          placeholder="协议"
          style={{ width: 200 }}
          options={PROTOCOL_OPTIONS}
          value={filters.protocol}
          onChange={(value) => setFilters({ ...filters, protocol: value })}
        />
        <Select
          allowClear
          placeholder="状态"
          style={{ width: 140 }}
          options={STATUS_OPTIONS}
          value={filters.status}
          onChange={(value) => setFilters({ ...filters, status: value })}
        />
        <Select
          allowClear
          placeholder="授权模式"
          style={{ width: 160 }}
          options={AUTHORIZATION_MODE_OPTIONS.map((item) => ({ label: item.label.split('（')[0], value: item.value }))}
          value={filters.authorizationMode}
          onChange={(value) => setFilters({ ...filters, authorizationMode: value })}
        />
        <Input
          allowClear
          placeholder="分类"
          style={{ width: 140 }}
          value={filters.category ?? ''}
          onChange={(event) => setFilters({ ...filters, category: event.target.value })}
          onPressEnter={() => table.setQuery(filters)}
        />
        {isPlatformAdmin ? (
          /* 平台级应用（tenant_id = 0）不属于任何租户，不主动切范围就永远看不到它们 */
          <TenantSelect
            platform
            style={{ width: 200 }}
            placeholder="归属（默认本租户）"
            value={filters.tenantId}
            onChange={(next) => setFilters({ ...filters, tenantId: next })}
          />
        ) : null}
        <Button onClick={() => table.setQuery(filters)}>查询</Button>
        <Button
          onClick={() => {
            setFilters({});
            table.resetQuery();
          }}
        >
          重置
        </Button>
      </Toolbar>

      <DataTable<AppRow>
        source={{
          records: table.records,
          loading: table.loading,
          pagination: table.pagination,
          error: table.error,
          onRetry: table.reload,
        }}
        columns={columns}
      />

      <Modal
        title={editing?.mode === 'create' ? '新增应用' : '编辑应用'}
        open={editing !== null}
        onCancel={() => setEditing(null)}
        onOk={() => void submit()}
        confirmLoading={saving}
        okText="保存"
        cancelText="取消"
        width={860}
        destroyOnHidden
        mask={{ closable: false }}
      >
        {initial ? (
          /* 不给 initialValues：值由上面的 useLayoutEffect 写入，留在 FormStore 里会被下次打开 merge 回来 */
          <Form<AppFormValues> form={form} layout="vertical">
            {editing?.mode === 'create' ? (
              <Form.Item
                label="从模板接入"
                tooltip="预填协议、授权类型、scope、客户端认证方式与 PKCE / 同意页开关。回调地址不会自动填，需按应用官方文档核对后自己填"
              >
                <Select
                  allowClear
                  showSearch
                  optionFilterProp="label"
                  placeholder={templateCatalog.loading ? '模板加载中…' : '可选：选一个模板预填协议参数'}
                  loading={templateCatalog.loading}
                  value={templateCode ?? undefined}
                  options={templateOptions}
                  onChange={(value) => applyTemplate(value as string | undefined)}
                  notFoundContent={templateCatalog.error ? '模板目录加载失败' : '暂无模板'}
                />
                {templateCatalog.error ? (
                  <div style={{ marginTop: 4 }}>
                    <Hint>模板目录加载失败：{templateCatalog.error}。不影响从空白填完表单。</Hint>
                    <Button type="link" size="small" style={{ paddingInline: 4 }} onClick={templateCatalog.reload}>
                      重试
                    </Button>
                  </div>
                ) : null}
                {selectedTemplate ? (
                  <div style={{ marginTop: 4 }}>
                    {selectedTemplate.description ? <Hint>{selectedTemplate.description}</Hint> : null}
                    {(selectedTemplate.notes ?? []).map((note) => (
                      <div key={note}>
                        <Hint>· {note}</Hint>
                      </div>
                    ))}
                    {(selectedTemplate.redirectUriHints ?? []).length > 0 ? (
                      <div style={{ marginTop: 4 }}>
                        <Hint>
                          回调地址线索 —— 需按该应用官方 SSO 文档核对后，自己填进下方「回调地址白名单」：
                        </Hint>
                        {(selectedTemplate.redirectUriHints ?? []).map((hint) => (
                          <div key={hint}>
                            <Typography.Text code copyable={{ text: hint }} style={{ fontSize: 12 }}>
                              {hint}
                            </Typography.Text>
                          </div>
                        ))}
                      </div>
                    ) : null}
                  </div>
                ) : null}
              </Form.Item>
            ) : null}
            <Row gutter={16}>
              <Col span={12}>
                <Form.Item
                  name="code"
                  label="应用编码"
                  tooltip="租户内唯一，字母或数字开头，可含下划线与中划线"
                  rules={[
                    { required: true, message: '请填写应用编码' },
                    { pattern: /^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$/, message: '只能包含字母、数字、下划线与中划线' },
                  ]}
                >
                  <Input placeholder="crm-web" disabled={editing?.mode === 'edit'} />
                </Form.Item>
              </Col>
              <Col span={12}>
                <Form.Item name="name" label="应用名称" rules={[{ required: true, message: '请填写应用名称' }]}>
                  <Input placeholder="客户关系管理系统" />
                </Form.Item>
              </Col>
              {editing?.mode === 'create' && isPlatformAdmin ? (
                <Col span={12}>
                  <Form.Item
                    name="tenantId"
                    label="归属租户"
                    tooltip="只在创建时生效，建好后不能改。留空归当前租户；选「平台级共享」（tenant_id = 0）可调用目录同步 /open/v1/directory/**。留在当前租户时，需平台管理员在「开放 API 授权」里按数据集勾选 directory:<数据集>:read（通配 * 不含这些码）"
                  >
                    <TenantSelect platform placeholder="留空 = 当前租户" />
                  </Form.Item>
                </Col>
              ) : null}
              <Col span={12}>
                <Form.Item name="protocol" label="协议" rules={[{ required: true, message: '请选择协议' }]}>
                  <Select options={PROTOCOL_OPTIONS} />
                </Form.Item>
              </Col>
              {/* JWT 协议不注册授权服务器客户端，client_id 列对它是纯噪音；
                  历史值不丢：formValuesOf 仍回填、toPayload 仍会把它原样提交 */}
              {isDirectToken ? null : (
                <Col span={12}>
                  <Form.Item
                    name="clientId"
                    label="client_id"
                    tooltip="留空则自动生成 nxi_ 前缀随机值。建好之后不要再改，改了会让已签发的令牌全部失效"
                  >
                    <Input className="nx-mono" placeholder="留空自动生成" />
                  </Form.Item>
                </Col>
              )}
              {protocol === 'SAML2' ? (
                <Col span={12}>
                  <Form.Item
                    name="samlSpId"
                    label="SAML SP 配置"
                    tooltip="断言的收件人、签名与属性映射都取自这条 SP 注册项"
                  >
                    <Select
                      allowClear
                      showSearch
                      optionFilterProp="label"
                      placeholder="选择已登记的 SP"
                      options={spOptions.map((item) => ({
                        label: `${item.name ?? '-'}（${item.entityId ?? item.id}）`,
                        value: item.id,
                      }))}
                    />
                  </Form.Item>
                </Col>
              ) : null}
              {protocol === 'CAS' ? (
                <Col span={12}>
                  <Form.Item name="casServiceId" label="CAS 服务" tooltip="service 参数必须命中该服务的正则才会发票">
                    <Select
                      allowClear
                      showSearch
                      optionFilterProp="label"
                      placeholder="选择已登记的 CAS 服务"
                      options={casOptions.map((item) => ({
                        label: `${item.name ?? '-'}（${item.serviceUrlPattern ?? item.id}）`,
                        value: item.id,
                      }))}
                    />
                  </Form.Item>
                </Col>
              ) : null}
              <Col span={12}>
                <Form.Item
                  name="authorizationMode"
                  label="授权模式"
                  tooltip="决定「谁能登进这个应用」，而不是「谁能操作它」。SAML 两条、OIDC 授权码、CAS、Forward Auth 共用同一份判定；设备码流程不在其中。"
                  extra={authorizationModeNote}
                >
                  <Select allowClear options={AUTHORIZATION_MODE_OPTIONS} />
                </Form.Item>
              </Col>
              <Col span={12}>
                <Form.Item name="ssoInitiation" label="SSO 发起方">
                  <Select allowClear options={SSO_INITIATION_OPTIONS} />
                </Form.Item>
              </Col>
              <Col span={12}>
                <Form.Item
                  name="mfaPolicyId"
                  label="MFA 策略"
                  tooltip="绑定后该应用使用该策略（已停用的策略不会执行，会回落到租户默认）；不绑定则按 租户默认 > 平台默认 > 内置兜底 解析"
                  extra={mfaPolicyNote}
                >
                  {mfaPolicyError == null ? (
                    <Select
                      allowClear
                      showSearch
                      optionFilterProp="label"
                      placeholder="不绑定 MFA 策略"
                      loading={mfaPolicies == null}
                      options={mfaPolicyOptions}
                      notFoundContent={
                        mfaPolicies == null ? (
                          <span className="nx-muted">正在加载 MFA 策略…</span>
                        ) : (
                          <span className="nx-muted">没有匹配的 MFA 策略</span>
                        )
                      }
                    />
                  ) : (
                    <InputNumber style={{ width: '100%' }} min={1} placeholder="留空使用默认" />
                  )}
                </Form.Item>
              </Col>
              <Col span={12}>
                <Form.Item
                  name="homeUrl"
                  label="应用主页"
                  tooltip="三处会读它：「我的应用」门户用作跳转地址（SAML 且允许 IdP 发起时改走平台 initiate 端点）；前端通道登出未填专用端点时回落到它并挂 nexusiam_logout=1；Forward Auth 取其主机名填可信主机名单。留空则门户里该应用只能展示、点不开。"
                >
                  <Input placeholder="https://crm.example.com" />
                </Form.Item>
              </Col>
              <Col span={12}>
                <Form.Item name="logo" label="Logo 地址或资产 ID">
                  <Input placeholder="https://…/logo.png" />
                </Form.Item>
              </Col>
              <Col span={12}>
                <Form.Item name="category" label="分类">
                  <Input placeholder="办公协同" />
                </Form.Item>
              </Col>
              <Col span={6}>
                <Form.Item
                  name="sortNo"
                  label="门户排序"
                  tooltip="「我的应用」门户按该列升序排列，值越小越靠前；同序号按应用 ID 倒序。也随应用列表接口与 SDK 下发，供租户自建门户排序。"
                >
                  <InputNumber style={{ width: '100%' }} min={0} />
                </Form.Item>
              </Col>
              <Col span={3}>
                <Form.Item
                  name="visibleInPortal"
                  label="门户展示"
                  valuePropName="checked"
                  tooltip="关掉后该应用不出现在「我的应用」门户里，也供租户自建门户过滤（GET /api/v1/apps?visibleInPortal=true）。不影响用户能否登录该应用——登录由「授权模式」与应用授权名单决定，直接访问协议端点仍按授权判定。"
                >
                  <Switch />
                </Form.Item>
              </Col>
              <Col span={3}>
                <Form.Item name="provisioningEnabled" label="账号同步" valuePropName="checked" tooltip="开启后按下方 SCIM 参数向应用推送账号">
                  <Switch />
                </Form.Item>
              </Col>
              <Col span={24}>
                <Form.Item
                  name="redirectUrisText"
                  label="回调地址白名单"
                  tooltip={REDIRECT_URI_TOOLTIP}
                  extra={readsProtocolConfig ? REDIRECT_URI_WILDCARD_NOTE : undefined}
                >
                  <Input.TextArea rows={3} className="nx-mono" placeholder={'https://crm.example.com/callback\nhttps://crm.example.com/silent-renew'} />
                </Form.Item>
              </Col>
              <Col span={24}>
                <Form.Item
                  name="postLogoutRedirectUrisText"
                  label="登出后回跳白名单"
                  tooltip="每行一个"
                  extra={readsProtocolConfig ? '允许localhost回环地址' : undefined}
                >
                  <Input.TextArea rows={2} className="nx-mono" placeholder="https://crm.example.com/logged-out" />
                </Form.Item>
              </Col>
              {LOGOUT_ENDPOINT_PROTOCOLS.has(protocol) ? (
                <>
                  <Col span={12}>
                    <Form.Item
                      name="backchannelLogoutUri"
                      label="后端通道登出端点"
                      tooltip="「通知应用登出」"
                      extra="不接受通配地址"
                      rules={[{ validator: (_: unknown, value: unknown) => validateLogoutEndpoint(value) }]}
                    >
                      <Input className="nx-mono" placeholder="https://crm.example.com/backchannel-logout" allowClear />
                    </Form.Item>
                  </Col>
                  <Col span={12}>
                    <Form.Item
                      name="frontchannelLogoutUri"
                      label="前端通道登出端点"
                      tooltip="控制浏览器跳转，应用据此清除本地会话。"
                      extra="留空回落应用主页，并携带nexusiam_logout=1，不接受通配地址。"
                      rules={[{ validator: (_: unknown, value: unknown) => validateLogoutEndpoint(value) }]}
                    >
                      <Input className="nx-mono" placeholder="https://crm.example.com/frontchannel-logout" allowClear />
                    </Form.Item>
                  </Col>
                </>
              ) : null}
              <Col span={24}>
                {readsProtocolConfig ? (
                  <SectionPanel
                    title="协议参数"
                    description=""
                  >
                    <Row gutter={16}>
                      <Col span={24}>
                        <Form.Item
                          name="grantTypes"
                          label="授权类型"
                          dependencies={['redirectUrisText']}
                          extra={`留空按协议取默认值：${defaultGrantTypesOf(protocol)}`}
                          rules={[
                            {
                              // 后端保存时会直接拒绝「授权码模式却没有任何具体回调地址」的应用：
                              // 授权服务器按完整字符串精确匹配，通配地址永远匹配不上，
                              // 注册进去就是一个换不到令牌的客户端
                              validator: (_: unknown, value: unknown) => {
                                if (!effectiveGrantTypes(protocol, readStringList(value)).includes('authorization_code')) {
                                  return Promise.resolve();
                                }
                                const concrete = linesOf(form.getFieldValue('redirectUrisText')).filter(
                                  (uri) => !uri.startsWith('*.'),
                                );
                                return concrete.length === 0
                                  ? Promise.reject(new Error('授权码模式需要至少一个回调地址'))
                                  : Promise.resolve();
                              },
                            }
                          ]}
                        >
                          <Select
                            mode="multiple"
                            options={GRANT_TYPE_OPTIONS}
                            maxTagCount="responsive"
                            placeholder={defaultGrantTypesOf(protocol)}
                          />
                        </Form.Item>
                      </Col>
                      <Col span={24}>
                        <Form.Item
                          name="scopes"
                          label="授权范围 scopes"
                          tooltip="回车、逗号或空格分隔"
                          extra="默认openid profile email phone"
                          rules={[SCOPES_RULE]}
                        >
                          <Select
                            mode="tags"
                            options={SCOPE_OPTIONS}
                            tokenSeparators={[',', ' ']}
                            maxTagCount="responsive"
                            placeholder="openid profile email phone"
                          />
                        </Form.Item>
                      </Col>
                      <Col span={24}>
                        <Form.Item
                            name="clientAuthenticationMethods"
                            label="客户端认证方式"
                            extra="默认client_secret_basic + client_secret_post"
                            rules={[
                              {
                                validator: (_, value) => {
                                  const methods = readStringList(value).map((item: string) => item.toLowerCase());
                                  if (methods.includes('none') && methods.length > 1) {
                                    return Promise.reject(
                                        new Error('none（公共客户端）不能与 client_secret_basic / client_secret_post 混用'),
                                    );
                                  }
                                  return Promise.resolve();
                                },
                              },
                            ]}
                        >
                          <Select
                              mode="multiple"
                              options={CLIENT_AUTH_METHOD_OPTIONS}
                              maxTagCount="responsive"
                              placeholder="client_secret_basic + client_secret_post"
                          />
                        </Form.Item>
                        {isPublicClient ? (
                            <Alert
                                type="info"
                                showIcon
                                style={{ marginTop: -8, marginBottom: 16 }}
                                title="公共客户端模式"
                                description=""
                            />
                        ) : null}
                      </Col>
                      {TTL_FIELDS.map((field) => (
                        <Col span={12} key={field.name}>
                          <Form.Item
                            name={field.name}
                            label={field.label}
                            extra={field.applies}
                            rules={[
                              {
                                type: 'number',
                                min: field.min,
                                max: field.max,
                                message: `${field.label}允许范围是 ${field.min} 到 ${field.max} 秒`,
                              },
                            ]}
                          >
                            <InputNumber
                              style={{ width: '100%' }}
                              min={field.min}
                              max={field.max}
                              precision={0}
                              suffix="秒"
                              placeholder={`默认 ${field.fallback}`}
                            />
                          </Form.Item>
                        </Col>
                      ))}
                      <Col span={12}>
                        <Form.Item
                            name="requireProofKey"
                            label="强制 PKCE"
                            valuePropName="checked"
                            extra={isPublicClient
                                ? '公共客户端强制开启，不可关闭。'
                                : '浏览器里的 SPA 与移动端这类公共客户端建议开启：开启后没有 code_challenge 的授权请求一律拒绝。'}
                        >
                          <Switch disabled={isPublicClient} />
                        </Form.Item>
                      </Col>
                      <Col span={12}>
                        <Form.Item
                          name="requireAuthorizationConsent"
                          label="展示授权同意页"
                          valuePropName="checked"
                          extra="默认开启"
                        >
                          <Switch />
                        </Form.Item>
                      </Col>
                      <Col span={12}>
                        <Form.Item
                          name="rateLimitRpm"
                          label="每分钟请求上限"
                          tooltip="只统计本应用的协议端点：令牌、内省、吊销、授权、设备码。与租户级 API 配额是「与」的关系，先达到哪一道上限即按该道拒绝"
                          extra="留空或 0 即不限。使异常高频的接入方只耗尽其自身额度，而不占用整个租户的 API 配额。改动立即生效。"
                          rules={[
                            {
                              type: 'number',
                              min: 0,
                              max: RATE_LIMIT_RPM_MAX,
                              message: `每分钟请求上限允许范围是 0 到 ${RATE_LIMIT_RPM_MAX}`,
                            },
                          ]}
                        >
                          <InputNumber
                            style={{ width: '100%' }}
                            min={0}
                            max={RATE_LIMIT_RPM_MAX}
                            precision={0}
                            suffix="次/分"
                            placeholder="0 = 不限"
                          />
                        </Form.Item>
                      </Col>
                      <Col span={24}>
                        <SubSourceField value={subSource} />
                      </Col>
                      <Col span={24}>
                        <ClaimCatalogFailure error={claimCatalog.error} reload={claimCatalog.reload} />
                        <AlwaysSentClaims claims={claimCatalog.catalog?.defaultClaims ?? []} registeredScopes={registeredScopes} />
                      </Col>
                      <Col span={24}>
                        <Form.Item
                          name="idTokenExtraClaims"
                          label="id_token 追加声明"
                          extra=""
                          rules={[extraClaimsRule(claimCatalog.catalog, 'id_token 追加声明', 'id_token')]}
                        >
                          <ClaimSelect
                            catalog={claimCatalog.catalog}
                            loading={claimCatalog.loading}
                            tokenType="id_token"
                            registeredScopes={registeredScopes}
                            placeholder="不追加"
                          />
                        </Form.Item>
                      </Col>
                      <Col span={24}>
                        <Form.Item
                          name="accessTokenExtraClaims"
                          label="access_token 追加声明"
                          extra=""
                          rules={[extraClaimsRule(claimCatalog.catalog, 'access_token 追加声明', 'access_token')]}
                        >
                          <ClaimSelect
                            catalog={claimCatalog.catalog}
                            loading={claimCatalog.loading}
                            tokenType="access_token"
                            registeredScopes={registeredScopes}
                            placeholder="不追加"
                          />
                        </Form.Item>
                      </Col>
                      <Col span={24}>
                        <UnreadConfigKeys entries={unreadConfig} />
                      </Col>
                    </Row>
                  </SectionPanel>
                ) : isDirectToken ? (
                  <SectionPanel
                    title="JWT 直发"
                    description=""
                  >
                    <Row gutter={16}>
                      <Col span={12}>
                        <Form.Item
                          name="jwtTtlSeconds"
                          label="直发令牌有效期"
                          extra="留空即 3600 秒。每次签发都按这个值算到期时间；已经发出去的令牌不会因为改动而变长。"
                          rules={[
                            {
                              type: 'number',
                              min: JWT_TTL_MIN_SECONDS,
                              max: JWT_TTL_MAX_SECONDS,
                              message: `直发令牌有效期允许范围是 ${JWT_TTL_MIN_SECONDS} 到 ${JWT_TTL_MAX_SECONDS} 秒`,
                            },
                          ]}
                        >
                          <InputNumber
                            style={{ width: '100%' }}
                            min={JWT_TTL_MIN_SECONDS}
                            max={JWT_TTL_MAX_SECONDS}
                            precision={0}
                            suffix="秒"
                            placeholder={`默认 ${JWT_TTL_DEFAULT_SECONDS}`}
                          />
                        </Form.Item>
                      </Col>
                      <Col span={24}>
                        <SubSourceField value={subSource} />
                      </Col>
                      <Col span={24}>
                        <Alert
                          type="info"
                          showIcon
                          style={{ marginBottom: 16 }}
                          title=""
                          description=""
                        />
                      </Col>
                      <Col span={24}>
                        <JwtIntegrationGuide code={watchedCode} />
                      </Col>
                      <Col span={24}>
                        <div style={{ marginTop: 16 }}>
                          <UnreadConfigKeys entries={unreadConfig} />
                        </div>
                      </Col>
                    </Row>
                  </SectionPanel>
                ) : (
                  <SectionPanel title="协议参数" description="该协议不读取协议参数">
                    <Hint>
                      {configNote.text}
                      {configNote.to ? (
                        <>
                          {' '}
                          请在 <Link to={configNote.to}>{configNote.link}</Link> 里配置。
                        </>
                      ) : null}
                    </Hint>
                    <div style={{ marginTop: 12 }}>
                      <UnreadConfigKeys entries={unreadConfig} />
                    </div>
                  </SectionPanel>
                )}
              </Col>
              <Col span={24}>
                <Form.Item
                  name="provisioningConfigText"
                  label="SCIM 开通参数"
                  tooltip="JSON 对象"
                  rules={[jsonRule('SCIM 开通参数', 'object')]}
                >
                  <Input.TextArea rows={4} className="nx-mono" placeholder='{"endpoint":"https://crm.example.com/scim/v2","bearerToken":"…"}' />
                </Form.Item>
              </Col>
              <Col span={24}>
                <Form.Item name="description" label="描述">
                  <Input.TextArea rows={2} maxLength={512} showCount />
                </Form.Item>
              </Col>
            </Row>
          </Form>
        ) : null}
      </Modal>

      <Modal
        title="客户端密钥"
        open={secret !== null}
        onCancel={() => setSecret(null)}
        footer={
          <Space size={8}>
            {/* 取得密钥后的下一步是到对接系统中配置；这里直接提供指引入口，无需返回列表查找对应按钮 */}
            {secret?.appId ? (
              <Button
                onClick={() => {
                  const appId = secret.appId as number;
                  const row = table.records.find((item) => item.id === appId);
                  const next = { id: appId, code: row?.code ?? secret.code, name: row?.name };
                  setSecret(null);
                  setOnboardingTarget(next);
                }}
              >
                下一步：接入指引
              </Button>
            ) : null}
            <Button type="primary" onClick={() => setSecret(null)}>
              我已保存
            </Button>
          </Space>
        }
        mask={{ closable: false }}
        // Esc 也是关闭，而且比点遮罩更容易误触：明文关掉就取不回来，只能重新轮换
        keyboard={false}
        destroyOnHidden
      >
        <Alert
          type="warning"
          showIcon
          title="明文只展示一次"
          description="关闭本窗口后无法再取回明文，只能重新轮换。请立即复制并妥善保管。"
          style={{ marginBottom: 16 }}
        />
        <KeyValue
          columns={1}
          items={[
            { label: '应用编码', value: secret?.code },
            { label: 'client_id', value: <span className="nx-mono">{secret?.clientId}</span> },
            {
              label: 'client_secret',
              value: (
                <Typography.Paragraph copyable={{ text: secret?.clientSecret }} style={{ marginBottom: 0 }}>
                  <span className="nx-mono" style={{ wordBreak: 'break-all' }}>
                    {secret?.clientSecret}
                  </span>
                </Typography.Paragraph>
              ),
            },
            { label: '密钥指纹', value: secret?.secretFingerprint },
          ]}
        />
      </Modal>

      <Modal
        title="轮换客户端密钥"
        open={rotateTarget !== null}
        onCancel={() => setRotateTarget(null)}
        onOk={() => void rotate()}
        confirmLoading={rotating}
        okText="立即轮换"
        okButtonProps={{ danger: true }}
        cancelText="取消"
        destroyOnHidden
        mask={{ closable: false }}
      >
        <Alert
          type="warning"
          showIcon
          title="轮换后旧密钥进入宽限期"
          description="宽限期内新旧密钥都能通过校验，便于应用侧灰度切换；宽限期结束后旧密钥立即失效。"
          style={{ marginBottom: 16 }}
        />
        <Space orientation="vertical" style={{ width: '100%' }} size={12}>
          <div>
            <Hint>应用</Hint>
            <div>{rotateTarget?.name}</div>
          </div>
          <div>
            <Hint>旧密钥宽限天数</Hint>
            <InputNumber
              style={{ width: '100%', marginTop: 4 }}
              min={0}
              max={90}
              value={rotateGraceDays}
              onChange={(value) => setRotateGraceDays(value)}
            />
          </div>
          <div>
            <Hint>轮换原因（写入审计）</Hint>
            <Input.TextArea
              rows={2}
              style={{ marginTop: 4 }}
              value={rotateReason}
              onChange={(event) => setRotateReason(event.target.value)}
              placeholder="如：定期轮换 / 疑似泄露"
            />
          </div>
        </Space>
      </Modal>

      <Modal
        title="变更应用状态"
        open={statusTarget !== null}
        onCancel={() => setStatusTarget(null)}
        onOk={() => void changeStatus()}
        confirmLoading={statusSaving}
        okText="确认"
        okButtonProps={{ danger: statusTarget?.status !== 'ACTIVE' }}
        cancelText="取消"
        destroyOnHidden
        mask={{ closable: false }}
      >
        <Space orientation="vertical" style={{ width: '100%' }} size={12}>
          <div>
            <Hint>应用</Hint>
            <div>{statusTarget?.row.name}</div>
          </div>
          <div>
            <Hint>目标状态</Hint>
            <div style={{ marginTop: 4 }}>
              <StatusTag value={statusTarget?.status ?? null} map={APP_STATUS_MAP} />
            </div>
          </div>
          {statusTarget?.status === 'ARCHIVED' ? (
            <Alert type="warning" showIcon title="归档后无法再改回启用或停用。" />
          ) : null}
          {statusTarget?.status !== 'ACTIVE' ? (
            <div>
              <Hint>原因（写入审计）</Hint>
              <Input.TextArea
                rows={2}
                style={{ marginTop: 4 }}
                value={statusReason}
                onChange={(event) => setStatusReason(event.target.value)}
                placeholder="停用 / 归档的业务原因"
              />
            </div>
          ) : null}
        </Space>
      </Modal>

      <Drawer
        title="应用详情"
        size={720}
        open={detail !== null}
        onClose={() => setDetail(null)}
        destroyOnHidden
        loading={detailLoading}
        extra={
          /* 投递日志是运行台账：未开启账号同步的应用也可能有历史记录（关掉后不再新增），
             所以入口不看 provisioningEnabled，只按 app:read 可见性交给路由层 */
          detail ? (
            <Link to={`/sso/apps/${detail.id}/provisioning`}>
              <Button>开通投递日志</Button>
            </Link>
          ) : null
        }
      >
        {detail ? (
          <>
            <KeyValue items={detailItems} columns={2} />
            <div style={{ marginTop: 20 }}>
              <Hint>回调地址白名单</Hint>
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={detail.redirectUris ?? []} maxHeight={140} />
              </div>
            </div>
            <div style={{ marginTop: 16 }}>
              <Hint>登出后回跳白名单</Hint>
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={detail.postLogoutRedirectUris ?? []} maxHeight={140} />
              </div>
            </div>
            <div style={{ marginTop: 16 }}>
              <Hint>协议参数</Hint>
              {CREDENTIAL_PROTOCOLS.has(String(detail.protocol)) ? null : DIRECT_TOKEN_PROTOCOLS.has(
                  String(detail.protocol),
                ) ? (
                <Hint>
                  该协议不签发客户端凭据
                </Hint>
              ) : LOGOUT_ENDPOINT_PROTOCOLS.has(
                  String(detail.protocol),
                ) ? (
                <Hint>
                  该协议不签发客户端凭据
                </Hint>
              ) : (
                <Hint>该协议不读取协议参数</Hint>
              )}
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={detail.config ?? {}} />
              </div>
            </div>
            <div style={{ marginTop: 16 }}>
              <Hint>SCIM 开通参数</Hint>
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={detail.provisioningConfig ?? {}} />
                <Hint>
                  bearerToken 是下游 SCIM 端点的静态凭据
                </Hint>
              </div>
            </div>
          </>
        ) : null}
      </Drawer>

      <AppUsageDrawer target={usageTarget} onClose={() => setUsageTarget(null)} />
      <AppOnboardingDrawer target={onboardingTarget} onClose={() => setOnboardingTarget(null)} />
    </PageContainer>
  );
}

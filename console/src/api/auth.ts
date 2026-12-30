import { del, get, post } from './client';

/** com.nexusiam.auth.dto.LoginResult 的 status 取值 */
export const LoginStatus = {
  SUCCESS: 'SUCCESS',
  MFA_REQUIRED: 'MFA_REQUIRED',
  PASSWORD_EXPIRED: 'PASSWORD_EXPIRED',
  MUST_CHANGE_PASSWORD: 'MUST_CHANGE_PASSWORD',
} as const;

export type LoginStatusValue = (typeof LoginStatus)[keyof typeof LoginStatus];

/** com.nexusiam.auth.dto.CurrentUserVO */
export interface CurrentUser {
  id: number;
  tenantId: number;
  tenantCode?: string;
  tenantName?: string;
  username: string;
  displayName?: string;
  email?: string;
  /**
   * 邮箱/手机号是否已验证。缺省不等于 false：后端读不到用户行时会整体省略这两个字段，
   * 界面据此显示「未知」，而不是把已验证的地址标成「未验证」。
   */
  emailVerified?: boolean;
  mobile?: string;
  /** 手机号国家码，与 mobile 分列存储；绑定弹窗用它回填当前前缀 */
  mobileCountryCode?: string;
  mobileVerified?: boolean;
  avatar?: string;
  locale?: string;
  status?: string;
  principalType?: string;
  primaryOrgId?: number;
  primaryOrgName?: string;
  orgIds?: number[];
  roleCodes?: string[];
  permissionCodes?: string[];
  groupCodes?: string[];
  platformAdmin?: boolean;
  tenantAdmin?: boolean;
  /**
   * 平台管理员切换中的目标租户，与 {@link tenantId} 刻意分开：后者是账号真正的归属租户，
   * 决定了会话 Cookie 名、令牌声明与登出，切换不改它一个字节。
   * 未切换时后端整体省略这两个字段。
   */
  actingTenantId?: number | null;
  actingTenantCode?: string | null;
  mfaEnabled?: boolean;
  mfaFactors?: string;
  mustChangePassword?: boolean;
  passwordExpired?: boolean;
  sessionId?: string;
  loginIp?: string;
  lastLoginAt?: string;
  sessionExpireAt?: string;
}

/** com.nexusiam.auth.dto.LoginRequest */
export interface LoginRequest {
  loginId: string;
  password: string;
  rememberMe?: boolean;
  deviceFingerprint?: string;
  appId?: number;
  captchaToken?: string;
  captchaCode?: string;
  locale?: string;
}

/** com.nexusiam.auth.dto.LoginResult */
export interface LoginResult {
  status: LoginStatusValue;
  mfaToken?: string;
  mfaTokenExpiresIn?: number;
  availableFactors?: string[];
  preferredFactor?: string;
  mfaReason?: string;
  user?: CurrentUser;
  sessionId?: string;
  sessionExpireAt?: string;
  riskLevel?: string;
  riskExplain?: string;
  passwordChangeToken?: string;
}

export interface MfaChallengeRequest {
  mfaToken: string;
  factor: string;
  forceResend?: boolean;
  deviceFingerprint?: string;
}

export interface MfaVerifyRequest {
  mfaToken: string;
  factor: string;
  code?: string;
  credentialId?: string;
  authenticatorResponseJson?: string;
  challengeId?: string;
  deviceFingerprint?: string;
}

export interface MagicLinkRequest {
  loginId: string;
  redirectUri?: string;
  deviceFingerprint?: string;
  locale?: string;
}

export interface ChangePasswordRequest {
  newPassword: string;
  /** 登录流程下发的一次性改密票据；有票据时用户还没有会话，身份来自票据本身 */
  passwordChangeToken?: string;
  /** 默认 true：终止该用户的其它会话，发起改密的当前会话保留 */
  revokeOtherSessions?: boolean;
}

/** com.nexusiam.mfa.spi.MfaPort.MfaChallenge */
export interface MfaChallenge {
  challengeId: string;
  factor: string;
  channel?: string;
  /** 脱敏后的目标，如 a***@corp.com / 138****8000 */
  maskedTarget?: string;
  expiresInSeconds: number;
  resendAfterSeconds: number;
  message?: string;
  /** 推送类因子的数字匹配码 */
  numberMatching?: number;
  qrCodeDataUrl?: string;
  /** WebAuthn / Passkey 因子的断言选项，直接传入 navigator.credentials.get */
  publicKeyOptions?: Record<string, unknown>;
}

/** com.nexusiam.brand.spi.BrandPort.BrandView */
export interface BrandConfig {
  tenantId?: number;
  tenantCode?: string;
  platformName?: string;
  shortName?: string;
  slogan?: string;
  copyrightText?: string;
  logoLightUrl?: string;
  logoDarkUrl?: string;
  faviconUrl?: string;
  primaryColor?: string;
  colorScheme?: string;
  loginBackgroundType?: string;
  loginBackgroundValue?: string;
  borderRadius?: number;
  fontFamily?: string;
  /** 内置预设 code；空 = 出厂黑白基线。完整 token 契约在 theme/presets.ts 按此查表 */
  themePreset?: string;
  cssVariables?: Record<string, string>;
  themeTokens?: Record<string, unknown>;
  footerLinks?: FooterLink[];
  customCss?: string;
  customJs?: string;
  customHeadHtml?: string;
  consoleLayout?: string;
}

export interface FooterLink {
  text?: string;
  url?: string;
  target?: string;
}

/** com.nexusiam.brand.spi.BrandPort.LoginPageView */
export interface LoginPageConfig {
  tenantId?: number;
  /** LOGIN / REGISTER / FORGOT / MFA / CONSENT，后端回显实际生效的那一个 */
  pageType?: string;
  /** CENTER_CARD / SPLIT_SCREEN / FULLSCREEN / MINIMAL */
  layout?: string;
  config?: LoginPageSnapshot;
  socialProviders?: SocialProvider[];
  registerFields?: RegisterField[];
  /** PASSWORD / SMS_OTP / EMAIL_OTP / PASSKEY / SOCIAL / ENTERPRISE_SSO / MAGIC_LINK */
  enabledMethods?: string[];
  defaultMethod?: string;
  cssVariables?: Record<string, string>;
  /**
   * 控制台「多语言覆盖」扁平化后的表，键是 `${locale}.${key}`。
   * 门户按当前语言取覆盖文案，取不到就用内置中文。
   */
  i18n?: Record<string, string>;
  allowSelfRegister?: boolean;
  configVersion?: number;
}

/** 门户页面类型，与后端 LoginPageService.PAGE_TYPES 一致 */
export type LoginPageType = 'LOGIN' | 'REGISTER' | 'FORGOT' | 'MFA' | 'CONSENT';

/** LoginPageService.toSnapshot 的输出，登录页所有可见元素开关都在这里 */
export interface LoginPageSnapshot {
  pageType?: string;
  layout?: string;
  splitRatio?: number;
  splitImageAssetId?: number;
  splitImageUrl?: string;
  showLogo?: number;
  showSlogan?: number;
  showBackground?: number;
  showLanguageSwitch?: number;
  showThemeSwitch?: number;
  showFooter?: number;
  titleText?: string;
  subtitleText?: string;
  submitButtonText?: string;
  registerLinkText?: string;
  forgotLinkText?: string;
  enablePassword?: number;
  enablePasskey?: number;
  enableMagicLink?: number;
  enableSmsOtp?: number;
  enableEmailOtp?: number;
  enableSocial?: number;
  enableEnterpriseSso?: number;
  enableCaptcha?: number;
  defaultMethod?: string;
  methodOrder?: string;
  socialProviders?: SocialProvider[];
  registerFields?: RegisterField[];
  allowSelfRegister?: number;
  registerNeedVerify?: number;
  /**
   * 核验通过后是否直接置 ACTIVE：0 / 缺省 = 停在待激活并等待管理员点击「激活」，1 = 注册后可立即登录。
   *
   * 仅在 registerNeedVerify 为 1 时有意义：不核验时账号创建后即为 ACTIVE，该项不生效。
   */
  registerAutoActivate?: number;
  registerCaptcha?: number;
  agreementRequired?: number;
  agreementText?: string;
  agreementLinks?: FooterLink[];
  /** {locale:{key:value}}，后端另有扁平化后的 i18n 字段供门户直接取用 */
  i18nOverrides?: Record<string, Record<string, string>>;
  customCss?: string;
  customJs?: string;
  customHtmlTop?: string;
  customHtmlBottom?: string;
  mobileOptimized?: number;
  loginBackgroundType?: string;
  loginBackgroundValue?: string;
  logoLightUrl?: string;
  logoDarkUrl?: string;
  platformName?: string;
  slogan?: string;
  copyrightText?: string;
  footerLinks?: FooterLink[];
  status?: string;
  configVersion?: number;
}

/**
 * 登录页配置里的一条第三方按钮。
 *
 * 键名与线上一致：管理员在「品牌与登录体验 → 登录页配置 → 第三方登录按钮」中写入
 * nxi_login_page_config.social_providers 的 JSON，以及租户未配置时
 * LoginPageService.availableIdps 从 nxi_upstream_idp 回落生成的结果，均使用这几个键。
 */
export interface SocialProvider {
  /** 指向 nxi_upstream_idp.code；缺少该值时无法发起登录，门户会直接丢弃该条 */
  idpCode?: string;
  label?: string;
  /** 图标名（门户按白名单解析）或图片地址 */
  icon?: string;
  logo?: string;
  sort?: number;
  enabled?: boolean;
}

export interface RegisterField {
  name?: string;
  label?: string;
  /** 七种规范取值：text / email / mobile / password / select / date / textarea，见 pages/login/registerContract */
  type?: string;
  required?: boolean;
  placeholder?: string;
  /**
   * 两种形态都合法：/auth/register-options 下发的恒为 {value,label}；
   * 而 register_fields 列存储的是控制台编辑器的原样输入，候选项为纯文本。
   * 后端 RegisterService.optionsOf 兼容两种形态，前端类型相应放开。
   */
  options?: ({ label?: string; value?: string } | string)[];
}

/** GET /api/v1/auth/register-options：注册页完全由它驱动，前端不写死字段 */
export interface RegisterOptions {
  enabled?: boolean;
  /** enabled 为 false 时的中文原因，门户直接展示，避免出现空白页 */
  disabledReason?: string;
  fields?: RegisterField[];
  needVerify?: boolean;
  /** EMAIL / MOBILE 的子集，由注册字段里出现了哪一个推导 */
  verifyChannels?: string[];
  captcha?: boolean;
  agreementRequired?: boolean;
  agreementText?: string;
  agreementLinks?: FooterLink[];
  titleText?: string;
  submitButtonText?: string;
  loginLinkText?: string;
}

/** POST /api/v1/auth/register */
export interface RegisterRequest {
  username: string;
  password: string;
  email?: string;
  mobile?: string;
  mobileCountryCode?: string;
  displayName?: string;
  /** 管理员自定义的注册字段，键是字段名 */
  extras?: Record<string, unknown>;
  /** 注册邀请码；本页把 invitationCode 配成必填时不可为空 */
  invitationCode?: string;
  verificationCode?: string;
  agreementAccepted?: boolean;
  /** 图形验证码票据，register-options 返回 captcha=true 时必填 */
  captchaToken?: string;
  /** 图中算式的答案，与票据成对提交，服务端核销 */
  captchaCode?: string;
}

export interface RegisterResult {
  userId?: number;
  username?: string;
  /** PENDING_ACTIVATION（需验证）或 ACTIVE */
  status?: string;
  needVerify?: boolean;
  message?: string;
}

/** 品牌 + 登录页配置 + 可用登录方式，登录页渲染完全由它驱动 */
export interface LoginOptions {
  tenantCode?: string;
  tenantId?: number;
  brand?: BrandConfig;
  loginPage?: LoginPageConfig;
  locales?: string[];
  mfaAvailable?: boolean;
  /**
   * 本页面类型是否需要图形验证码，后端按「运维全局开关 + 租户开关」计算后下发。
   *
   * 门户必须只使用该值，不能自行读取 loginPage.config 中的 enableCaptcha：
   * 该列只是租户开关，运维设置 nexusiam.captcha.enabled=false 关闭全局开关后它仍显示为开，
   * 按其渲染会得到一个后端不校验的输入框。
   */
  captchaEnabled?: boolean;
}

/** com.nexusiam.auth.dto.PasskeyLoginRequest */
export interface PasskeyLoginRequest {
  challengeId: string;
  credentialId: string;
  authenticatorResponseJson: string;
  deviceFingerprint?: string;
}

/** com.nexusiam.auth.dto.ForgotPasswordRequest */
export interface ForgotPasswordRequest {
  loginId: string;
  /** EMAIL / SMS，默认 EMAIL */
  channel?: string;
  locale?: string;
}

/** 后端响应恒定，不泄露账号是否存在 */
export interface ForgotPasswordResult {
  sent?: boolean;
  channel?: string;
  ttlSeconds?: number;
}

/** com.nexusiam.identity.dto.TokenPasswordResetRequest */
export interface PasswordResetRequest {
  token: string;
  newPassword: string;
}

/**
 * LoginOrchestrator.requestMagicLink 的返回。
 *
 * sent 恒为 true：账号不存在、没绑邮箱、状态不可用三种情况都回逐字段相同的响应，
 * 任何差异都会变成匿名调用方的账号枚举与状态探测信号，因此调用方不应该按它分支 ——
 * 保留字段只为如实描述契约。
 */
export interface MagicLinkResult {
  sent?: boolean;
  ttlSeconds?: number;
}

/** com.nexusiam.auth.dto.OtpLoginRequest */
export interface OtpLoginRequest {
  loginId: string;
  /** EMAIL / SMS，由登录页上选中的方式决定，缺省 EMAIL */
  channel?: string;
  captchaToken?: string;
  captchaCode?: string;
  deviceFingerprint?: string;
  locale?: string;
}

/** com.nexusiam.auth.dto.OtpLoginVerifyRequest。刻意不含 loginId：身份只来自验证码本身 */
export interface OtpLoginVerifyRequest {
  code: string;
  deviceFingerprint?: string;
}

/**
 * LoginOrchestrator.requestOtpLogin 的返回。
 *
 * 与 {@link MagicLinkResult} 同理，四项全部取自服务端配置，没有一项来自查询到的账号：
 * 账号不存在、未绑定该通道、状态不可用、联系方式为脏数据四种情况返回逐字段相同的响应。
 * 因此调用方<b>不应按 sent 分支</b>，保留字段仅为如实描述契约。
 *
 * resendAfterSeconds 用于重发倒计时，取自 nexusiam.login.otp.resend-interval-seconds；
 * 前端固定写 60 时，运维调大间隔后用户会提前点击「重新发送」并触发限流。
 */
export interface OtpLoginResult {
  sent?: boolean;
  channel?: string;
  ttlSeconds?: number;
  resendAfterSeconds?: number;
}

export const authApi = {
  login: (body: LoginRequest) => post<LoginResult>('/api/v1/auth/login', body),
  mfaChallenge: (body: MfaChallengeRequest) => post<MfaChallenge>('/api/v1/auth/mfa/challenge', body),
  /** 推送类因子轮询用；定时调用，失败不弹提示 */
  mfaChallengeStatus: (mfaToken: string, challengeId: string) =>
    get<{ challengeId: string; status: string }>('/api/v1/auth/mfa/challenge-status',
      { mfaToken, challengeId }, { silent: true }),
  mfaVerify: (body: MfaVerifyRequest) => post<LoginResult>('/api/v1/auth/mfa/verify', body),
  magicLink: (body: MagicLinkRequest) => post<MagicLinkResult>('/api/v1/auth/magic-link', body),
  magicLinkVerify: (token: string) => post<LoginResult>('/api/v1/auth/magic-link/verify', { token }),
  /** 申请登录验证码。响应恒定，sent=true 不代表账号一定存在，不要按它分支 */
  otpLogin: (body: OtpLoginRequest) => post<OtpLoginResult>('/api/v1/auth/otp-login', body),
  otpLoginVerify: (body: OtpLoginVerifyRequest) =>
    post<LoginResult>('/api/v1/auth/otp-login/verify', body),
  passkeyOptions: () => post<MfaChallenge>('/api/v1/auth/passkey/options'),
  passkeyVerify: (body: PasskeyLoginRequest) => post<LoginResult>('/api/v1/auth/passkey/verify', body),
  /** 申请口令重置令牌，后端响应恒定，不代表账号一定存在 */
  forgotPassword: (body: ForgotPasswordRequest) =>
    post<ForgotPasswordResult>('/api/v1/auth/password/forgot', body),
  /** 凭邮件/短信里的令牌设置新口令；成功后自动锁定会被一并解除 */
  resetPassword: (body: PasswordResetRequest) =>
    post<void>('/api/v1/one-time-tokens/password-reset', body),
  /**
   * 自助登出。刻意不带 reason：后端已移除该查询参数。
   *
   * <p>自助登出没有可选原因，允许前端选择原因即允许其向
   * {@code nxi_session.logout_reason} 这条审计可见的列写入 {@code ADMIN} / {@code HIJACK}。
   * 该参数也不生效：词表外的值一律被后端静默回落为 {@code USER}。</p>
   */
  logout: () => post<void>('/api/v1/auth/logout'),
  me: () => get<CurrentUser>('/api/v1/auth/me', undefined, { silent: true }),
  changePassword: (body: ChangePasswordRequest) => post<void>('/api/v1/auth/password/change', body),
  /**
   * pageType 缺省 LOGIN；注册页传 REGISTER、找回密码传 FORGOT、二段认证传 MFA。
   *
   * 恒定显式带上 pageType（而不是省略由后端取默认值）：BrandProvider 与
   * useLoginPage('LOGIN') 需要同一份配置，参数一致时 api/client.ts 的并发 GET 合并
   * 才会将其合并为一次请求，否则首屏会请求两次 login-options。
   */
  loginOptions: (pageType: LoginPageType = 'LOGIN') =>
    get<LoginOptions>('/api/v1/auth/login-options', { pageType }, { silent: true }),
  /** 注册页渲染契约；未开放自助注册时 enabled=false 并带中文原因，不弹错误提示 */
  registerOptions: () => get<RegisterOptions>('/api/v1/auth/register-options', undefined, { silent: true }),
  /**
   * 下发注册验证码；后端对已占用与未占用的目标返回同样的结果，避免账号枚举。
   *
   * silent：门户在验证码栏就地给出失败原因，叠加全局 toast 会重复提示。
   */
  registerVerificationCode: (body: { target: string; channel: 'EMAIL' | 'MOBILE'; locale?: string }) =>
    post<void>('/api/v1/auth/register/verification-code', body, { silent: true }),
  /** silent 同上：注册失败的原因显示在表单顶部的 Alert 里 */
  register: (body: RegisterRequest) => post<RegisterResult>('/api/v1/auth/register', body, { silent: true }),
  ping: () => get<Record<string, unknown>>('/api/v1/auth/ping', undefined, { silent: true }),
};

/** 自助绑定的联系方式渠道，与后端 ProfileController.CHANNEL_* 一致 */
export type ContactChannel = 'EMAIL' | 'MOBILE';

/** POST /api/v1/auth/profile/contacts/{channel}/code */
export interface ContactCodeResult {
  challengeId: string;
  /** 脱敏后的目标，如 a***@corp.com / 138****8000。完整地址是用户自己刚填的，后端不回显 */
  maskedTarget?: string;
  expiresInSeconds: number;
  resendAfterSeconds: number;
}

/**
 * POST /api/v1/auth/profile/contacts/{channel}/bind
 *
 * 验证码填写错误不是 HTTP 错误，而是 {@code success=false} + 剩余次数，
 * 与二段认证的 {@code MfaVerifyResult} 同一语义，使前端能显示「还有 N 次机会」。
 */
export interface ContactBindResult {
  success: boolean;
  message?: string;
  remainingAttempts: number;
}

export interface AvatarUploadResult {
  /**
   * 永久代理路径 {@code /api/v1/assets/raw/{objectKey}}，可直接写进 {@code <img src>}。
   * 不是对象存储的预签名地址，所以不会 7 天后失效。
   */
  avatar: string;
  assetId?: number;
}

/**
 * 本人自助维护头像与联系方式。后端一律从安全上下文取 tenantId / userId，
 * 所以这里不需要（也不能）传身份参数。
 */
export const profileApi = {
  uploadAvatar: (file: File) => {
    const body = new FormData();
    body.append('file', file);
    return post<AvatarUploadResult>('/api/v1/auth/profile/avatar', body);
  },
  clearAvatar: () => del<void>('/api/v1/auth/profile/avatar'),
  /**
   * 下发绑定验证码。silent：弹窗里就地显示失败原因（含「邮箱已被占用」「发送过于频繁」），
   * 再叠一个全局 toast 会重复提示。
   */
  sendContactCode: (channel: ContactChannel, target: string, countryCode?: string) =>
    post<ContactCodeResult>(`/api/v1/auth/profile/contacts/${channel}/code`, { target, countryCode }, { silent: true }),
  /** silent 同上。target 由后端从校验通过的载荷里取，前端传了也没用 */
  bindContact: (
    channel: ContactChannel,
    body: { challengeId: string; code: string; countryCode?: string },
  ) => post<ContactBindResult>(`/api/v1/auth/profile/contacts/${channel}/bind`, body, { silent: true }),
  unbindContact: (channel: ContactChannel) => del<void>(`/api/v1/auth/profile/contacts/${channel}`),
};

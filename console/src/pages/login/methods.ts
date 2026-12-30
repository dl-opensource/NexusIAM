/** 登录门户支持的登录方式。 */
export const METHOD_LABELS: Record<string, string> = {
  PASSWORD: '账号口令',
  PASSKEY: 'Passkey',
  MAGIC_LINK: '邮箱链接',
  SMS_OTP: '短信验证码',
  EMAIL_OTP: '邮箱验证码',
  SOCIAL: '社会化登录',
  ENTERPRISE_SSO: '企业身份源',
};

/**
 * 能作为「一段认证」出现在登录方式切换器里的方式。
 *
 * 这个列表只决定 Segmented 页签，不决定登录页上有没有这个入口：
 *
 * - SOCIAL / ENTERPRISE_SSO 走 {@link UpstreamButtons} 的按钮行，点击后整页跳到上游授权页，
 *   不是一个可以往里输入凭据的表单，所以不进页签；
 * - SMS_OTP / EMAIL_OTP 是<b>首因子</b>验证码登录，走 POST /api/v1/auth/otp-login：
 *   先发验证码、再凭验证码登录，不需要先拿 mfaToken。同一个编码在 MFA 二段里也会出现
 *   （见下面的 FACTOR_LABELS），但两处的凭据存在完全不同的地方，互不可用。
 *
 * 早先这里只有口令、Magic Link 与 Passkey 三条，理由写的是「SMS_OTP / EMAIL_OTP 在后端只是
 * 二段因子」——那一句在验证码首因子端点接上之后就不成立了，而留着它的后果是：
 * 租户在「登录页配置」里勾上了短信登录，门户却把这一项静默丢掉，配置永远不生效。
 */
const SERVED_METHODS = ['PASSWORD', 'PASSKEY', 'MAGIC_LINK', 'SMS_OTP', 'EMAIL_OTP'];

export type LoginMethod = (typeof SERVED_METHODS)[number];

/** 按租户配置的 methodOrder 顺序，取交集。 */
export function resolveMethods(enabled?: string[]): LoginMethod[] {
  const requested = Array.isArray(enabled) && enabled.length > 0 ? enabled : ['PASSWORD'];
  const ordered = requested.filter((method) => SERVED_METHODS.includes(method)) as LoginMethod[];
  // 一个可用方式都没有时至少要能口令登录，否则登录页会变成死胡同
  return ordered.length > 0 ? ordered : ['PASSWORD'];
}

/** MFA 二段因子的中文名，availableFactors 里是后端编码。 */
export const FACTOR_LABELS: Record<string, string> = {
  TOTP: '动态口令 (TOTP)',
  PASSKEY: 'Passkey / 安全密钥',
  WEBAUTHN: 'Passkey / 安全密钥',
  EMAIL_OTP: '邮箱验证码',
  SMS_OTP: '短信验证码',
  PUSH: '推送确认',
  MAGIC_LINK: '邮件链接',
  RECOVERY_CODE: '恢复码',
};

export function factorLabel(factor?: string | null): string {
  if (!factor) {
    return '多因素认证';
  }
  return FACTOR_LABELS[factor.toUpperCase()] ?? factor;
}

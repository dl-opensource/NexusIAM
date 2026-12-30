import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Alert, Button, Checkbox, Input, Segmented, Space, Spin, Typography } from 'antd';
import { authApi, type LoginResult } from '@/api/auth';
import { ApiError, ErrorCode } from '@/api/client';
import { useLoginPage } from '@/hooks/useLoginPage';
import { usePortalPage } from '@/hooks/usePortalPage';
import { useBrand } from '@/store/brand';
import { useSession } from '@/store/session';
import { withTenantBase } from '@/utils/tenant';
import { describePasskeyError, getPasskeyAssertion, isPasskeySupported } from '@/utils/webauthn';
import { AgreementCheckbox } from './AgreementCheckbox';
import { CaptchaField, type CaptchaAnswer } from './CaptchaField';
import { ChangePasswordStep } from './ChangePasswordStep';
import { ForgotPasswordStep } from './ForgotPasswordStep';
import { LoginShell } from './LoginShell';
import { MfaStep } from './MfaStep';
import { METHOD_LABELS, resolveMethods, type LoginMethod } from './methods';
import { OtpLoginForm } from './OtpLoginForm';
import { PortalTools } from './PortalTools';
import { safeRedirect, withRedirect } from './redirect';
import { TenantEntryNotice } from './TenantEntryNotice';
import { UpstreamButtons } from './UpstreamButtons';

type Step = 'credentials' | 'mfa' | 'changePassword' | 'forgot';

type Translate = (key: string, fallback?: string) => string;

/** 登录方式页签的词条 key；没有对应词条的方式回落到 methods.ts 里的中文名。 */
const METHOD_I18N_KEYS: Record<LoginMethod, string> = {
  PASSWORD: 'login.method.password',
  PASSKEY: 'login.method.passkey',
  MAGIC_LINK: 'login.method.magic',
  SMS_OTP: 'login.method.sms',
  EMAIL_OTP: 'login.method.email',
};

/** 页签文案：本页面多语言覆盖 → 词条表 → 内置中文名 → 后端编码本身。 */
function methodText(method: LoginMethod, t: Translate): string {
  return t(METHOD_I18N_KEYS[method], METHOD_LABELS[method] ?? method);
}

/**
 * 登录门户。
 *
 * 渲染完全由后端 /auth/login-options 驱动：版式、文案、开关、登录方式都来自租户配置，
 * 前端不写死任何品牌信息，同一份构建产物即可服务所有租户与自定义域名。
 * 可见文案一律使用 usePortalPage 的 t()，租户在「品牌与登录体验 → 登录页配置 → 多语言覆盖」中
 * 针对 LOGIN 页配置的词条优先级最高，其次为词条表与内置中文。
 *
 * 上游身份源（社会化登录 / 企业身份联邦）由 {@link UpstreamButtons} 渲染：按钮的存在、
 * 文案与顺序来自登录页配置，可用性来自匿名端点 GET /sso/upstream/providers，
 * 点击后整页跳转到 GET /sso/upstream/{code}/authorize。
 *
 * 图形验证码由 {@link CaptchaField} 渲染，挂在「账号口令」与「短信 / 邮箱验证码」两条路径上：
 * 后端 {@code LoginOrchestrator.login} 与 {@code requestOtpLogin} 也只在这两处调
 * {@code requireVerifiedForPage}。通行密钥本身即一次人机校验；邮箱链接无发送成本，
 * 其滥用由后端按地址与 IP 限流拦截；而短信<b>按条计费</b>，可匿名大量发送短信的端点
 * 构成成本攻击，因此验证码登录必须通过人机校验。
 * 是否渲染由 login-options 下发的 captchaEnabled 决定，前端不读取租户配置中的该列开关。
 */
export default function LoginPage() {
  const { brand, loginPage, snapshot, loading, t, showLanguageSwitch, showThemeSwitch, captchaEnabled } =
    usePortalPage('LOGIN');
  // /sso/** 在 TenantResolveFilter 中是 tenantBypass，不读取 Host，联邦按钮必须显式带上租户编码
  const { tenantCode } = useBrand();
  const { options: registerPage } = useLoginPage('REGISTER');
  const { user } = useSession();
  const [searchParams] = useSearchParams();
  const redirect = searchParams.get('redirect');
  const redirectTarget = useMemo(() => safeRedirect(redirect), [redirect]);
  const resetToken = searchParams.get('reset') ?? undefined;

  const methods = useMemo(() => resolveMethods(loginPage.enabledMethods), [loginPage.enabledMethods]);
  const [method, setMethod] = useState<LoginMethod>(() => initialMethod(methods, loginPage.defaultMethod));
  const [step, setStep] = useState<Step>(resetToken ? 'forgot' : 'credentials');
  const [result, setResult] = useState<LoginResult | null>(null);

  const [loginId, setLoginId] = useState('');
  const [password, setPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(true);
  const [agreed, setAgreed] = useState(false);
  const [captcha, setCaptcha] = useState<CaptchaAnswer>({});
  /** 自增即让 CaptchaField 换一张图：票据是一次性的，提交过一次就不能再拿去登录 */
  const [captchaRefresh, setCaptchaRefresh] = useState(0);
  const [magicSent, setMagicSent] = useState(false);
  const [magicToken, setMagicToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const navigated = useRef(false);

  /**
   * 需要人机校验时，票据与答案缺任一项都不应发出请求。
   *
   * 后端对「未带票据」和「答案错误」返回同一个码（2016），提示仅相差数字，
   * 用户无法区分缺失的是哪一项；图片仍在加载时答案框为空，因此直接在按钮上拦截。
   */
  const captchaBlocked = captchaEnabled && !(captcha.captchaToken && captcha.captchaCode?.trim());

  // 会话仍有效（例如从 /oauth2/authorize 重定向回来但 Cookie 未失效）时直接继续原请求
  useEffect(() => {
    if (!user || navigated.current) {
      return;
    }
    navigated.current = true;
    window.location.assign(withTenantBase(redirectTarget));
  }, [user, redirectTarget]);

  useEffect(() => {
    setMethod((current) => (methods.includes(current) ? current : methods[0]));
  }, [methods]);

  /**
   * 收尾一律用硬跳转。
   * redirect 常常是 /oauth2/authorize?... 这类必须由后端过滤器链处理的协议地址，
   * SPA 路由接不住；即便目标是 /dashboard，整页重载也能确保拿到的是新会话下的 /auth/me。
   *
   * 硬跳转绕过 React Router，basename 管不着，所以租户前缀要显式补。
   * withTenantBase 对协议地址是空操作（/oauth2、/sso、/api 等一律原样返回），
   * 因此不管 redirectTarget 是 SPA 路由还是协议地址都可以无条件套上去；
   * 它也是幂等的，redirect 本身已经带过前缀时不会拼出 /t/x/t/x/users。
   */
  const handleResult = (next: LoginResult) => {
    if (next.status === 'SUCCESS') {
      navigated.current = true;
      window.location.assign(withTenantBase(redirectTarget));
      return;
    }
    setResult(next);
    if (next.status === 'MFA_REQUIRED' && next.mfaToken) {
      setStep('mfa');
      return;
    }
    if (next.passwordChangeToken) {
      setStep('changePassword');
      return;
    }
    setError(t('login.error.incomplete', '登录未完成，请重试'));
  };

  const submitPassword = async () => {
    if (!loginId.trim() || !password || captchaBlocked) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      handleResult(await authApi.login({
        loginId: loginId.trim(),
        password,
        rememberMe,
        // 只在后端确实要校验时才带：总闸落下时多送一个一次性凭据没有意义
        ...(captchaEnabled ? captcha : {}),
      }));
    } catch (exception) {
      // 票据是一次性的，答错也已经被核销，必须换一张新图才能再试
      if (exception instanceof ApiError && exception.code === ErrorCode.CAPTCHA_FAILED) {
        setCaptchaRefresh((value) => value + 1);
      }
      setError(message(exception, t('login.error.badCredential', '登录失败，请检查账号与口令')));
    } finally {
      setBusy(false);
    }
  };

  const submitPasskey = async () => {
    if (!isPasskeySupported()) {
      setError(t('login.passkey.unsupported', '当前浏览器不支持 Passkey，请改用账号密码登录'));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const challenge = await authApi.passkeyOptions();
      const assertion = await getPasskeyAssertion(challenge.publicKeyOptions ?? {});
      handleResult(await authApi.passkeyVerify({
        challengeId: challenge.challengeId,
        credentialId: assertion.credentialId,
        authenticatorResponseJson: assertion.responseJson,
      }));
    } catch (exception) {
      setError(describePasskeyError(exception));
    } finally {
      setBusy(false);
    }
  };

  const submitMagicLink = async () => {
    if (!loginId.trim()) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      // 后端恒定回 sent=true：账号不存在、没绑邮箱、状态不可用三种情况逐字段相同，
      // 按 sent 分支就等于在前端替匿名调用方做一次账号与状态探测，反枚举承诺因此作废。
      // 代价是未绑定邮箱或已停用的账号仍显示「已发送」，但邮件不会送达 —— 与忘记密码流程同一个取舍
      await authApi.magicLink({ loginId: loginId.trim() });
      setMagicSent(true);
    } catch (exception) {
      setError(message(exception, t('login.magic.error', '发送失败，请稍后重试')));
    } finally {
      setBusy(false);
    }
  };

  const submitMagicToken = async () => {
    if (!magicToken.trim()) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      handleResult(await authApi.magicLinkVerify(magicToken.trim()));
    } catch (exception) {
      setError(message(exception, t('login.magic.tokenInvalid', '链接已失效，请重新申请')));
    } finally {
      setBusy(false);
    }
  };

  const backToCredentials = () => {
    setResult(null);
    setError(null);
    setNotice(null);
    setMagicSent(false);
    // 改密与找回密码成功后后端都会 invalidate 会话，旧口令留在框里只会误导用户
    setPassword('');
    setStep('credentials');
  };

  if (loading) {
    return (
      <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
        <Spin />
      </div>
    );
  }

  const agreementRequired = snapshot.agreementRequired === 1;
  const blockedByAgreement = agreementRequired && !agreed;
  /*
   * 只读取 REGISTER 行：后端 RegisterService.resolveContext 判定「是否开放注册」时读取该值，
   * 控制台中该开关也只出现在注册页配置栏。
   * 不能把 LOGIN 行也 OR 进来：后端不接受 LOGIN 行，前端按其放行只会渲染一个点击后即被拒绝的
   * 注册链接。取不到 REGISTER 配置时不提供入口，与后端口径一致。
   * 该请求同时预热缓存，用户进入注册页时不会再次获取。
   */
  const allowSelfRegister = registerPage?.loginPage?.allowSelfRegister === true;
  // 支持与否在页面生命周期内不变，取一次即可；submitPasskey 中的守卫仍然保留，对应同一个判断
  const passkeySupported = isPasskeySupported();

  const body = () => {
    if (step === 'mfa' && result?.mfaToken) {
      return (
        <MfaStep
          mfaToken={result.mfaToken}
          factors={result.availableFactors}
          preferredFactor={result.preferredFactor}
          reason={result.mfaReason}
          expiresInSeconds={result.mfaTokenExpiresIn}
          onResult={handleResult}
          onBack={backToCredentials}
        />
      );
    }

    if (step === 'changePassword' && result?.passwordChangeToken) {
      return (
        <ChangePasswordStep
          passwordChangeToken={result.passwordChangeToken}
          forced
          t={t}
          onDone={() => {
            backToCredentials();
            setNotice(t('login.password.changed', '口令已修改，请使用新口令重新登录'));
          }}
          onCancel={backToCredentials}
        />
      );
    }

    if (step === 'forgot') {
      return (
        <ForgotPasswordStep
          token={resetToken}
          loginId={loginId}
          onDone={() => {
            backToCredentials();
            setNotice(t('login.password.reset', '口令已重置，请使用新口令登录'));
          }}
          onBack={backToCredentials}
        />
      );
    }

    return (
      <Space orientation="vertical" size={16} style={{ width: '100%' }}>
        {methods.length > 1 ? (
          <Segmented
            block
            value={method}
            onChange={(value) => {
              // 只接受当前真的渲染出来的页签值，不靠断言把 string 说成 LoginMethod
              setMethod(methods.find((item) => item === String(value)) ?? methods[0]);
              setError(null);
            }}
            options={methods.map((item) => ({ label: methodText(item, t), value: item }))}
          />
        ) : null}

        {error ? <Alert type="error" showIcon title={error} closable={{ onClose: () => setError(null) }} /> : null}
        {notice ? <Alert type="success" showIcon title={notice} closable={{ onClose: () => setNotice(null) }} /> : null}

        {/*
          协议勾选放在各登录方式之前：四种方式的提交按钮都长在自己的面板里，
          这里之外没有第二个「先于全部按钮」的公共位置。放在按钮下方时，用户填完表单点不动登录，
          得往下找一屏才明白是被这个勾选框拦住的。
        */}
        {agreementRequired ? (
          <AgreementCheckbox
            text={snapshot.agreementText || t('login.agreement', '我已阅读并同意相关协议')}
            links={snapshot.agreementLinks}
            checked={agreed}
            onChange={setAgreed}
          />
        ) : null}

        {method === 'PASSWORD' ? (
          <PasswordForm
            loginId={loginId}
            password={password}
            rememberMe={rememberMe}
            busy={busy}
            disabled={blockedByAgreement}
            submitText={snapshot.submitButtonText}
            captchaEnabled={captchaEnabled}
            captchaRefresh={captchaRefresh}
            blockedByCaptcha={captchaBlocked}
            t={t}
            onLoginId={setLoginId}
            onPassword={setPassword}
            onRememberMe={setRememberMe}
            onCaptcha={setCaptcha}
            onSubmit={submitPassword}
          />
        ) : null}

        {method === 'PASSKEY' ? (
          <Space orientation="vertical" size={12} style={{ width: '100%' }}>
            <Typography.Text type="secondary" style={{ fontSize: 13 }}>
              {passkeySupported
                ? t('login.passkey.hint', '使用本机已注册的 Passkey 或安全密钥免密登录，无需输入账号与口令')
                : t('login.passkey.unsupported', '当前浏览器不支持 Passkey，请改用账号密码登录')}
            </Typography.Text>
            <Button
              block
              type="primary"
              size="large"
              loading={busy}
              disabled={blockedByAgreement || !passkeySupported}
              onClick={submitPasskey}
            >
              {t('login.passkey.submit', '使用 Passkey 登录')}
            </Button>
          </Space>
        ) : null}

        {method === 'MAGIC_LINK' ? (
          magicSent ? (
            <Space orientation="vertical" size={12} style={{ width: '100%' }}>
              <Alert
                type="info"
                showIcon
                title={t('login.magic.sent', '登录链接已发送')}
                description={t(
                  'login.magic.sentHint',
                  '请查收邮件并点击其中的链接。链接只能使用一次，过期后需要重新申请。',
                )}
              />
              {/* 未配置 SMTP 的开发环境里邮件发不出去，留一个手动粘贴令牌的入口，功能不至于走不通 */}
              <Input
                size="large"
                value={magicToken}
                placeholder={t('login.magic.tokenPlaceholder', '或粘贴链接中的 token')}
                className="nx-mono"
                onChange={(event) => setMagicToken(event.target.value)}
                onPressEnter={submitMagicToken}
              />
              <Button
                block
                size="large"
                loading={busy}
                disabled={!magicToken.trim()}
                onClick={submitMagicToken}
              >
                {t('login.magic.tokenSubmit', '使用令牌登录')}
              </Button>
              <Button type="link" size="small" style={{ padding: 0 }} onClick={() => setMagicSent(false)}>
                {t('login.otp.resend', '重新发送')}
              </Button>
            </Space>
          ) : (
            <Space orientation="vertical" size={12} style={{ width: '100%' }}>
              <Input
                size="large"
                value={loginId}
                placeholder={t('login.magic.username', '用户名 / 邮箱')}
                autoComplete="username"
                onChange={(event) => setLoginId(event.target.value)}
                onPressEnter={submitMagicLink}
              />
              <Button
                block
                type="primary"
                size="large"
                loading={busy}
                disabled={!loginId.trim() || blockedByAgreement}
                onClick={submitMagicLink}
              >
                {t('login.magic.submit', '发送登录链接')}
              </Button>
            </Space>
          )
        ) : null}

        {/*
          两个验证码页签共用同一个组件，key 强制在短信与邮箱之间切换时重挂载。
          不重挂的话，短信用过的一次性人机校验票据、正在跑的倒计时与填了一半的验证码
          会原样带到邮箱页签上——那张票据已经核销，重发必然撞上 CAPTCHA_FAILED。
        */}
        {method === 'SMS_OTP' || method === 'EMAIL_OTP' ? (
          <OtpLoginForm
            key={method}
            method={method}
            loginId={loginId}
            disabled={blockedByAgreement}
            captchaEnabled={captchaEnabled}
            t={t}
            onLoginId={setLoginId}
            onResult={handleResult}
          />
        ) : null}

        <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
          <Button type="link" size="small" style={{ padding: 0 }} onClick={() => setStep('forgot')}>
            {snapshot.forgotLinkText || t('login.forgot', '找回密码')}
          </Button>
          <Space size={12} wrap>
            {/* 不支持时不提供该快捷入口：禁用的无效链接没有说明位置，而 PASSKEY 页签中已给出原因 */}
            {passkeySupported && methods.includes('PASSKEY') && method !== 'PASSKEY' ? (
              <Button type="link" size="small" style={{ padding: 0 }} onClick={submitPasskey} disabled={busy}>
                {t('login.passkey.submit', '使用 Passkey 登录')}
              </Button>
            ) : null}
            {allowSelfRegister ? (
              /*
               * 用 Link 而不是整页跳转：两个页面都在 BrandProvider 之内，
               * 站内切换无需重新获取品牌配置，因此不会闪现一帧默认品牌。
               * redirect 一并带过去，注册完回到登录页时用户仍然落在最初想去的地方。
               */
              <Link to={withRedirect('/register', redirect)} style={{ fontSize: 14 }}>
                {snapshot.registerLinkText || t('login.register', '注册账号')}
              </Link>
            ) : null}
          </Space>
        </div>

        <UpstreamButtons
          tenantCode={tenantCode}
          redirect={redirectTarget}
          disabled={blockedByAgreement}
          configured={loginPage.socialProviders}
          t={t}
        />
      </Space>
    );
  };

  return (
    <LoginShell
      brand={brand}
      loginPage={loginPage}
      pageType="LOGIN"
      t={t}
      tools={
        <PortalTools t={t} showLanguageSwitch={showLanguageSwitch} showThemeSwitch={showThemeSwitch} />
      }
    >
      {/*
        排在 customCss 之前：租户编码未被解析成功时品牌与配置请求全部 404，
        页面会静默呈现为默认租户的外观，该提示必须先于表单出现，否则用户填完一屏才发现无法登录。
      */}
      <TenantEntryNotice />
      {/*
        品牌级 customCss 对门户所有页面生效，页面级只对本页生效、更具体，
        因此品牌级必须先注入：同为 <style> 时层叠顺序按出现先后决定优先级，
        排在后面的页面级规则才能覆盖品牌级规则。
      */}
      {brand.customCss ? <style>{brand.customCss}</style> : null}
      {/*
        租户自定义 CSS 直接注入：它只影响样式，最坏情况是破坏页面外观。
        customJs / customHtmlTop / customHtmlBottom 刻意不执行：在输入口令的页面上执行
        来自数据库的脚本，等同于向任何持有 brand:write 权限者开放凭据钓鱼能力。
        这些字段仍可通过品牌 API 配置与审计，只是不在登录页自动生效。
      */}
      {snapshot.customCss ? <style>{snapshot.customCss}</style> : null}
      {body()}
    </LoginShell>
  );
}

function PasswordForm({
  loginId,
  password,
  rememberMe,
  busy,
  disabled,
  submitText,
  captchaEnabled,
  captchaRefresh,
  blockedByCaptcha,
  t,
  onLoginId,
  onPassword,
  onRememberMe,
  onCaptcha,
  onSubmit,
}: {
  loginId: string;
  password: string;
  rememberMe: boolean;
  busy: boolean;
  disabled: boolean;
  submitText?: string;
  captchaEnabled: boolean;
  captchaRefresh: number;
  /** 票据或答案还没就位；判据在父组件，与 submitPassword 的早退共用同一份 */
  blockedByCaptcha: boolean;
  t: Translate;
  onLoginId: (value: string) => void;
  onPassword: (value: string) => void;
  onRememberMe: (value: boolean) => void;
  onCaptcha: (answer: CaptchaAnswer) => void;
  onSubmit: () => void;
}) {
  /**
   * 真的用 {@code <form>} 而不是一个带按钮的 div。
   *
   * <p>两个后果都可被用户直接感知：一是浏览器的口令管理器只识别 form，缺少 form 就不会提示保存口令，
   * 下次登录需手工输入；二是回车提交（隐式提交）由表单提供，<b>在用户名框内按回车也能登录</b>，
   * 只给口令框挂 onPressEnter 时填完用户名按回车无响应。</p>
   *
   * <p>因此口令框上的 onPressEnter 必须移除：它不 preventDefault，保留会与表单的隐式提交
   * 各触发一次，同一个 tick 内 busy 尚未置位，即产生两次登录请求。</p>
   *
   * <p>提交闸口与按钮的 disabled 使用同一份判据，写在 onSubmit 中而不是只依赖按钮：
   * 隐式提交在默认按钮被禁用时本就不会发生，但显式写出判据后，修改按钮的 disabled
   * 也不会同时放开回车提交路径。</p>
   */
  const submittable = Boolean(loginId.trim()) && Boolean(password) && !disabled && !blockedByCaptcha && !busy;
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        if (submittable) {
          onSubmit();
        }
      }}
    >
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        <Input
          size="large"
          name="username"
          value={loginId}
          autoFocus
          aria-label={t('login.username', '用户名 / 邮箱 / 手机号')}
          placeholder={t('login.username', '用户名 / 邮箱 / 手机号')}
          autoComplete="username"
          onChange={(event) => onLoginId(event.target.value)}
        />
        <Input.Password
          size="large"
          name="password"
          value={password}
          aria-label={t('login.password', '口令')}
          placeholder={t('login.password', '口令')}
          autoComplete="current-password"
          onChange={(event) => onPassword(event.target.value)}
        />
        <Checkbox checked={rememberMe} onChange={(event) => onRememberMe(event.target.checked)}>
          <span style={{ fontSize: 13 }}>{t('login.device.trust', '记住此设备，30 天内免二次验证')}</span>
        </Checkbox>
        {/* 不需要校验时 CaptchaField 自己返回 null，Space 会连占位一起丢掉，不留一道空白 */}
        <CaptchaField
          enabled={captchaEnabled}
          refreshSignal={captchaRefresh}
          // 只在提交进行中锁住：请求飞行时换图会把正在校验的那张票据作废
          disabled={busy}
          t={t}
          onChange={onCaptcha}
        />
        <Button
          block
          htmlType="submit"
          type="primary"
          size="large"
          loading={busy}
          disabled={!submittable}
        >
          {submitText || t('login.submit', '登录')}
        </Button>
      </Space>
    </form>
  );
}

/** 租户配置的默认登录方式仅在确实可用时生效，否则回到列表首项。 */
function initialMethod(methods: LoginMethod[], preferred?: string): LoginMethod {
  const wanted = preferred?.trim().toUpperCase();
  return methods.find((item) => item === wanted) ?? methods[0];
}

function message(exception: unknown, fallback: string): string {
  return exception instanceof Error && exception.message ? exception.message : fallback;
}

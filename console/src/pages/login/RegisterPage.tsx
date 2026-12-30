import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Alert,
  Button,
  Form,
  Input,
  Segmented,
  Space,
  Spin,
  type FormInstance,
  type FormRule,
} from 'antd';
import {
  authApi,
  type RegisterOptions,
  type RegisterRequest,
  type RegisterResult,
} from '@/api/auth';
import { ApiError, ErrorCode } from '@/api/client';
import { usePortalPage } from '@/hooks/usePortalPage';
import { AgreementCheckbox } from './AgreementCheckbox';
import { CaptchaField, type CaptchaAnswer } from './CaptchaField';
import { LoginShell } from './LoginShell';
import { PortalTools } from './PortalTools';
import { withRedirect } from './redirect';
import {
  buildFields,
  channelsOf,
  CLIENT_ONLY_FIELDS,
  CONFIRM_FIELD,
  normalizeChannel,
  RESERVED_FIELDS,
  str,
  trimmed,
  type NormalizedField,
  type Translate,
  type VerifyChannel,
} from './registerContract';
import { controlOf } from './registerControls';
import { TenantEntryNotice } from './TenantEntryNotice';

/** 表单值：字段名由租户配置下发，写不出具名接口，只能按名字索引。 */
type FormValues = Record<string, string | boolean | undefined>;

/** RegisterRequest 的一级字段，名字必须与后端完全一致（大小写敏感），其余一律进 extras。 */
const FIRST_CLASS_FIELDS = new Set([
  'username',
  'password',
  'email',
  'mobile',
  'mobileCountryCode',
  'displayName',
  'invitationCode',
]);

const USERNAME_PATTERN = /^[A-Za-z0-9._@-]{2,64}$/;
const EMAIL_PATTERN = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const MOBILE_PATTERN = /^\+?[0-9]{5,20}$/;

/**
 * 重发倒计时秒数。
 *
 * 后端的重发间隔默认也是 60 秒（nexusiam.register.code-resend-interval-seconds），
 * 但下发接口不返回剩余秒数，前端只能按同一个默认值自行计时。运维调小配置时
 * 用户仅多等待一段时间，调大时由后端限流拦截并显示真实原因。
 */
const RESEND_COOLDOWN_SECONDS = 60;

/**
 * 自助注册门户。
 *
 * 页面完全由两份配置驱动，前端不写死任何字段：
 * - GET /auth/register-options 给出「是否开放注册、字段定义、核验通道、协议文案」，
 *   字段中的 username / password 由后端固定为必填，口令占位提示即当前生效的口令策略；
 * - GET /auth/login-options?pageType=REGISTER 给出该页自身的版式、背景与文案，
 *   与登录页各自独立发布。
 *
 * RegisterOptions 中的 titleText / submitButtonText / loginLinkText 刻意不直接使用：
 * 它们是后端按 HTTP 请求头中的语言解析出的同一份配置，而门户允许用户在页面上切换语言，
 * 切换为英文后标题仍为中文不符合预期。这里按用户实际选中的语言重新解析，
 * 租户配置的列（titleText / submitButtonText / registerLinkText）优先级最高。
 */
export default function RegisterPage() {
  const { brand, loginPage, snapshot, loading, t, locale, showLanguageSwitch, showThemeSwitch, captchaEnabled } =
    usePortalPage('REGISTER');
  const [searchParams] = useSearchParams();
  const redirect = searchParams.get('redirect');
  const [form] = Form.useForm<FormValues>();

  const [options, setOptions] = useState<RegisterOptions | null>(null);
  const [optionsLoading, setOptionsLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<RegisterResult | null>(null);

  const [agreed, setAgreed] = useState(false);
  const [captcha, setCaptcha] = useState<CaptchaAnswer>({});
  /** 自增即让 CaptchaField 换一张图：票据是一次性的，提交过一次就不能再拿去注册 */
  const [captchaRefresh, setCaptchaRefresh] = useState(0);
  const [channel, setChannel] = useState<VerifyChannel | null>(null);
  const [sendingCode, setSendingCode] = useState(false);
  const [codeSent, setCodeSent] = useState(false);
  const [countdown, setCountdown] = useState(0);
  const [codeError, setCodeError] = useState<string | null>(null);
  const [codeNotice, setCodeNotice] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    authApi
      .registerOptions()
      .then((next) => {
        if (alive) {
          setOptions(next);
        }
      })
      .catch(() => {
        /*
         * 渲染契约获取失败不能使注册页白屏：退回「用户名 + 口令」的最小字段集，
         * 用户仍可提交，后端会把真实原因（未开放注册、字段不符、限流）作为错误返回并显示在页面上。
         * 一律显示「未开放注册」不准确，该情况仅表示这一个接口请求失败。
         */
        if (alive) {
          setOptions(null);
        }
      })
      .finally(() => {
        if (alive) {
          setOptionsLoading(false);
        }
      });
    return () => {
      alive = false;
    };
  }, []);

  const ticking = countdown > 0;
  useEffect(() => {
    if (!ticking) {
      return undefined;
    }
    const timer = window.setInterval(() => {
      setCountdown((value) => (value <= 1 ? 0 : value - 1));
    }, 1000);
    // 卸载时不清就会往已销毁的组件里 setState，倒计时也就失去了意义
    return () => window.clearInterval(timer);
  }, [ticking]);

  const fields = useMemo(
    () => buildFields(options?.fields ?? loginPage.registerFields, t),
    [options, loginPage.registerFields, t],
  );
  const channels = useMemo(() => usableChannels(options, fields), [options, fields]);
  // 用户选过的通道仍可用则沿用，否则退回第一个；没有任何通道时为 null，验证码整块不渲染
  const activeChannel: VerifyChannel | null =
    channels.find((item) => item === channel) ?? (channels.length > 0 ? channels[0] : null);

  /*
   * needVerify 只采用后端计算出的布尔量：它已对「注册后需验证」与可用核验通道取交集，
   * 配置了需验证但没有邮箱/手机号字段时后端会返回 false。前端自行按配置列再判定一次，
   * 会渲染出没有发送目标的验证码框，使注册无法完成。
   */
  const verifyWanted = options
    ? options.needVerify === true
    : snapshot.registerNeedVerify === 1;
  const needVerify = verifyWanted && activeChannel !== null;

  const agreementRequired = options
    ? options.agreementRequired === true
    : snapshot.agreementRequired === 1;
  const agreementText = options?.agreementText
    || snapshot.agreementText
    || t('register.agreement', '我已阅读并同意相关协议');
  const blockedByAgreement = agreementRequired && !agreed;
  /** 需要人机校验时，票据与答案缺任一项都不应发出请求；与提交按钮的禁用条件共用该判据 */
  const captchaBlocked = captchaEnabled && !(captcha.captchaToken && captcha.captchaCode?.trim());

  // 「返回登录」在词条表中挂在找回密码命名空间下，语义完全一致，不再新建同义键
  const backToLoginText = t('login.forgot.back', '返回登录');
  const loginLinkText = snapshot.registerLinkText
    || t('register.loginLink', t('register.hasAccount', '已有账号？去登录'));

  const sendCode = async () => {
    if (!activeChannel) {
      return;
    }
    const fieldName = targetFieldOf(activeChannel, fields);
    if (!fieldName) {
      setCodeError(t('register.verify.noTarget', '当前注册页没有可用于核验的联系方式字段'));
      return;
    }
    const target = trimmed(form.getFieldValue(fieldName));
    const valid = activeChannel === 'MOBILE'
      ? MOBILE_PATTERN.test(normalizeMobile(target))
      : EMAIL_PATTERN.test(target);
    if (!valid) {
      // 错误挂在那个字段上而不是页面顶部：验证码是发给它的，红字出现在别处用户找不到该改哪里
      form.setFields([{
        name: fieldName,
        errors: [invalidTargetText(activeChannel, t)],
      }]);
      return;
    }
    setSendingCode(true);
    setCodeError(null);
    setCodeNotice(null);
    try {
      await authApi.registerVerificationCode({ target, channel: activeChannel, locale });
      setCodeSent(true);
      setCountdown(RESEND_COOLDOWN_SECONDS);
      setCodeNotice(t('register.codeSent', '验证码已发送'));
    } catch (exception) {
      setCodeError(message(exception, t('register.codeFailed', '验证码发送失败，请稍后重试')));
    } finally {
      setSendingCode(false);
    }
  };

  const onFinish = async (values: FormValues) => {
    // 回车提交绕过按钮的 disabled，这里必须再挡一次，否则协议开关与人机校验都会被绕过
    if (blockedByAgreement || captchaBlocked) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const result = await authApi.register(
        buildRequest(values, fields, agreementRequired ? agreed : undefined, captchaEnabled ? captcha : {}),
      );
      // 账号已落库，口令无需继续留在表单中；先清值再切面板，Form 仍挂载时才不会产生警告
      form.resetFields();
      setDone(result);
    } catch (exception) {
      // 票据是一次性的，答案错误时也已被核销，必须更换新图才能重试
      if (exception instanceof ApiError && exception.code === ErrorCode.CAPTCHA_FAILED) {
        setCaptchaRefresh((value) => value + 1);
      }
      setError(message(exception, t('register.failed', '注册失败，请稍后重试')));
    } finally {
      setBusy(false);
    }
  };

  if (loading || optionsLoading) {
    return (
      <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
        <Spin />
      </div>
    );
  }

  const tools = (
    <PortalTools t={t} showLanguageSwitch={showLanguageSwitch} showThemeSwitch={showThemeSwitch} />
  );

  const body = () => {
    if (done) {
      // 后端按「需管理员激活」与「直接可用」给两种结果，文案跟着结果走，不说「请查收验证邮件」这种没发生的事
      const successText = done.needVerify === true
        ? t('register.success.pending', done.message || '注册成功，账号需管理员激活后即可登录')
        : t('register.success.active', done.message || '注册成功，请使用新账号登录');
      return (
        <Space orientation="vertical" size={16} style={{ width: '100%' }}>
          <Alert type="success" showIcon title={successText} />
          <div style={{ borderTop: 'var(--nx-line-width, 1px) solid var(--nx-line)', paddingTop: 16, textAlign: 'center' }}>
            <Link to={withRedirect('/login', redirect)} style={{ fontSize: 14 }}>
              {loginLinkText}
            </Link>
          </div>
        </Space>
      );
    }

    if (options && options.enabled === false) {
      return (
        <Space orientation="vertical" size={16} style={{ width: '100%' }}>
          <Alert
            type="warning"
            showIcon
            title={options.disabledReason || t('register.disabled', '当前未开放自助注册，请联系管理员开通账号')}
          />
          <div style={{ textAlign: 'center' }}>
            <Link to={withRedirect('/login', redirect)} style={{ fontSize: 14 }}>
              {backToLoginText}
            </Link>
          </div>
        </Space>
      );
    }

    return (
      <Form<FormValues> form={form} layout="vertical" autoComplete="off" onFinish={onFinish}>
        <Space orientation="vertical" size={14} style={{ width: '100%' }}>
          {error ? <Alert type="error" showIcon closable={{ onClose: () => setError(null) }} title={error} /> : null}

          {fields.map((field) => (
            <Form.Item
              key={field.name}
              name={field.name}
              /*
               * 标签必须渲染：只依靠占位提示时，用户开始输入后即无法看出该项应填写的内容，
               * 而管理员在控制台配置的「显示名」除作为占位提示兜底外不会出现在页面上，
               * 成为配置后不生效的列。必填星号由下面的 rules 自动带出，无需再传 required。
               */
              label={field.label}
              style={{ marginBottom: 0 }}
              rules={rulesOf(field, t, form)}
              dependencies={field.name === CONFIRM_FIELD ? ['password'] : undefined}
            >
              {controlOf(field)}
            </Form.Item>
          ))}

          {needVerify && activeChannel ? (
            <Space orientation="vertical" size={10} style={{ width: '100%' }}>
              {channels.length > 1 ? (
                <Segmented
                  block
                  value={activeChannel}
                  onChange={(value) => setChannel(value === 'MOBILE' ? 'MOBILE' : 'EMAIL')}
                  options={channels.map((item) => ({ label: channelText(item, t), value: item }))}
                />
              ) : null}
              <Space.Compact block>
                <Form.Item
                  name="verificationCode"
                  noStyle
                  rules={[{ required: true, message: t('register.required', '该项为必填') }]}
                >
                  <Input
                    size="large"
                    className="nx-mono"
                    maxLength={32}
                    autoComplete="one-time-code"
                    placeholder={t('register.verificationCode', '验证码')}
                  />
                </Form.Item>
                <Button size="large" loading={sendingCode} disabled={countdown > 0 || busy} onClick={sendCode}>
                  {countdown > 0
                    ? `${t('register.resend', '重新发送')} (${countdown}s)`
                    : codeSent
                      ? t('register.resend', '重新发送')
                      : t('register.sendCode', '获取验证码')}
                </Button>
              </Space.Compact>
              {codeError ? (
                <Alert type="error" showIcon closable={{ onClose: () => setCodeError(null) }} title={codeError} />
              ) : null}
              {codeNotice ? (
                <Alert type="success" showIcon closable={{ onClose: () => setCodeNotice(null) }} title={codeNotice} />
              ) : null}
            </Space>
          ) : null}

          <CaptchaField
            enabled={captchaEnabled}
            refreshSignal={captchaRefresh}
            // 只在提交进行中锁住：请求飞行时换图会把正在校验的那张票据作废
            disabled={busy}
            t={t}
            onChange={setCaptcha}
          />

          {agreementRequired ? (
            <div>
              <AgreementCheckbox
                text={agreementText}
                links={options?.agreementLinks ?? snapshot.agreementLinks}
                checked={agreed}
                onChange={setAgreed}
              />
              {agreed ? null : (
                /* 按钮是禁用的，不说原因就只是一个点不动的灰块 */
                <div style={{ marginTop: 6, fontSize: 12, color: 'var(--nx-faint)' }}>
                  {t('register.agreementRequired', '请先阅读并同意服务条款')}
                </div>
              )}
            </div>
          ) : null}

          <Button
            block
            type="primary"
            size="large"
            htmlType="submit"
            loading={busy}
            disabled={blockedByAgreement || captchaBlocked}
          >
            {snapshot.submitButtonText || t('register.submit', '注册')}
          </Button>

          <div style={{ borderTop: 'var(--nx-line-width, 1px) solid var(--nx-line)', paddingTop: 14, textAlign: 'center' }}>
            <Link to={withRedirect('/login', redirect)} style={{ fontSize: 14 }}>
              {loginLinkText}
            </Link>
          </div>
        </Space>
      </Form>
    );
  };

  return (
    <LoginShell brand={brand} loginPage={loginPage} pageType="REGISTER" t={t} tools={tools}>
      {/*
        排在 customCss 之前：注册是匿名写入路径，租户编码未被解析成功时后端会直接拒绝整个请求
        （而不是把账号建到默认租户中），用户必须看到原因，否则只剩一条瞬时消失的 404 提示。
      */}
      <TenantEntryNotice />
      {/*
        品牌级 customCss 对门户所有页面生效，注册页自身的更具体，
        因此品牌级必须先注入：同为 <style> 时层叠顺序按出现先后决定优先级，
        排在后面的页面级规则才能覆盖品牌级规则。
      */}
      {brand.customCss ? <style>{brand.customCss}</style> : null}
      {/*
        租户自定义 CSS 直接注入：它只影响样式，最坏情况是破坏页面外观。
        customJs / customHtmlTop / customHtmlBottom 刻意不执行：注册页与登录页同样在收集口令，
        执行来自数据库的脚本等同于向任何持有 brand:write 权限者开放凭据钓鱼能力。
      */}
      {snapshot.customCss ? <style>{snapshot.customCss}</style> : null}
      {body()}
    </LoginShell>
  );
}

function rulesOf(field: NormalizedField, t: Translate, form: FormInstance<FormValues>): FormRule[] {
  const rules: FormRule[] = [];
  if (field.required) {
    rules.push({ required: true, message: t('register.required', '该项为必填') });
  }
  if (field.name === 'username') {
    rules.push({
      pattern: USERNAME_PATTERN,
      message: t('register.usernameInvalid', '用户名只能包含字母、数字和 . _ @ -，长度 2-64'),
    });
  }
  if (field.type === 'email') {
    rules.push({
      // 空值交给 required 那条规则去判：非必填的邮箱留空不该报「格式不正确」
      validator: (_rule, value) => promiseOf(trimmed(value) === '' || EMAIL_PATTERN.test(trimmed(value)),
        t('register.emailInvalid', '邮箱格式不正确')),
    });
  }
  if (field.type === 'mobile') {
    rules.push({
      validator: (_rule, value) => promiseOf(
        trimmed(value) === '' || MOBILE_PATTERN.test(normalizeMobile(trimmed(value))),
        t('register.mobileInvalid', '手机号格式不正确'),
      ),
    });
  }
  if (field.name === CONFIRM_FIELD) {
    rules.push({
      validator: (_rule, value) => promiseOf(str(value) === str(form.getFieldValue('password')),
        t('register.passwordMismatch', '两次输入的口令不一致')),
    });
  }
  return rules;
}

function promiseOf(passed: boolean, text: string): Promise<void> {
  return passed ? Promise.resolve() : Promise.reject(new Error(text));
}

/** 与后端 RegisterService.normalizeTarget 同口径：去掉空格与 ()- 之后再比位数。 */
function normalizeMobile(raw: string): string {
  return raw.replace(/[\s()-]/g, '');
}

function invalidTargetText(channel: VerifyChannel, t: Translate): string {
  return channel === 'MOBILE'
    ? t('register.mobileInvalid', '手机号格式不正确')
    : t('register.emailInvalid', '邮箱格式不正确');
}

/** 核验通道的页签文案，词条表里这两句挂在找回密码命名空间下，语义一致，直接复用。 */
function channelText(channel: VerifyChannel, t: Translate): string {
  return channel === 'MOBILE'
    ? t('login.forgot.channel.sms', '短信')
    : t('login.forgot.channel.email', '邮箱');
}

/** 该通道要核验的那一个表单字段；找不到就说明这一页没有可核验的联系方式。 */
function targetFieldOf(channel: VerifyChannel, fields: NormalizedField[]): string | null {
  const wanted = channel === 'MOBILE' ? 'mobile' : 'email';
  const matched = fields.find((field) => field.name.toLowerCase() === wanted || field.type === wanted);
  return matched ? matched.name : null;
}

/**
 * 可用的核验通道。
 *
 * 后端已经按注册字段推导过一遍，这里再按「前端真正会渲染出来的字段」核一次：
 * 字段被前端过滤掉（重名、只在前端比对）时通道也就失去了目标，
 * 强行保留会得到一个点击后必然失败的「获取验证码」。
 */
function usableChannels(options: RegisterOptions | null, fields: NormalizedField[]): VerifyChannel[] {
  // 两个分支都收成 string[]：留着 string[] | VerifyChannel[] 这种联合，下面的 .map 就没有一个能同时匹配的签名
  const requested: string[] = options?.verifyChannels && options.verifyChannels.length > 0
    ? options.verifyChannels
    : channelsOf(fields);
  return requested
    .map((raw) => normalizeChannel(raw))
    .filter((item): item is VerifyChannel => item !== null)
    .filter((item, index, list) => list.indexOf(item) === index)
    .filter((item) => targetFieldOf(item, fields) !== null);
}

/**
 * 表单值 → 注册请求。
 *
 * 一级字段按名字精确匹配（后端 FIRST_CLASS_FIELDS 也是大小写敏感的），其余进 extras；
 * 「确认口令」与验证码之外的保留键一律不提交，明文口令副本不该落到用户行的 extra 里。
 */
function buildRequest(
  values: FormValues,
  fields: NormalizedField[],
  agreementAccepted: boolean | undefined,
  captcha: CaptchaAnswer,
): RegisterRequest {
  const request: RegisterRequest = { username: '', password: '' };
  const extras: Record<string, unknown> = {};
  fields.forEach((field) => {
    const name = field.name;
    if (RESERVED_FIELDS.has(name) || CLIENT_ONLY_FIELDS.has(name.toLowerCase())) {
      return;
    }
    const raw = values[name];
    if (raw === undefined || raw === '') {
      return;
    }
    // 口令不做 trim：首尾空格也是口令的一部分，后端拿到什么就存什么
    const value = name === 'password' ? str(raw) : trimmed(raw);
    if (FIRST_CLASS_FIELDS.has(name)) {
      assignFirstClass(request, name, value);
      return;
    }
    extras[name] = value;
  });
  const code = trimmed(values.verificationCode);
  request.verificationCode = code || undefined;
  request.agreementAccepted = agreementAccepted;
  request.captchaToken = captcha.captchaToken;
  request.captchaCode = trimmed(captcha.captchaCode) || undefined;
  if (Object.keys(extras).length > 0) {
    request.extras = extras;
  }
  return request;
}

function assignFirstClass(request: RegisterRequest, name: string, value: string): void {
  switch (name) {
    case 'username':
      request.username = value;
      return;
    case 'password':
      request.password = value;
      return;
    case 'email':
      request.email = value;
      return;
    case 'mobile':
      request.mobile = value;
      return;
    case 'mobileCountryCode':
      request.mobileCountryCode = value;
      return;
    case 'displayName':
      request.displayName = value;
      return;
    case 'invitationCode':
      request.invitationCode = value;
      return;
    default:
      return;
  }
}

function message(exception: unknown, fallback: string): string {
  return exception instanceof Error && exception.message ? exception.message : fallback;
}

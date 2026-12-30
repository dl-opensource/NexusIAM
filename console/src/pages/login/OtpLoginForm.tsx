import { useEffect, useState } from 'react';
import { Alert, Button, Input, Space, Typography } from 'antd';
import { authApi, type LoginResult } from '@/api/auth';
import { ApiError, ErrorCode } from '@/api/client';
import { CaptchaField, type CaptchaAnswer } from './CaptchaField';

type Translate = (key: string, fallback?: string) => string;

/** 验证码首因子登录的两种方式：编码与后端 nxi_session.auth_method、门户 enabledMethods 用的是同一套字面量。 */
export type OtpMethod = 'SMS_OTP' | 'EMAIL_OTP';

interface OtpLoginFormProps {
  method: OtpMethod;
  /** 与口令、邮箱链接两个页签共用同一份输入，切页签不必重打一遍账号 */
  loginId: string;
  /** 协议勾选未完成时禁用提交，判据在父组件，与其余页签一致 */
  disabled: boolean;
  captchaEnabled: boolean;
  t: Translate;
  onLoginId: (value: string) => void;
  onResult: (result: LoginResult) => void;
}

type Phase = 'request' | 'sent';

function message(exception: unknown, fallback: string): string {
  return exception instanceof Error && exception.message ? exception.message : fallback;
}

/**
 * 验证码首因子登录：先发验证码，再凭验证码登录。
 *
 * <p>与「口令 + 二段验证码」不同：这里没有口令，验证码<b>即</b>首因子。后端仍会让它经过
 * MFA 策略引擎（{@code evaluateMfaFor(..., passwordless=true)}），因此租户把策略设为 ALWAYS 时，
 * 登录成功前仍需再验证一段，父组件收到 {@code MFA_REQUIRED} 后与口令登录走完全相同的路径。</p>
 *
 * <p>两条口径与后端一致，修改前端时不得改变：</p>
 * <ul>
 *   <li><b>不按 {@code sent} 分支。</b>后端对「账号不存在 / 未绑定该通道 / 状态不可用 / 联系方式为脏数据」
 *       返回逐字段相同的响应，前端一旦按其分支表述，即等于为匿名调用方执行一次账号存在性探测。
 *       因此提示一律写成「如果该账号已绑定手机…」这类条件句，与忘记密码流程同一取舍：
 *       未绑定手机的用户仍显示「已发送」，但短信不会送达。</li>
 *   <li><b>重发倒计时读取响应中的 {@code resendAfterSeconds}。</b>它取自
 *       {@code nexusiam.login.otp.resend-interval-seconds}；固定写 60 时，运维调大间隔后
 *       用户会提前点击「重新发送」，随后被服务端限流拒绝。</li>
 * </ul>
 *
 * <p>「重新发送」是退回填写账号步骤，而不是原地再发一次：图形验证码票据是一次性的，
 * 提交过一次即已核销，原地重发必然触发 CAPTCHA_FAILED。邮箱链接页签采用同一处理方式。</p>
 */
export function OtpLoginForm({
  method,
  loginId,
  disabled,
  captchaEnabled,
  t,
  onLoginId,
  onResult,
}: OtpLoginFormProps) {
  const sms = method === 'SMS_OTP';
  const [phase, setPhase] = useState<Phase>('request');
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [captcha, setCaptcha] = useState<CaptchaAnswer>({});
  /** 自增即让 CaptchaField 换一张图：票据是一次性的，提交过一次就不能再拿去发验证码 */
  const [captchaRefresh, setCaptchaRefresh] = useState(0);
  const [countdown, setCountdown] = useState(0);
  const [ttlMinutes, setTtlMinutes] = useState(0);

  useEffect(() => {
    if (countdown <= 0) {
      return undefined;
    }
    const timer = window.setInterval(() => setCountdown((value) => (value <= 1 ? 0 : value - 1)), 1000);
    return () => window.clearInterval(timer);
  }, [countdown]);

  const captchaBlocked = captchaEnabled && !(captcha.captchaToken && captcha.captchaCode?.trim());

  const request = async () => {
    if (!loginId.trim() || captchaBlocked || countdown > 0) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const result = await authApi.otpLogin({
        loginId: loginId.trim(),
        channel: sms ? 'SMS' : 'EMAIL',
        // 只在后端确实要校验时才带：总闸落下时多送一个一次性凭据没有意义
        ...(captchaEnabled ? captcha : {}),
      });
      setPhase('sent');
      setCode('');
      setTtlMinutes(Math.ceil((result.ttlSeconds ?? 0) / 60));
      setCountdown(result.resendAfterSeconds ?? 0);
      setNotice(
        sms
          ? t('login.otp.sent.sms', '如果该账号已绑定手机，验证码已通过短信发出')
          : t('login.otp.sent.email', '如果该账号已绑定邮箱，验证码已发出'),
      );
    } catch (exception) {
      if (exception instanceof ApiError && exception.code === ErrorCode.CAPTCHA_FAILED) {
        setCaptchaRefresh((value) => value + 1);
      }
      setError(message(exception, t('login.otp.error', '发送失败，请稍后重试')));
    } finally {
      setBusy(false);
    }
  };

  const submit = async () => {
    if (!code.trim()) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      onResult(await authApi.otpLoginVerify({ code: code.trim() }));
    } catch (exception) {
      // 刻意不清空输入：后端在「验证码不正确」时并不核销令牌，用户改一位重填还能用；
      // 清掉反而是把一个仍有效的验证码丢了。真正被核销掉的是登录成功那一次，那时整页已经走了。
      setError(message(exception, t('login.otp.codeInvalid', '验证码不正确或已过期')));
    } finally {
      setBusy(false);
    }
  };

  const sendLabel = t('login.otp.send', '发送验证码');
  const resendLabel = t('login.otp.resend', '重新发送');

  return (
    <Space orientation="vertical" size={12} style={{ width: '100%' }}>
      <Typography.Text type="secondary" style={{ fontSize: 13 }}>
        {sms
          ? t('login.otp.hint.sms', '输入账号，验证码会发送到该账号已绑定的手机')
          : t('login.otp.hint.email', '输入账号，验证码会发送到该账号已绑定的邮箱')}
      </Typography.Text>

      {error ? <Alert type="error" showIcon title={error} closable={{ onClose: () => setError(null) }} /> : null}

      {phase === 'sent' ? (
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          <Alert
            type="info"
            showIcon
            title={notice}
            description={
              ttlMinutes > 0
                ? `${t('login.otp.ttl', '验证码有效期')} ${ttlMinutes} min`
                : undefined
            }
          />
          <Input
            size="large"
            value={code}
            autoFocus
            // 位数由 nexusiam.login.otp.digits 决定，后端把它夹在 4..10 之间，这里按上限放开
            maxLength={10}
            placeholder={t('login.otp.code', '验证码')}
            autoComplete="one-time-code"
            inputMode="numeric"
            className="nx-mono"
            onChange={(event) => setCode(event.target.value)}
            onPressEnter={submit}
          />
          <Button block type="primary" size="large" loading={busy} disabled={!code.trim()} onClick={submit}>
            {t('login.submit', '登录')}
          </Button>
          <Button
            type="link"
            size="small"
            style={{ padding: 0 }}
            disabled={busy || countdown > 0}
            onClick={() => {
              setPhase('request');
              setError(null);
            }}
          >
            {countdown > 0 ? `${resendLabel} (${countdown}s)` : resendLabel}
          </Button>
        </Space>
      ) : (
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          <Input
            size="large"
            value={loginId}
            autoFocus
            placeholder={t('login.username', '用户名 / 邮箱 / 手机号')}
            autoComplete="username"
            onChange={(event) => onLoginId(event.target.value)}
            onPressEnter={request}
          />
          {/* 不需要校验时 CaptchaField 自己返回 null，Space 会连占位一起丢掉，不留一道空白 */}
          <CaptchaField
            enabled={captchaEnabled}
            refreshSignal={captchaRefresh}
            // 只在提交进行中锁住：请求飞行时换图会把正在校验的那张票据作废
            disabled={busy}
            t={t}
            onChange={setCaptcha}
          />
          <Button
            block
            type="primary"
            size="large"
            loading={busy}
            disabled={!loginId.trim() || disabled || captchaBlocked || countdown > 0}
            onClick={request}
          >
            {countdown > 0 ? `${sendLabel} (${countdown}s)` : sendLabel}
          </Button>
        </Space>
      )}
    </Space>
  );
}

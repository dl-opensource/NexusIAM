import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Alert, Button, Input, Segmented, Space, Spin, Typography } from 'antd';
import { authApi, type LoginResult, type MfaChallenge, type MfaVerifyRequest } from '@/api/auth';
import { usePortalPage } from '@/hooks/usePortalPage';
import { describePasskeyError, getPasskeyAssertion, isPasskeySupported } from '@/utils/webauthn';
import { factorLabel } from './methods';

const POLL_INTERVAL_MS = 3000;

/**
 * 二段认证真正可用的因子。
 *
 * WEBAUTHN 与 PASSKEY 在后端是同一套凭证（MfaFactors.isPasswordless 同等对待），合并成一个入口。
 * MAGIC_LINK 作为二段因子时会把用户带去新标签页、丢掉内存里的 mfaToken，因此不在这里出现 ——
 * 它已经作为一段登录方式提供。
 */
const SERVED_FACTORS = ['TOTP', 'PASSKEY', 'EMAIL_OTP', 'SMS_OTP', 'PUSH', 'RECOVERY_CODE'];

/** 需要先调 /mfa/challenge 下发凭证的因子。TOTP 与恢复码本地即可算出。 */
const NEEDS_CHALLENGE = ['PASSKEY', 'EMAIL_OTP', 'SMS_OTP', 'PUSH'];

/** 因子名对应的词条 key；没有对应词条的因子直接回落到 methods.ts 里的中文名。 */
const FACTOR_I18N_KEYS: Record<string, string | undefined> = {
  TOTP: 'login.mfa.totp',
  PASSKEY: 'login.mfa.webauthn',
  EMAIL_OTP: 'login.mfa.email',
  SMS_OTP: 'login.mfa.sms',
  PUSH: 'login.mfa.push',
  RECOVERY_CODE: 'login.mfa.recovery',
};

/** 因子页签文案：词条 → 内置中文名 → 后端编码本身。 */
function factorText(factor: string, t: Translate): string {
  const key = FACTOR_I18N_KEYS[factor];
  return key ? t(key, factorLabel(factor)) : factorLabel(factor);
}

type VerifyPayload = Omit<MfaVerifyRequest, 'mfaToken' | 'factor'>;

/** 门户取词函数，与 usePortalPage 的 t 同签名。 */
type Translate = (key: string, fallback?: string) => string;

interface MfaStepProps {
  mfaToken: string;
  factors?: string[];
  preferredFactor?: string;
  reason?: string;
  expiresInSeconds?: number;
  onResult: (result: LoginResult) => void;
  onBack: () => void;
}

/**
 * 二段认证步骤。
 *
 * MFA 在控制台里是一种独立编辑、独立发布的页面类型，标题、副标题与提交按钮文案取自其自身的
 * 配置（usePortalPage('MFA')）；因子名与提示语一律使用词条表，租户不配也能显示内置中文。
 */
export function MfaStep({
  mfaToken,
  factors,
  preferredFactor,
  reason,
  expiresInSeconds,
  onResult,
  onBack,
}: MfaStepProps) {
  const { snapshot, t } = usePortalPage('MFA');
  /** 后端给出的可选因子（已归一化：WEBAUTHN 并入 PASSKEY）。 */
  const offered = useMemo(() => {
    const requested = (factors ?? [])
      .map((factor) => factor.toUpperCase())
      .map((factor) => (factor === 'WEBAUTHN' ? 'PASSKEY' : factor));
    return Array.from(new Set(requested));
  }, [factors]);
  const available = useMemo(() => {
    const servable = offered.filter((factor) => SERVED_FACTORS.includes(factor));
    if (servable.length > 0) {
      return servable;
    }
    // 后端未提供任何可用因子时退回 TOTP，否则该步骤会渲染为空白
    if (offered.length === 0) {
      return ['TOTP'];
    }
    // 后端提供了名单、但其中没有本页可渲染的因子（典型是策略只放行魔法链接）：
    // 此时退回 TOTP 会渲染出必然被服务端拒绝的表单，因此改为明确提示原因。
    return [];
  }, [offered]);

  const [factor, setFactor] = useState(() => {
    const preferred = preferredFactor?.toUpperCase();
    const normalized = preferred === 'WEBAUTHN' ? 'PASSKEY' : preferred;
    return normalized && available.includes(normalized) ? normalized : available[0] ?? 'TOTP';
  });
  const [challenge, setChallenge] = useState<MfaChallenge | null>(null);
  const [code, setCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [issuing, setIssuing] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [countdown, setCountdown] = useState(0);
  const [pushStatus, setPushStatus] = useState<string | null>(null);
  const alive = useRef(true);

  // onResult 由父组件内联传入，每次渲染都是新函数；不存进 ref 就会把下面的挑战副作用拖成死循环
  const onResultRef = useRef(onResult);
  onResultRef.current = onResult;

  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const verify = useCallback(
    async (target: string, payload: VerifyPayload) => {
      setVerifying(true);
      setError(null);
      try {
        const result = await authApi.mfaVerify({ mfaToken, factor: target, ...payload });
        if (alive.current) {
          onResultRef.current(result);
        }
      } catch (exception) {
        if (alive.current) {
          setError(errorMessage(exception, t));
        }
      } finally {
        if (alive.current) {
          setVerifying(false);
        }
      }
    },
    [mfaToken, t],
  );

  const runPasskey = useCallback(
    async (issued: MfaChallenge) => {
      if (!isPasskeySupported()) {
        setError(t('login.mfa.webauthn.unsupported', '当前浏览器不支持 Passkey，请改用其他因子'));
        return;
      }
      let assertion;
      try {
        assertion = await getPasskeyAssertion(issued.publicKeyOptions ?? {});
      } catch (exception) {
        // 浏览器抛的是英文 DOMException，SecurityError（http 直连部署）尤其需要转成中文说明；
        // 校验请求的报错由 verify 自行处理，不经过这里
        if (alive.current) {
          setError(describePasskeyError(exception));
        }
        return;
      }
      await verify(issued.factor || 'PASSKEY', {
        challengeId: issued.challengeId,
        credentialId: assertion.credentialId,
        authenticatorResponseJson: assertion.responseJson,
      });
    },
    [verify, t],
  );

  const issue = useCallback(
    async (target: string, forceResend: boolean) => {
      setCode('');
      setError(null);
      setChallenge(null);
      if (!NEEDS_CHALLENGE.includes(target)) {
        return;
      }
      setIssuing(true);
      try {
        const issued = await authApi.mfaChallenge({ mfaToken, factor: target, forceResend });
        if (!alive.current) {
          return;
        }
        setChallenge(issued);
        setCountdown(issued.resendAfterSeconds ?? 0);
        if (target === 'PUSH') {
          setPushStatus('PENDING');
        }
        if (target === 'PASSKEY' && issued.publicKeyOptions) {
          await runPasskey(issued);
        }
      } catch (exception) {
        if (alive.current) {
          setError(errorMessage(exception, t));
        }
      } finally {
        if (alive.current) {
          setIssuing(false);
        }
      }
    },
    [mfaToken, runPasskey, t],
  );

  // 自动下发对每个 (mfaToken, factor) 只执行一次：StrictMode 的双调用会让这个 effect 重跑，
  // 短信与邮件因子于是给用户连发两条验证码，还白烧一次下发额度。
  // 手动重发走 onResend → issue(factor, true)，不经过这个 effect，不受守卫影响。
  const autoIssued = useRef<string | null>(null);

  useEffect(() => {
    if (available.length === 0) {
      return;
    }
    const key = `${mfaToken}:${factor}`;
    if (autoIssued.current === key) {
      return;
    }
    autoIssued.current = key;
    setPushStatus(null);
    void issue(factor, false);
  }, [available.length, factor, issue, mfaToken]);

  useEffect(() => {
    if (countdown <= 0) {
      return;
    }
    const timer = window.setInterval(() => {
      setCountdown((value) => (value <= 1 ? 0 : value - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [countdown]);

  /**
   * 推送因子：先轮询状态，用户在手机上同意之后才调一次 verify。
   * 直接用 verify 轮询的话，每次"还没同意"都算一次校验失败，几次就把重试额度耗光了。
   */
  useEffect(() => {
    if (factor !== 'PUSH' || !challenge || pushStatus !== 'PENDING') {
      return;
    }
    const pollPush = async () => {
      try {
        const polled = await authApi.mfaChallengeStatus(mfaToken, challenge.challengeId);
        if (!alive.current) {
          return;
        }
        setPushStatus(polled.status);
        if (polled.status === 'APPROVED') {
          await verify('PUSH', { challengeId: challenge.challengeId });
        } else if (polled.status === 'DENIED') {
          setError(t('login.mfa.push.denied', '已在手机上拒绝本次登录'));
        } else if (polled.status === 'EXPIRED' || polled.status === 'NOT_FOUND') {
          setError(t('login.mfa.push.expired', '推送已过期，请重新下发'));
        }
      } catch {
        // 轮询期间网络抖动是常态，下一个周期继续，不打断用户
      }
    };

    const timer = window.setInterval(() => {
      void pollPush();
    }, POLL_INTERVAL_MS);

    return () => window.clearInterval(timer);
  }, [factor, challenge, pushStatus, mfaToken, verify, t]);

  const busy = issuing || verifying;
  const subtitle = snapshot.subtitleText || reason || t('login.mfa.subtitle', '请输入验证码以完成登录');

  return (
    <div>
      <Typography.Title level={5} style={{ margin: '0 0 6px', fontSize: 17 }}>
        {snapshot.titleText || t('login.mfa.title', '两步验证')}
      </Typography.Title>
      <Typography.Paragraph type="secondary" style={{ fontSize: 13, marginBottom: 18 }}>
        {subtitle}
        {expiresInSeconds
          ? `（${t('login.mfa.expiresIn', '请在有效期内完成')}：${Math.ceil(expiresInSeconds / 60)} min）`
          : ''}
      </Typography.Paragraph>

      {available.length > 1 ? (
        <Segmented
          block
          value={factor}
          onChange={(value) => setFactor(String(value))}
          options={available.map((item) => ({
            label: factorText(item, t),
            value: item,
          }))}
          style={{ marginBottom: 18 }}
        />
      ) : null}

      {error ? <Alert type="error" showIcon title={error} style={{ marginBottom: 14 }} /> : null}

      {available.length === 0 ? (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 14 }}
          title={t('login.mfa.unservable.title', '当前策略要求的验证方式无法在此完成')}
          description={t(
            'login.mfa.unservable.desc',
            '服务端本次放行的因子需要跳转到其他页面（例如魔法链接），请返回重新登录并改用对应的登录方式。',
          )}
        />
      ) : issuing ? (
        <div style={{ padding: '24px 0', textAlign: 'center' }}>
          <Spin />
          <div style={{ marginTop: 10, color: 'var(--nx-muted)', fontSize: 13 }}>
            {t('login.mfa.issuing', '正在下发验证凭证…')}
          </div>
        </div>
      ) : (
        <FactorBody
          t={t}
          factor={factor}
          challenge={challenge}
          code={code}
          submitText={snapshot.submitButtonText}
          onCodeChange={setCode}
          verifying={verifying}
          waitingForPush={factor === 'PUSH' && pushStatus === 'PENDING'}
          countdown={countdown}
          onResend={() => void issue(factor, true)}
          onRetryPasskey={() => challenge && void runPasskey(challenge)}
          onSubmit={() => void verify(factor, { code: code.trim(), challengeId: challenge?.challengeId })}
        />
      )}

      <div style={{ marginTop: 20 }}>
        <Button type="link" size="small" onClick={onBack} disabled={busy} style={{ padding: 0 }}>
          {t('login.mfa.back', '返回重新登录')}
        </Button>
      </div>
    </div>
  );
}

function FactorBody({
  t,
  factor,
  challenge,
  code,
  submitText,
  onCodeChange,
  verifying,
  waitingForPush,
  countdown,
  onResend,
  onRetryPasskey,
  onSubmit,
}: {
  t: Translate;
  factor: string;
  challenge: MfaChallenge | null;
  code: string;
  /** MFA 页面配置里的提交按钮文案，缺省时用词条 */
  submitText?: string;
  onCodeChange: (value: string) => void;
  verifying: boolean;
  waitingForPush: boolean;
  countdown: number;
  onResend: () => void;
  onRetryPasskey: () => void;
  onSubmit: () => void;
}) {
  if (factor === 'PASSKEY') {
    const supported = isPasskeySupported();
    return (
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        <Typography.Text type="secondary" style={{ fontSize: 13 }}>
          {!supported
            ? t('login.mfa.webauthn.unsupported', '当前浏览器不支持 Passkey，请改用其他因子')
            : verifying
              ? t('login.mfa.webauthn.verifying', '正在校验断言…')
              : t('login.mfa.webauthn.hint', '使用已注册的 Passkey 或安全密钥完成验证')}
        </Typography.Text>
        <Button block type="primary" size="large" loading={verifying} disabled={!supported} onClick={onRetryPasskey}>
          {submitText || t('login.mfa.webauthn.submit', '使用 Passkey 验证')}
        </Button>
      </Space>
    );
  }

  if (factor === 'PUSH') {
    const resendLabel = t('login.mfa.push.resend', '重新推送');
    return (
      <Space orientation="vertical" size={14} style={{ width: '100%' }} align="center">
        {waitingForPush ? <Spin /> : null}
        <Typography.Text type="secondary" style={{ fontSize: 13, textAlign: 'center' }}>
          {waitingForPush
            ? t('login.mfa.push.pending', '已推送到你的设备，请在手机上确认')
            : t('login.mfa.push.updated', '推送状态已更新')}
        </Typography.Text>
        {challenge?.numberMatching != null ? (
          <>
            <div style={{ fontSize: 30, fontWeight: 600, letterSpacing: '0.12em', fontVariantNumeric: 'tabular-nums' }}>
              {challenge.numberMatching}
            </div>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {t('login.mfa.push.numberMatching', '请在手机上选择与上方一致的数字')}
            </Typography.Text>
          </>
        ) : null}
        <Button size="small" onClick={onResend} disabled={countdown > 0 || verifying}>
          {countdown > 0 ? `${resendLabel} (${countdown}s)` : resendLabel}
        </Button>
      </Space>
    );
  }

  const isOtp = factor === 'EMAIL_OTP' || factor === 'SMS_OTP';
  const resendLabel = t('login.otp.resend', '重新发送');
  const hint = isOtp && challenge?.maskedTarget
    ? `${t('login.otp.sentTo', '验证码已发送至')} ${challenge.maskedTarget}`
    : factor === 'TOTP'
      ? t('login.mfa.totp.hint', '输入身份验证器 App 上的 6 位动态口令')
      : factor === 'RECOVERY_CODE'
        ? t('login.mfa.recovery.hint', '输入注册时保存的恢复码，每个恢复码只能使用一次')
        : undefined;

  const codeLabel = factor === 'RECOVERY_CODE'
    ? t('login.mfa.recovery.code', '恢复码')
    : t('login.otp.code', '验证码');

  return (
    <Space orientation="vertical" size={12} style={{ width: '100%' }}>
      {hint ? (
        <Typography.Text type="secondary" style={{ fontSize: 13 }}>
          {hint}
        </Typography.Text>
      ) : null}
      <Input
        size="large"
        value={code}
        autoFocus
        autoComplete="one-time-code"
        // 恢复码带字母与连字符，给它数字键盘等于让人打不出来；其余因子都是纯数字
        inputMode={factor === 'RECOVERY_CODE' ? 'text' : 'numeric'}
        aria-label={codeLabel}
        placeholder={codeLabel}
        onChange={(event) => onCodeChange(event.target.value)}
        onPressEnter={onSubmit}
        maxLength={factor === 'RECOVERY_CODE' ? 64 : 16}
        className={factor === 'TOTP' ? 'nx-mono' : undefined}
        style={factor === 'TOTP' ? { letterSpacing: '0.4em', textAlign: 'center', fontSize: 20 } : undefined}
      />
      <Button block type="primary" size="large" loading={verifying} disabled={!code.trim()} onClick={onSubmit}>
        {submitText || t('login.mfa.submit', '验证并登录')}
      </Button>
      {isOtp ? (
        <Button type="link" size="small" onClick={onResend} disabled={countdown > 0 || verifying} style={{ padding: 0 }}>
          {countdown > 0 ? `${resendLabel} (${countdown}s)` : resendLabel}
        </Button>
      ) : null}
    </Space>
  );
}

function errorMessage(exception: unknown, t: Translate): string {
  return exception instanceof Error && exception.message
    ? exception.message
    : t('login.error.verify', '验证失败，请重试');
}

import { useEffect, useState } from 'react';
import { Alert, Button, Input, Segmented, Space, Typography } from 'antd';
import { authApi } from '@/api/auth';
import { usePortalPage } from '@/hooks/usePortalPage';

interface ForgotPasswordStepProps {
  /** 邮件里的链接 /login?reset=<token> 带进来的令牌，有值就直接进入设置新口令阶段 */
  token?: string;
  loginId?: string;
  onDone: () => void;
  onBack: () => void;
}

type Phase = 'request' | 'sent' | 'reset';

/**
 * 忘记密码：先申请令牌，再凭令牌设置新口令。
 *
 * 两个阶段都是匿名接口。后端为了防账号枚举，申请阶段无论账号存不存在都回同样的响应，
 * 所以这里不能拿 sent 去告诉用户"已发送到你的邮箱"之外的任何事，未收到时只能引导他去查令牌。
 *
 * FORGOT 在控制台里是一种独立编辑、独立发布的页面类型，标题、副标题与提交按钮文案都取自它自己
 * 的配置（usePortalPage('FORGOT')），而不是沿用登录页的文案。
 */
export function ForgotPasswordStep({ token, loginId, onDone, onBack }: ForgotPasswordStepProps) {
  const { snapshot, t } = usePortalPage('FORGOT');
  const [phase, setPhase] = useState<Phase>(token ? 'reset' : 'request');
  const [channel, setChannel] = useState<'EMAIL' | 'SMS'>('EMAIL');
  const [account, setAccount] = useState(loginId ?? '');
  const [resetToken, setResetToken] = useState(token ?? '');
  const [newPassword, setNewPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // 用户先打开忘记密码、之后才点邮件链接时，token 会晚到
  useEffect(() => {
    if (token) {
      setResetToken(token);
      setPhase('reset');
    }
  }, [token]);

  const mismatch = confirm.length > 0 && confirm !== newPassword;

  const title = snapshot.titleText || t('login.forgot.title', '找回密码');
  const submitText = snapshot.submitButtonText || t('login.forgot.submit', '发送重置链接');

  const request = async () => {
    if (!account.trim()) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const result = await authApi.forgotPassword({ loginId: account.trim(), channel });
      setNotice(
        channel === 'SMS'
          ? t('login.forgot.sent.sms', '如果该账号已绑定手机，重置验证码已通过短信发出')
          : t('login.forgot.sent', '如果该账号存在，重置链接已发出，请留意查收'),
      );
      setPhase(result.sent === false ? 'request' : 'sent');
      if (result.sent === false) {
        setError(
          t('login.forgot.error.noChannel', '该账号未绑定可用的联系方式，请联系管理员重置口令'),
        );
      }
    } catch (exception) {
      setError(message(exception, t('login.forgot.error.request', '申请失败，请稍后重试')));
    } finally {
      setBusy(false);
    }
  };

  const submit = async () => {
    if (!resetToken.trim() || !newPassword || mismatch) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await authApi.resetPassword({ token: resetToken.trim(), newPassword });
      onDone();
    } catch (exception) {
      setError(message(exception, t('login.forgot.error.reset', '口令重置失败，令牌可能已过期')));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <Typography.Title level={5} style={{ margin: '0 0 6px', fontSize: 17 }}>
        {title}
      </Typography.Title>
      <Typography.Paragraph type="secondary" style={{ fontSize: 13, marginBottom: 18 }}>
        {/* 页面配置中的副标题描述「申请重置」步骤；已持令牌修改口令时沿用该文案会产生误导 */}
        {phase === 'reset'
          ? t('login.forgot.resetSubtitle', '输入收到的重置令牌并设置新口令')
          : snapshot.subtitleText || t('login.forgot.subtitle', '填写账号后，重置链接将发送至已绑定的邮箱或手机')}
      </Typography.Paragraph>

      {error ? <Alert type="error" showIcon title={error} style={{ marginBottom: 14 }} /> : null}
      {notice && phase !== 'request' ? (
        <Alert type="info" showIcon title={notice} style={{ marginBottom: 14 }} />
      ) : null}

      {phase === 'reset' ? (
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          <Input
            size="large"
            value={resetToken}
            placeholder={t('login.forgot.token', '重置令牌')}
            autoComplete="one-time-code"
            className="nx-mono"
            onChange={(event) => setResetToken(event.target.value)}
          />
          <Input.Password
            size="large"
            value={newPassword}
            placeholder={t('login.forgot.newPassword', '新口令')}
            autoComplete="new-password"
            onChange={(event) => setNewPassword(event.target.value)}
          />
          <Input.Password
            size="large"
            status={mismatch ? 'error' : undefined}
            value={confirm}
            placeholder={t('login.forgot.confirmPassword', '确认新口令')}
            autoComplete="new-password"
            onChange={(event) => setConfirm(event.target.value)}
            onPressEnter={submit}
          />
          {mismatch ? (
            <Typography.Text type="danger" style={{ fontSize: 12 }}>
              {/* 与注册页共用同一条词条：两处要表达的是同一件事，分开维护只会翻译两遍 */}
              {t('register.passwordMismatch', '两次输入的口令不一致')}
            </Typography.Text>
          ) : null}
          <Button
            block
            type="primary"
            size="large"
            loading={busy}
            disabled={!resetToken.trim() || !newPassword || mismatch}
            onClick={submit}
          >
            {t('login.forgot.reset', '重置口令')}
          </Button>
        </Space>
      ) : (
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          <Input
            size="large"
            value={account}
            placeholder={t('login.username', '用户名 / 邮箱 / 手机号')}
            autoComplete="username"
            onChange={(event) => setAccount(event.target.value)}
            onPressEnter={phase === 'request' ? request : undefined}
          />
          <Segmented
            block
            value={channel}
            onChange={(value) => setChannel(value === 'SMS' ? 'SMS' : 'EMAIL')}
            options={[
              { label: t('login.forgot.channel.email', '邮箱'), value: 'EMAIL' },
              { label: t('login.forgot.channel.sms', '短信'), value: 'SMS' },
            ]}
          />
          <Button
            block
            type="primary"
            size="large"
            loading={busy}
            disabled={!account.trim()}
            onClick={request}
          >
            {submitText}
          </Button>
        </Space>
      )}

      {phase === 'sent' ? (
        <div style={{ marginTop: 14 }}>
          <Button block size="large" onClick={() => setPhase('reset')}>
            {t('login.forgot.goReset', '我已收到令牌，去设置新口令')}
          </Button>
        </div>
      ) : null}

      <div style={{ marginTop: 20 }}>
        <Button type="link" size="small" onClick={onBack} disabled={busy} style={{ padding: 0 }}>
          {t('login.forgot.back', '返回登录')}
        </Button>
      </div>
    </div>
  );
}

function message(exception: unknown, fallback: string): string {
  return exception instanceof Error && exception.message ? exception.message : fallback;
}

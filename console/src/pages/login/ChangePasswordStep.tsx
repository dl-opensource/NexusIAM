import { useState } from 'react';
import { Alert, Button, Input, Space, Typography } from 'antd';
import { authApi } from '@/api/auth';

interface ChangePasswordStepProps {
  /** 登录流程下发的改密票据，凭它可以在未建立会话的情况下改口令 */
  passwordChangeToken?: string;
  /** 强制改密（首次登录/口令过期）时不允许取消 */
  forced: boolean;
  /** 嵌在个人设置里时用常规尺寸，标题交给外层容器 */
  compact?: boolean;
  /**
   * 门户取词函数，由登录页传入其 {@code usePortalPage('LOGIN').t}。
   *
   * <p>缺省时直接使用内置中文：本组件也嵌在控制台的个人设置中，而 {@code useI18n} 在没有
   * I18nProvider 的位置会直接抛错（控制台的品牌预览即属于该上下文），因此不在这里自行读取上下文。
   * 改密没有独立的登录页类型，沿用 LOGIN 的词条与页面级覆盖。</p>
   */
  t?: (key: string, fallback?: string) => string;
  onDone: () => void;
  /** 只有登录流程里的非强制改密才有取消按钮，compact 模式下不需要传 */
  onCancel?: () => void;
}

/**
 * 登录过程中的改密步骤。
 *
 * <p>不再要求填写旧口令：调用方的身份要么来自一次性 {@code passwordChangeToken}，要么来自已经
 * 建立的会话，两者都足以证明是本人。补偿控制是改完之后该用户其它设备上的会话一律终止。</p>
 *
 * <p>改完之后的去向由调用方决定，两条路径的后端行为不同：带票据的强制改密会清掉会话，必须回
 * 登录页用新口令重新登；不带票据的自助改密保留当前会话，调用方刷新用户信息即可继续用。</p>
 */
export function ChangePasswordStep({
  passwordChangeToken,
  forced,
  compact = false,
  t,
  onDone,
  onCancel,
}: ChangePasswordStepProps) {
  const [newPassword, setNewPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const text = t ?? ((_key: string, fallback?: string) => fallback ?? '');

  const mismatch = confirm.length > 0 && confirm !== newPassword;

  const submit = async () => {
    if (!newPassword || mismatch) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await authApi.changePassword({
        newPassword,
        passwordChangeToken,
        revokeOtherSessions: true,
      });
      onDone();
    } catch (exception) {
      setError(
        exception instanceof Error && exception.message
          ? exception.message
          : text('login.changePassword.error', '口令修改失败'),
      );
    } finally {
      setBusy(false);
    }
  };

  const size = compact ? 'medium' : 'large';
  const newPasswordLabel = text('login.changePassword.new', '新口令');
  const confirmLabel = text('login.changePassword.confirm', '确认新口令');

  return (
    <div>
      {compact ? null : (
        <>
          <Typography.Title level={5} style={{ margin: '0 0 6px', fontSize: 17 }}>
            {text('login.changePassword.title', '修改登录口令')}
          </Typography.Title>
          <Typography.Paragraph type="secondary" style={{ fontSize: 13, marginBottom: 18 }}>
            {passwordChangeToken
              ? `${forced
                  ? text('login.changePassword.forced', '按安全策略，本次登录必须先设置新口令')
                  : text('login.changePassword.subtitle', '设置一个新口令')}。${text(
                  'login.changePassword.reloginHint',
                  '设置完成后其他设备上的会话会被一并终止，需要返回登录页用新口令重新登录。',
                )}`
              : `${text('login.changePassword.subtitle', '设置一个新口令')}。${text(
                  'login.changePassword.keepSessionHint',
                  '其他设备上的会话会被一并终止，当前设备保持登录。',
                )}`}
          </Typography.Paragraph>
        </>
      )}

      {error ? <Alert type="error" showIcon title={error} style={{ marginBottom: 14 }} /> : null}

      <Space orientation="vertical" size={12} style={{ width: compact ? 320 : '100%' }}>
        <Input.Password
          size={size}
          value={newPassword}
          aria-label={newPasswordLabel}
          placeholder={newPasswordLabel}
          autoComplete="new-password"
          onChange={(event) => setNewPassword(event.target.value)}
        />
        <Input.Password
          size={size}
          status={mismatch ? 'error' : undefined}
          value={confirm}
          aria-label={confirmLabel}
          placeholder={confirmLabel}
          autoComplete="new-password"
          onChange={(event) => setConfirm(event.target.value)}
          // 只挂在确认框上：第一个框回车就提交等于跳过二次确认
          onPressEnter={submit}
        />
        {mismatch ? (
          <Typography.Text type="danger" style={{ fontSize: 12 }}>
            {text('login.changePassword.mismatch', '两次输入的口令不一致')}
          </Typography.Text>
        ) : null}
        <Button
          block={!compact}
          type="primary"
          size={size}
          loading={busy}
          disabled={!newPassword || mismatch}
          onClick={submit}
        >
          {passwordChangeToken
            ? text('login.changePassword.set', '设置口令')
            : text('login.changePassword.submit', '修改口令')}
        </Button>
        {!forced && !compact ? (
          <Button type="link" size="small" onClick={() => onCancel?.()} style={{ padding: 0 }}>
            {text('common.cancel', '取消')}
          </Button>
        ) : null}
      </Space>
    </div>
  );
}

import { useEffect, useState } from 'react';
import { Alert, Input, Modal, Space, Typography } from 'antd';
import { post, reasonOf } from '@/api/client';
import { Hint, KeyValue } from '@/components/ui';
import { toastSuccess } from '@/store/feedback';

export interface MfaResetSubject {
  id: number;
  username?: string;
  displayName?: string;
}

/** 与后端 MfaAdminResetService.REASON_MAX 一致：前端提前拦截，避免填写超长内容后才被拒绝。 */
const REASON_MAX = 512;

interface ResetCounts {
  totp?: number;
  webauthn?: number;
  pushDevices?: number;
  recoveryCodes?: number;
}

/**
 * 服务台重置某个用户的全部 MFA 因子。
 *
 * <p>打的是 {@code POST /api/v1/users/{id}/mfa/reset}（权限点 {@code mfa:reset}）。
 * 这条通道存在的理由：用户自助解绑因子要先通过 MFA，而「认证器已丢失」正是需要解绑的原因。</p>
 *
 * <p><b>理由必填。</b>这是一次降低账号认证强度的操作，事后唯一能回答「谁凭什么把某个人的
 * 第二因子拿掉了」的就是那条审计。所以这里不用 {@code ConfirmAction} 的一句确认，
 * 而是一个必须填写理由的表单。</p>
 *
 * <p>重置成功后就地显示各类因子的实际作废条数，而不是只弹一句「已重置」：
 * 服务台需要据此告诉用户「认证器、指纹、恢复码均已丢失，请全部重新绑定」。</p>
 */
export function UserMfaResetModal({
  subject,
  onClose,
  onDone,
}: {
  subject: MfaResetSubject | null;
  onClose: () => void;
  onDone?: () => void | Promise<void>;
}) {
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [counts, setCounts] = useState<ResetCounts | null>(null);

  // 每次打开都重置：绝不能把上一个人的重置理由与回执带到下一个人身上
  useEffect(() => {
    if (subject) {
      setReason('');
      setBusy(false);
      setError(null);
      setCounts(null);
    }
  }, [subject]);

  const submit = async () => {
    if (!subject) {
      return;
    }
    const trimmed = reason.trim();
    if (!trimmed) {
      setError('请填写重置理由：这是事后唯一能追溯这次操作的依据');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const result = await post<ResetCounts>(`/api/v1/users/${subject.id}/mfa/reset`, { reason: trimmed });
      setCounts(result ?? {});
      toastSuccess('MFA 已重置');
      await onDone?.();
    } catch (exception) {
      setError(reasonOf(exception));
    } finally {
      setBusy(false);
    }
  };

  const done = counts !== null;

  return (
    <Modal
      open={subject !== null}
      title={done ? 'MFA 已重置' : '重置多因素认证'}
      okText={done ? '知道了' : '确认重置'}
      cancelText="取消"
      okButtonProps={{ danger: !done }}
      confirmLoading={busy}
      cancelButtonProps={done ? { style: { display: 'none' } } : undefined}
      // 已重置的回执关闭后即丢失，误点遮罩等于丢失条数；未提交时误点则丢失已填写的理由
      mask={{ closable: false }}
      destroyOnHidden
      onOk={() => (done ? onClose() : void submit())}
      onCancel={onClose}
    >
      {done ? (
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          <Typography.Paragraph style={{ marginBottom: 0 }}>
            用户 <span className="nx-mono">{subject?.username ?? subject?.id}</span> 的以下因子已全部作废：
          </Typography.Paragraph>
          <KeyValue
            columns={2}
            items={[
              { label: 'TOTP 认证器', value: counts?.totp ?? 0 },
              { label: 'Passkey / 安全密钥', value: counts?.webauthn ?? 0 },
              { label: '推送设备', value: counts?.pushDevices ?? 0 },
              { label: '恢复码', value: counts?.recoveryCodes ?? 0 },
            ]}
          />
          <Hint>
            请让用户重新绑定认证器并重新生成恢复码。本次重置<b>没有</b>改动口令、
            <b>没有</b>终止会话、<b>没有</b>调整租户 MFA 策略——那些各有自己的入口与审计。
          </Hint>
        </Space>
      ) : (
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          {error ? <Alert type="error" showIcon title={error} /> : null}
          <Alert
            type="warning"
            showIcon
            title="这会拿掉该账号的全部第二因子"
            description="TOTP 认证器、Passkey / 安全密钥、推送设备与恢复码一并作废，账号在重新绑定前只靠口令保护。请先核验申请人身份（工牌、工单或视频核对）。"
          />
          <div>
            <Hint>重置理由（必填，≤{REASON_MAX} 字，原样进审计）</Hint>
            <Input.TextArea
              style={{ marginTop: 4 }}
              rows={3}
              maxLength={REASON_MAX}
              showCount
              value={reason}
              placeholder="例：员工手机丢失，已核验工牌，工单 INC-2231"
              onChange={(event) => {
                setReason(event.target.value);
                setError(null);
              }}
            />
          </div>
          <Hint>
            对象：{subject?.displayName || subject?.username || subject?.id}
            {subject?.username ? <span className="nx-mono">（{subject.username}）</span> : null}
          </Hint>
        </Space>
      )}
    </Modal>
  );
}
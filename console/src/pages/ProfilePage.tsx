import { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { UploadOutlined, UserOutlined } from '@ant-design/icons';
import { Alert, Avatar, Button, Input, Modal, Space, Tabs, Upload } from 'antd';
import { profileApi, type ContactChannel } from '@/api/auth';
import { reasonOf } from '@/api/client';
import { sessionApi, type MySessionSummary } from '@/api/session';
import { PageContainer } from '@/components/PageContainer';
import { SessionTable } from '@/components/SessionTable';
import {
  ConfirmAction,
  Hint,
  KeyValue,
  MetricGrid,
  SectionPanel,
  StatusTag,
  TagList,
  type MetricItem,
} from '@/components/ui';
import { ChangePasswordStep } from '@/pages/login/ChangePasswordStep';
import { AppsTab } from '@/pages/profile/AppsTab';
import { MessagesTab } from '@/pages/profile/MessagesTab';
import { SecurityTab } from '@/pages/profile/SecurityTab';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';

/** 页签键即地址栏 ?tab= 的取值，未知值一律回落到默认页签。 */
const TAB_KEYS = ['account', 'apps', 'security', 'sessions', 'messages'] as const;

type TabKey = (typeof TAB_KEYS)[number];

const DEFAULT_TAB: TabKey = 'account';

function tabOf(raw: string | null): TabKey {
  for (const key of TAB_KEYS) {
    if (key === raw) {
      return key;
    }
  }
  return DEFAULT_TAB;
}

/**
 * 个人设置。
 *
 * 改口令成功后当前会话继续有效，被终止的是这个用户在其它设备上的会话——这正是后端不再校验
 * 旧口令的补偿控制。所以这里绝不能清空本地登录态：那等于把一个还活着的会话在前端丢掉，
 * 用户会看到自己被莫名踢回登录页。改成刷新当前用户，让 mustChangePassword / passwordExpired 归零。
 *
 * 当前页签放在地址栏而不是组件内部状态里：概览页的站内信、外部邮件都要能直接把人送到
 * 「消息中心」，本地状态做不到这件事，刷新一次也会丢掉。
 */
export default function ProfilePage() {
  const { user, refresh } = useSession();
  const [searchParams, setSearchParams] = useSearchParams();
  const tab = tabOf(searchParams.get('tab'));

  const changeTab = useCallback(
    (key: string) => {
      const next = new URLSearchParams(searchParams);
      // 默认页签不写进地址栏：分享出去的链接不必带一个没有信息量的参数
      if (key === DEFAULT_TAB) {
        next.delete('tab');
      } else {
        next.set('tab', key);
      }
      // 翻页签是浏览行为不是导航行为，replace 避免后退键要按四下才离开本页
      setSearchParams(next, { replace: true });
    },
    [searchParams, setSearchParams],
  );

  const onPasswordChanged = useCallback(() => {
    toastSuccess('口令已修改，其他设备上的会话已终止');
    void refresh();
  }, [refresh]);

  if (!user) {
    return null;
  }

  return (
    <PageContainer title="个人设置" description="管理自己的资料、登录口令、多因素认证与会话，并从这里进入已授权的业务系统">
      <Tabs
        activeKey={tab}
        onChange={changeTab}
        items={[
          { key: 'account', label: '账号信息', children: <AccountPanel onPasswordChanged={onPasswordChanged} /> },
          { key: 'apps', label: '我的应用', children: <AppsTab /> },
          { key: 'security', label: '安全设置', children: <SecurityTab /> },
          { key: 'sessions', label: '登录会话', children: <SessionsPanel /> },
          { key: 'messages', label: '消息中心', children: <MessagesTab /> },
        ]}
      />
    </PageContainer>
  );
}

function AccountPanel({ onPasswordChanged }: { onPasswordChanged: () => void }) {
  const { user, refresh } = useSession();
  const [binding, setBinding] = useState<ContactChannel | null>(null);

  if (!user) {
    return null;
  }

  // /api/v1/auth/me 会重读用户行，所以刷一次就能拿到刚上传的头像与刚绑定的联系方式
  const reload = async () => {
    await refresh();
  };

  return (
    <div>
      <SectionPanel title="头像" description="仅本人可修改；管理员在用户列表中只读">
        <AvatarBlock avatar={user.avatar} onChanged={reload} />
      </SectionPanel>

      <SectionPanel title="基本资料">
        <KeyValue
          columns={2}
          items={[
            { label: '用户名', value: <span className="nx-mono">{user.username}</span> },
            { label: '显示名', value: user.displayName },
            {
              label: '邮箱',
              value: (
                <ContactValue
                  channel="EMAIL"
                  value={user.email}
                  verified={user.emailVerified}
                  onBind={() => setBinding('EMAIL')}
                  onChanged={reload}
                />
              ),
            },
            {
              label: '手机号',
              value: (
                <ContactValue
                  channel="MOBILE"
                  value={user.mobile ? `${user.mobileCountryCode ?? ''} ${user.mobile}`.trim() : undefined}
                  verified={user.mobileVerified}
                  onBind={() => setBinding('MOBILE')}
                  onChanged={reload}
                />
              ),
            },
            {
              label: '所属租户',
              value: user.tenantName || user.tenantCode ? (
                <span>
                  {user.tenantName}
                  {user.tenantCode ? <Hint> （{user.tenantCode}）</Hint> : null}
                </span>
              ) : null,
            },
            { label: '主组织', value: user.primaryOrgName },
            { label: '账号状态', value: <StatusTag value={user.status} /> },
            { label: '身份类型', value: user.principalType },
            { label: '界面语言', value: user.locale },
            {
              label: '多因素认证',
              value: user.mfaEnabled ? (
                <Space size={4}>
                  <StatusTag value="ENABLED" map={{ ENABLED: { text: '已开启' } }} />
                  <Hint>{user.mfaFactors}</Hint>
                </Space>
              ) : (
                <StatusTag value="INACTIVE" map={{ INACTIVE: { text: '未开启' } }} />
              ),
            },
            { label: '角色', value: <TagList values={user.roleCodes} /> },
            { label: '用户组', value: <TagList values={user.groupCodes} /> },
          ]}
        />
      </SectionPanel>

      <SectionPanel title="本次登录">
        <KeyValue
          columns={3}
          items={[
            { label: '登录时间', value: user.lastLoginAt ? formatTime(user.lastLoginAt) : null },
            { label: '登录 IP', value: user.loginIp ? <span className="nx-mono">{user.loginIp}</span> : null },
            { label: '会话到期', value: user.sessionExpireAt ? formatTime(user.sessionExpireAt) : null },
          ]}
        />
      </SectionPanel>

      <SectionPanel
        title="登录口令"
        description={
          user.mustChangePassword || user.passwordExpired
            ? '按安全策略当前口令已不可继续使用，请立即修改'
            : '无需填写当前口令；修改后其他设备上的会话会被终止，当前设备保持登录'
        }
      >
        <ChangePasswordStep forced={false} compact onDone={onPasswordChanged} />
      </SectionPanel>

      <ContactBindModal
        open={binding != null}
        channel={binding ?? 'EMAIL'}
        countryCode={user.mobileCountryCode}
        onClose={() => setBinding(null)}
        onBound={reload}
      />
    </div>
  );
}

function SessionsPanel() {
  const [summary, setSummary] = useState<MySessionSummary | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setSummary(await sessionApi.mine());
    } catch {
      setSummary(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const metrics: MetricItem[] = [
    { label: '活跃会话', value: summary?.activeCount },
    { label: '登录设备', value: summary?.deviceCount },
    {
      label: '疑似劫持',
      value: summary?.hijackSuspectedCount,
      tone: (summary?.hijackSuspectedCount ?? 0) > 0 ? 'danger' : undefined,
    },
  ];

  return (
    <SectionPanel
      title="我的登录会话"
      description={
        summary?.earliestExpireAt ? `最早到期的会话将于 ${formatTime(summary.earliestExpireAt)} 结束` : undefined
      }
      extra={
        <Button size="small" loading={loading} onClick={() => void load()}>
          刷新
        </Button>
      }
    >
      <div style={{ marginBottom: 14 }}>
        <MetricGrid items={metrics} />
      </div>
      <SessionTable
        sessions={summary?.sessions ?? []}
        loading={loading}
        onRevoke={async (sessionId) => {
          await sessionApi.revokeMine(sessionId);
          await load();
        }}
      />
    </SectionPanel>
  );
}

/** 与后端 FileTypeGuard.MAX_SIZE_BYTES 一致：前端提前拦截，避免上传 10MB 后才被拒绝。 */
const MAX_AVATAR_BYTES = 10 * 1024 * 1024;

/**
 * 刻意不含 image/svg+xml。后端 FileTypeGuard 的白名单中包含它，但头像这条路径显式拒绝：
 * SVG 是能在浏览器中执行脚本的文档，而它最终由与控制台同源、匿名可达的 /api/v1/assets/raw 提供，
 * 放开即等于允许每个登录用户存储一份「打开后在他人会话中执行脚本」的链接。
 */
const AVATAR_ACCEPT = 'image/png,image/jpeg,image/webp,image/gif';

function AvatarBlock({ avatar, onChanged }: { avatar?: string; onChanged: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async (action: () => Promise<unknown>, done: string) => {
    setBusy(true);
    setError(null);
    try {
      await action();
      toastSuccess(done);
      await onChanged();
    } catch (exception) {
      setError(reasonOf(exception));
    } finally {
      setBusy(false);
    }
  };

  const upload = async (file: File) => {
    if (file.size > MAX_AVATAR_BYTES) {
      setError('图片不能超过 10MB');
      return;
    }
    await run(() => profileApi.uploadAvatar(file), '头像已更新');
  };

  return (
    <Space size={16} align="start">
      <Avatar size={72} src={avatar} icon={<UserOutlined />} />
      <div>
        {error ? <Alert type="error" showIcon title={error} style={{ marginBottom: 8 }} /> : null}
        <Space size={8}>
          <Upload
            accept={AVATAR_ACCEPT}
            showUploadList={false}
            beforeUpload={(file) => {
              void upload(file);
              // 返回 false 阻止 antd 自己发请求，上传由 profileApi 走统一的拦截器
              return false;
            }}
          >
            <Button size="small" icon={<UploadOutlined />} loading={busy}>
              {avatar ? '更换头像' : '上传头像'}
            </Button>
          </Upload>
          {avatar ? (
            <ConfirmAction
              type="default"
              title="移除头像"
              okText="确认移除"
              description="移除后右上角与用户列表会回落到默认图标。已经上传的图片文件不会被删除，需要彻底清理请在「文件资产」里操作。"
              onConfirm={() => run(() => profileApi.clearAvatar(), '头像已移除')}
            >
              移除
            </ConfirmAction>
          ) : null}
        </Space>
        <div style={{ marginTop: 6 }}>
          <Hint>PNG / JPG / WebP / GIF，≤10MB。非方图会被裁成方形显示。</Hint>
        </div>
      </div>
    </Space>
  );
}

/** 已验证 / 未验证 / 未知。三态而不是两态：后端读不到用户行时会整体省略这个字段。 */
function VerifiedTag({ verified }: { verified?: boolean }) {
  if (verified == null) {
    return <StatusTag value={null} fallback="验证状态未知" />;
  }
  return verified ? (
    <StatusTag value="VERIFIED" map={{ VERIFIED: { text: '已验证', color: 'success' } }} />
  ) : (
    <StatusTag value="UNVERIFIED" map={{ UNVERIFIED: { text: '未验证' } }} />
  );
}

function ContactValue({
  channel,
  value,
  verified,
  onBind,
  onChanged,
}: {
  channel: ContactChannel;
  value?: string;
  verified?: boolean;
  onBind: () => void;
  onChanged: () => Promise<void>;
}) {
  const label = channel === 'EMAIL' ? '邮箱' : '手机号';
  return (
    <Space size={8} wrap>
      {value ? <span className="nx-mono">{value}</span> : <span className="nx-faint">未绑定</span>}
      {value ? <VerifiedTag verified={verified} /> : null}
      <Button size="small" type="link" style={{ padding: 0, height: 'auto' }} onClick={onBind}>
        {value ? '更换' : '绑定'}
      </Button>
      {value ? (
        <ConfirmAction
          title={`解绑${label}`}
          okText="确认解绑"
          description={
            <span>
              解绑后无法再用这个{label}找回密码、接收登录验证码与告警通知。
              <br />
              解绑<b>不会</b>终止你在其它设备上的会话，已经登录的设备仍然保持登录。
            </span>
          }
          onConfirm={async () => {
            await profileApi.unbindContact(channel);
            toastSuccess(`${label}已解绑`);
            await onChanged();
          }}
        >
          解绑
        </ConfirmAction>
      ) : null}
    </Space>
  );
}

/**
 * 绑定邮箱 / 手机号。三步：填新地址 → 发送验证码 → 填码确认。
 *
 * 验证码填错不是 HTTP 错误，后端回 success=false 加剩余次数，所以这里不 catch 而是就地显示，
 * 次数用尽后主动把 challengeId 清掉 —— 那条 challenge 在后端已经作废，留着只会让人一直点一直失败。
 */
function ContactBindModal({
  open,
  channel,
  countryCode,
  onClose,
  onBound,
}: {
  open: boolean;
  channel: ContactChannel;
  /** 当前手机号的国家码，用来回填前缀；换绑时大概率还是同一个 */
  countryCode?: string;
  onClose: () => void;
  onBound: () => Promise<void>;
}) {
  const isEmail = channel === 'EMAIL';
  const label = isEmail ? '邮箱' : '手机号';
  const [target, setTarget] = useState('');
  const [prefix, setPrefix] = useState('');
  const [challengeId, setChallengeId] = useState<string | null>(null);
  const [masked, setMasked] = useState<string | null>(null);
  const [code, setCode] = useState('');
  const [countdown, setCountdown] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // 每次打开都重置：弹窗绝不能残留上一次的地址与验证码
  useEffect(() => {
    if (!open) {
      return;
    }
    setTarget('');
    setPrefix(isEmail ? '' : (countryCode ?? '+86'));
    setChallengeId(null);
    setMasked(null);
    setCode('');
    setCountdown(0);
    setBusy(false);
    setError(null);
  }, [open, isEmail, countryCode]);

  useEffect(() => {
    if (countdown <= 0) {
      return;
    }
    const handle = window.setTimeout(() => setCountdown((value) => value - 1), 1000);
    return () => window.clearTimeout(handle);
  }, [countdown]);

  /** 改地址就作废已发出的验证码：它的 target 在签发时定死，后端只接受载荷中的那一个。 */
  const editTarget = (value: string) => {
    setTarget(value);
    setChallengeId(null);
    setMasked(null);
    setCode('');
    setError(null);
  };

  const sendCode = async () => {
    const value = target.trim();
    if (!value) {
      setError(`请填写要绑定的${label}`);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const result = await profileApi.sendContactCode(
        channel,
        value,
        isEmail ? undefined : prefix.trim() || undefined,
      );
      setChallengeId(result.challengeId);
      setMasked(result.maskedTarget ?? null);
      setCode('');
      setCountdown(result.resendAfterSeconds > 0 ? result.resendAfterSeconds : 60);
    } catch (exception) {
      setError(reasonOf(exception));
    } finally {
      setBusy(false);
    }
  };

  const submit = async () => {
    if (challengeId == null) {
      return;
    }
    if (!code.trim()) {
      setError('请填写收到的验证码');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const result = await profileApi.bindContact(channel, {
        challengeId,
        code: code.trim(),
        countryCode: isEmail ? undefined : prefix.trim() || undefined,
      });
      if (!result.success) {
        setCode('');
        setError(
          result.remainingAttempts > 0
            ? `${result.message ?? '验证码不正确'}，还可尝试 ${result.remainingAttempts} 次`
            : (result.message ?? '验证码不正确'),
        );
        if (result.remainingAttempts <= 0) {
          setChallengeId(null);
        }
        return;
      }
      toastSuccess(`${label}已绑定`);
      await onBound();
      onClose();
    } catch (exception) {
      setError(reasonOf(exception));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      title={`绑定${label}`}
      okText="确认绑定"
      cancelText="取消"
      confirmLoading={busy}
      okButtonProps={{ disabled: challengeId == null }}
      // 验证码已经发出去了，误点遮罩关掉就得重填地址、重新倒计时
      mask={{ closable: false }}
      onOk={() => void submit()}
      onCancel={onClose}
    >
      {error ? <Alert type="error" showIcon title={error} style={{ marginBottom: 12 }} /> : null}
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        <div>
          <Hint>{isEmail ? '新邮箱' : '新手机号'}</Hint>
          <Space.Compact style={{ width: '100%', marginTop: 4 }}>
            {isEmail ? null : (
              <Input
                style={{ width: 92 }}
                value={prefix}
                placeholder="+86"
                onChange={(event) => {
                  setPrefix(event.target.value);
                  setChallengeId(null);
                  setMasked(null);
                  setCode('');
                }}
              />
            )}
            <Input
              className="nx-mono"
              value={target}
              placeholder={isEmail ? 'name@corp.com' : '13800138000'}
              onChange={(event) => editTarget(event.target.value)}
            />
          </Space.Compact>
          <Space size={8} style={{ marginTop: 8 }}>
            <Button size="small" loading={busy} disabled={countdown > 0} onClick={() => void sendCode()}>
              {challengeId == null
                ? '发送验证码'
                : countdown > 0
                  ? `${countdown} 秒后可重发`
                  : '重新发送'}
            </Button>
            {masked ? <Hint>已发送至 {masked}</Hint> : null}
          </Space>
        </div>
        {challengeId != null ? (
          <div>
            <Hint>验证码</Hint>
            <Input
              className="nx-mono"
              style={{ marginTop: 4 }}
              value={code}
              placeholder="填写收到的验证码"
              onChange={(event) => setCode(event.target.value)}
            />
            <Hint>
              验证码按「多因素认证验证码」模板发送，邮件标题会是「您的登录验证码」，这是正常的。
            </Hint>
          </div>
        ) : null}
        <Hint>
          绑定{label}不会终止你在其它设备上的会话。同租户内已被别人占用的地址会被拒绝。
        </Hint>
      </Space>
    </Modal>
  );
}

import { useCallback, useEffect, useState } from 'react';
import { Alert, Button, Checkbox, Input, InputNumber, Modal, QRCode, Select, Space, Tooltip, Typography } from 'antd';
import type { TableColumnsType } from 'antd';
import { ApiError, ErrorCode, del, get, post, reasonOf } from '@/api/client';
import {
  mfaApi,
  PASSKEY_NAME_MAX_LENGTH,
  type EnrollmentStatus,
  type PasskeyCredential,
  type PushChallenge,
  type RecoveryCodeStatus,
  type TotpCredential,
} from '@/api/mfa';
import { upstreamApi, type UserLink } from '@/api/upstream';
import { DataTable } from '@/components/DataTable';
import { ConfirmAction, Hint, SectionPanel, StatusTag, Toolbar } from '@/components/ui';
import { toastSuccess } from '@/store/feedback';
import { formatTime } from '@/utils/format';
import { createPasskeyCredential, describePasskeyError, isPasskeySupported } from '@/utils/webauthn';

/**
 * 个人安全设置：因子总览 + TOTP / 通行密钥 / 恢复码 / 推送请求的自助管理，
 * 以及自己账号上关联的上游身份。
 *
 * 邮箱、短信、魔法链接这三个因子没有「绑定」动作：它们取决于账号上是否已维护并验证
 * 联系方式，因此这里只展示状态与引导文案，实际入口在账号信息中。
 *
 * 上游关联放在安全页而不是账号信息页：一条用户不认识的上游关联即账号被接管的信号，
 * 它与「待处理的登录请求」同属需要用户自行核对的项目。
 */
export function SecurityTab() {
  const [enrollments, setEnrollments] = useState<EnrollmentStatus[]>([]);
  const [totps, setTotps] = useState<TotpCredential[]>([]);
  const [passkeys, setPasskeys] = useState<PasskeyCredential[]>([]);
  const [recovery, setRecovery] = useState<RecoveryCodeStatus | null>(null);
  const [challenges, setChallenges] = useState<PushChallenge[]>([]);
  const [loading, setLoading] = useState(true);
  const [failed, setFailed] = useState(false);

  const [totpOpen, setTotpOpen] = useState(false);
  const [codes, setCodes] = useState<string[] | null>(null);

  const [authenticatorName, setAuthenticatorName] = useState('');
  const [residentKey, setResidentKey] = useState(true);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [passkeyNotice, setPasskeyNotice] = useState<string | null>(null);
  const [renaming, setRenaming] = useState<PasskeyCredential | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [factorList, totpList, passkeyList, recoveryStatus, pending] = await Promise.all([
        mfaApi.enrollments(),
        mfaApi.totpList(),
        mfaApi.passkeyList(),
        mfaApi.recoveryStatus(),
        mfaApi.pushChallenges(),
      ]);
      setEnrollments(factorList ?? []);
      setTotps(totpList ?? []);
      setPasskeys(passkeyList ?? []);
      setRecovery(recoveryStatus ?? null);
      setChallenges(pending ?? []);
      setFailed(false);
    } catch {
      // 五个接口都是静默的，全挂掉时页面会显示成"什么都没绑"，必须显式报错而不是留白
      setFailed(true);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const registerPasskey = async () => {
    setPasskeyBusy(true);
    setPasskeyNotice(null);
    // 名字在唤起浏览器之前定下来：两次请求必须带同一个字符串，
    // 中间隔着一段不受前端控制的系统对话框，不能指望那时输入框里还是原值
    const name = authenticatorName.trim() || undefined;
    try {
      const options = await mfaApi.passkeyOptions(residentKey, name);
      if (!options?.publicKey) {
        throw new Error('服务端未返回 WebAuthn 注册选项');
      }
      const attestation = await createPasskeyCredential(options.publicKey);
      const registered = await mfaApi.passkeyVerify(options.challengeId, attestation.responseJson, name);
      // 留空时后端会按 AAGUID 派生一个名称，显示该名称用户才能确定列表中新增的是哪个密钥
      toastSuccess(registered?.authenticatorName ? `认证器已绑定：${registered.authenticatorName}` : '认证器已绑定');
      setAuthenticatorName('');
      await load();
    } catch (exception) {
      setPasskeyNotice(describePasskeyError(exception));
    } finally {
      setPasskeyBusy(false);
    }
  };

  const regenerateCodes = async () => {
    const result = await mfaApi.recoveryRegenerate();
    setCodes(result?.codes ?? []);
    await load();
  };

  const respondChallenge = async (challenge: PushChallenge, approve: boolean, numberMatching?: number) => {
    if (approve) {
      await mfaApi.pushApprove(challenge.challengeId, numberMatching);
      toastSuccess('已批准该登录请求');
    } else {
      await mfaApi.pushDeny(challenge.challengeId);
      toastSuccess('已拒绝该登录请求');
    }
    await load();
  };

  const totpColumns: TableColumnsType<TotpCredential> = [
    { title: '认证器', dataIndex: 'deviceName', render: (value: string) => value || '默认认证器' },
    {
      title: '算法',
      dataIndex: 'algorithm',
      render: (value: string, record) => (
        <span className="nx-mono" style={{ fontSize: 12 }}>
          {[value, record.digits ? `${record.digits} 位` : null, record.period ? `${record.period}s` : null]
            .filter(Boolean)
            .join(' / ')}
        </span>
      ),
    },
    {
      title: '状态',
      dataIndex: 'verified',
      render: (value: number) => (
        <StatusTag value={value === 1 ? 'VERIFIED' : 'PENDING'} map={{ PENDING: { text: '未完成绑定' } }} />
      ),
    },
    { title: '最近使用', dataIndex: 'lastUsedAt', render: (value: string) => formatTime(value) },
    { title: '绑定时间', dataIndex: 'createdAt', render: (value: string) => formatTime(value) },
    {
      title: '操作',
      key: 'action',
      render: (_, record) => (
        <ConfirmAction
          title="解绑该认证器？"
          description="解绑后无法再用它登录，需要重新扫码绑定"
          onConfirm={async () => {
            await mfaApi.totpDelete(record.id);
            toastSuccess('已解绑');
            await load();
          }}
        >
          解绑
        </ConfirmAction>
      ),
    },
  ];

  const passkeyColumns: TableColumnsType<PasskeyCredential> = [
    {
      title: '名称',
      dataIndex: 'authenticatorName',
      render: (value: string, record) => {
        // 未命名认证器只作最后的兜底：历史数据中没有 authenticator_name，
        // 此时退到 device_name，两者都没有才表示后端未提供任何名称
        const name = value || record.deviceName || '未命名认证器';
        return (
          <div>
            <div>{name}</div>
            {record.deviceName && record.deviceName !== name ? <Hint>{record.deviceName}</Hint> : null}
          </div>
        );
      },
    },
    {
      title: '类型',
      dataIndex: 'transports',
      render: (value: string, record) => (
        <Space size={4}>
          <span>{value || '-'}</span>
          {record.isPrimary === 1 ? <StatusTag value="GRANTED" map={{ GRANTED: { text: '主认证器' } }} /> : null}
        </Space>
      ),
    },
    {
      title: '算法',
      dataIndex: 'algorithm',
      render: (value: string) => (
        <span className="nx-mono" style={{ fontSize: 12 }}>
          {value || '-'}
        </span>
      ),
    },
    { title: '最近使用', dataIndex: 'lastUsedAt', render: (value: string) => formatTime(value) },
    { title: '绑定时间', dataIndex: 'createdAt', render: (value: string) => formatTime(value) },
    {
      title: '操作',
      key: 'action',
      render: (_, record) => (
        <Space size={0}>
          <Button type="link" size="small" onClick={() => setRenaming(record)}>
            重命名
          </Button>
          <ConfirmAction
            title="删除该认证器？"
            description="删除后这台设备将无法用它登录或完成二次认证"
            onConfirm={async () => {
              await mfaApi.passkeyDelete(record.id);
              toastSuccess('已删除');
              await load();
            }}
          >
            删除
          </ConfirmAction>
        </Space>
      ),
    },
  ];

  return (
    <div>
      {failed ? (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 16 }}
          title="安全设置加载失败"
          description="下面的列表可能不完整，请勿据此判断账号是否已开启多因素认证。"
          action={
            <Button size="small" onClick={() => void load()}>
              重试
            </Button>
          }
        />
      ) : null}

      {challenges.length > 0 ? (
        <SectionPanel
          title="待处理的登录请求"
          description="如果不是你本人发起的，一律拒绝并立即修改口令"
        >
          <Space orientation="vertical" size={10} style={{ width: '100%' }}>
            {challenges.map((challenge) => (
              <PushChallengeRow
                key={challenge.challengeId}
                challenge={challenge}
                onRespond={respondChallenge}
              />
            ))}
          </Space>
        </SectionPanel>
      ) : null}

      <SectionPanel title="多因素认证" extra={<Hint>共 {enrollments.length} 种因子</Hint>}>
        {enrollments.length === 0 && !loading ? (
          <div className="nx-empty">暂无可用因子</div>
        ) : (
          <div>
            {enrollments.map((item) => (
              <div
                key={item.factor}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 12,
                  padding: '10px 0',
                  borderBottom: 'var(--nx-line-width, 1px) solid var(--nx-line)',
                }}
              >
                <div style={{ flex: '1 1 auto', minWidth: 0 }}>
                  <div style={{ fontSize: 13 }}>{item.label || item.factor}</div>
                  {item.hint ? <Hint>{item.hint}</Hint> : null}
                </div>
                {item.count ? <Hint>{item.count} 个</Hint> : null}
                <StatusTag
                  value={item.enrolled ? 'ENABLED' : 'INACTIVE'}
                  map={{ ENABLED: { text: '已启用' }, INACTIVE: { text: '未启用' } }}
                />
              </div>
            ))}
          </div>
        )}
      </SectionPanel>

      <SectionPanel
        title="TOTP 认证器"
        description="Google Authenticator、阿里郎等时间口令应用"
        extra={
          <Button size="small" onClick={() => setTotpOpen(true)}>
            添加认证器
          </Button>
        }
      >
        <DataTable<TotpCredential>
          columns={totpColumns}
          source={{ records: totps, loading, pagination: false }}
        />
      </SectionPanel>

      <SectionPanel
        title="通行密钥与安全密钥"
        description="指纹、面容、PIN 或硬件密钥；名称留空时会自动识别认证器型号"
      >
        <Toolbar>
          <Input
            size="small"
            style={{ width: 220 }}
            value={authenticatorName}
            maxLength={PASSKEY_NAME_MAX_LENGTH}
            placeholder="认证器名称，如 我的工作笔记本"
            onChange={(event) => setAuthenticatorName(event.target.value)}
          />
          <Checkbox
            checked={residentKey}
            onChange={(event) => setResidentKey(event.target.checked)}
            style={{ fontSize: 12 }}
          >
            注册为通行密钥（可免用户名登录）
          </Checkbox>
          <Button
            size="small"
            type="primary"
            loading={passkeyBusy}
            disabled={!isPasskeySupported()}
            onClick={() => void registerPasskey()}
          >
            添加
          </Button>
          <div className="nx-toolbar-spacer" />
        </Toolbar>
        {passkeyNotice ? (
          <Alert
            type="warning"
            showIcon
            closable={{ onClose: () => setPasskeyNotice(null) }}
            style={{ marginBottom: 12 }}
            title={passkeyNotice}
          />
        ) : null}
        {!isPasskeySupported() ? (
          <Alert
            type="info"
            showIcon
            style={{ marginBottom: 12 }}
            title="当前浏览器不支持 WebAuthn，无法绑定通行密钥"
          />
        ) : null}
        <DataTable<PasskeyCredential>
          columns={passkeyColumns}
          source={{ records: passkeys, loading, pagination: false }}
        />
      </SectionPanel>

      <SectionPanel
        title="恢复码"
        description="丢失所有认证器时的兜底登录方式，每个只能用一次"
        extra={
          <ConfirmAction
            type="default"
            okText="重新生成"
            title={recovery?.enrolled ? '重新生成会使现有恢复码全部失效' : '生成恢复码？'}
            description="新码的明文只展示一次，请务必立刻离线保存"
            onConfirm={regenerateCodes}
          >
            {recovery?.enrolled ? '重新生成' : '生成'}
          </ConfirmAction>
        }
      >
        <Hint>
          {recovery?.enrolled
            ? `剩余 ${recovery.remaining ?? 0} 个可用`
            : '尚未生成恢复码。建议至少保留一组，否则认证器丢失后只能由管理员重置。'}
        </Hint>
      </SectionPanel>

      <PushDevicesPanel onChanged={() => void load()} />

      <TrustedDevicesPanel />

      <UpstreamLinksPanel />

      <AuthorizedAppsPanel />

      <TotpBindModal
        open={totpOpen}
        onClose={() => setTotpOpen(false)}
        onBound={() => {
          setTotpOpen(false);
          void load();
        }}
      />

      <RecoveryCodeModal codes={codes} onClose={() => setCodes(null)} />

      <PasskeyRenameModal
        credential={renaming}
        onClose={() => setRenaming(null)}
        onRenamed={() => {
          setRenaming(null);
          void load();
        }}
      />
    </div>
  );
}

interface AuthorizedApp {
  appId?: number | null;
  appName?: string | null;
  clientId?: string | null;
  scopes?: string | null;
  liveTokens?: number | null;
  totalTokens?: number | null;
  lastIssuedAt?: string | null;
  consentAt?: string | null;
}

/**
 * 我授权过的应用。
 *
 * <p>{@code oauth2_authorization_consent} 中存储了哪个主体对哪个应用同意了哪些 scope，
 * 但只有应用被删除时才会清除。缺少该面板时用户既查不到也撤不掉，而管理员侧也没有入口：
 * {@code /oauth2/revoke} 供应用自身调用。</p>
 *
 * <p>数据来自令牌台账而不是同意表：台账按 {@code (tenant_id, user_id)} 建有索引，
 * 且 {@code user_id} 是不变的主键；同意表只有 {@code principal_name}，那是<b>可修改可复用的登录名</b>，
 * 用户修改名称后即无法对应。</p>
 *
 * <p>与 {@link UpstreamLinksPanel} 一样自行管理加载与失败状态，不并入外层 {@code failed}：
 * 该接口失败只影响本面板，不应使整页显示为「安全设置加载失败」。</p>
 */
function AuthorizedAppsPanel() {
  const [apps, setApps] = useState<AuthorizedApp[]>([]);
  const [loading, setLoading] = useState(true);
  const [failed, setFailed] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setApps((await get<AuthorizedApp[]>('/api/v1/oidc-tokens/mine')) ?? []);
      setFailed(false);
    } catch {
      setFailed(true);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const columns: TableColumnsType<AuthorizedApp> = [
    {
      title: '应用',
      dataIndex: 'appName',
      render: (value: string | null, record) => (
        <div>
          <div>{value || record.clientId || '未知应用'}</div>
          <Hint>{record.clientId ?? '-'}</Hint>
        </div>
      ),
    },
    {
      title: '同意的权限',
      dataIndex: 'scopes',
      render: (value: string | null, record) =>
        value ? (
          <span className="nx-mono">{value}</span>
        ) : (
          <Hint>{record.consentAt ? '-' : '该应用不需要用户同意'}</Hint>
        ),
    },
    {
      title: '令牌',
      dataIndex: 'liveTokens',
      width: 110,
      render: (_: unknown, record) => (
        <div>
          <div>{record.liveTokens ?? 0} 个有效</div>
          <Hint>共 {record.totalTokens ?? 0} 次授权</Hint>
        </div>
      ),
    },
    {
      title: '最近签发',
      dataIndex: 'lastIssuedAt',
      width: 170,
      render: (value: string | null) => (value ? formatTime(value) : '未签发过令牌'),
    },
    {
      title: '同意时间',
      dataIndex: 'consentAt',
      width: 170,
      render: (value: string | null) => (value ? formatTime(value) : '-'),
    },
    {
      title: '操作',
      key: 'actions',
      width: 110,
      render: (_: unknown, record) =>
        record.appId == null ? (
          <Tooltip title="这是平台内置客户端（例如控制台自己），不是你可以撤回的第三方应用">
            <span className="nx-faint">-</span>
          </Tooltip>
        ) : (
          <ConfirmAction
            title="撤回对这个应用的授权？"
            description={
              <>
                会删掉同意记录并吊销该应用名下你所有仍然有效的令牌，应用会立刻失去访问。
                下次登录这个应用时会重新弹出同意页。
              </>
            }
            okText="确认撤回"
            onConfirm={async () => {
              await post(`/api/v1/oidc-tokens/mine/${record.appId}/withdraw`);
              toastSuccess('已撤回授权');
              await load();
            }}
          >
            撤回授权
          </ConfirmAction>
        ),
    },
  ];

  return (
    <SectionPanel
      title="我已授权的应用"
      description="你通过单点登录授权过的应用，以及它们当前持有的令牌。撤回之后应用会立刻失去访问，下次登录需要重新同意。"
      extra={
        <Button size="small" onClick={() => void load()}>
          刷新
        </Button>
      }
    >
      {failed ? (
        <Alert
          type="warning"
          showIcon
          title="授权清单加载失败"
          description="取不到数据不代表你没有授权过任何应用。请点右上角刷新重试；若持续失败，请联系管理员。"
        />
      ) : (
        <DataTable
          source={{ records: apps, loading, pagination: false }}
          rowKey={(record) => `${record.clientId ?? 'unknown'}`}
          columns={columns}
          locale={{ emptyText: '还没有授权过任何应用。用单点登录访问一个应用并同意之后，它会出现在这里。' }}
        />
      )}
    </SectionPanel>
  );
}

/**
 * 我自己关联的上游账号。
 *
 * 面板自行管理加载与失败状态，不并入 {@link SecurityTab} 的 failed：该接口失败只影响
 * 本面板，不应使整页显示为「安全设置加载失败」，把 TOTP 与恢复码一并表述为不可信。
 *
 * 解绑没有「强制」选项：后端 {@code /mine} 端点不接受 force 参数。这是刻意约束：
 * 允许用户解绑自身唯一的登录方式后，该用户无法自行恢复。{@code unbindable=false} 的行
 * 不提供按钮，改用 Tooltip 说明应采取的操作（先设置口令或绑定其他登录方式）。
 */
function UpstreamLinksPanel() {
  const [links, setLinks] = useState<UserLink[]>([]);
  const [loading, setLoading] = useState(true);
  const [failed, setFailed] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setLinks((await upstreamApi.myLinks()) ?? []);
      setFailed(false);
    } catch {
      setFailed(true);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const columns: TableColumnsType<UserLink> = [
    {
      title: '上游身份源',
      dataIndex: 'providerName',
      render: (value: string, record) => (
        <div>
          <div>{value || record.providerCode || record.providerType || '上游身份源'}</div>
          <Hint>
            {[record.providerType, record.providerId == null ? '由身份同步建立' : null]
              .filter(Boolean)
              .join(' · ') || '-'}
          </Hint>
        </div>
      ),
    },
    {
      title: '上游标识',
      dataIndex: 'openId',
      render: (value: string, record) => (
        <div>
          <div className="nx-mono" style={{ fontSize: 12, wordBreak: 'break-all' }}>
            {value || '-'}
          </div>
          {record.unionId ? (
            <Hint>
              <span className="nx-mono">{record.unionId}</span>
            </Hint>
          ) : null}
        </div>
      ),
    },
    { title: '上游昵称', dataIndex: 'displayName', render: (value: string) => value || '-' },
    { title: '上游邮箱', dataIndex: 'email', render: (value: string) => value || '-' },
    {
      title: '状态',
      dataIndex: 'status',
      render: (value: string) => (
        <StatusTag
          value={value}
          map={{ ACTIVE: { text: '可用' }, DISABLED: { text: '已被管理员停用', color: 'warning' } }}
        />
      ),
    },
    { title: '最近登录', dataIndex: 'lastLoginAt', render: (value: string) => formatTime(value) },
    {
      title: '操作',
      key: 'action',
      render: (_, record) =>
        record.unbindable === false ? (
          <Tooltip
            title={
              record.unbindBlockReason
                ? `${record.unbindBlockReason}。请先设置登录口令或绑定其它登录方式，再来解除这一条；也可以联系管理员处理。`
                : '这是你目前唯一的登录方式，解除后就登不进来了。请先设置登录口令或绑定其它登录方式。'
            }
          >
            {/* 禁用态的 Button 自己不派发鼠标事件，套一层 span 才能让 Tooltip 触发 */}
            <span>
              <Button size="small" type="link" disabled style={{ paddingInline: 0 }}>
                解除关联
              </Button>
            </span>
          </Tooltip>
        ) : (
          <ConfirmAction
            title="解除这条上游关联？"
            description="解除后就不能再用它登录这个账号，下次用它登录会重新走一遍关联流程。"
            onConfirm={async () => {
              await upstreamApi.unlinkMine(record.id);
              toastSuccess('已解除关联');
              await load();
            }}
          >
            解除关联
          </ConfirmAction>
        ),
    },
  ];

  return (
    <SectionPanel
      title="关联的上游账号"
      description="用企业身份源或社会化账号登录过本平台后，这里会留下一条关联。发现无法识别的关联请立即解除并修改口令"
      extra={
        <Button size="small" onClick={() => void load()}>
          刷新
        </Button>
      }
    >
      {failed ? (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 12 }}
          title="上游关联加载失败"
          description="下面的列表可能是空的，不代表你确实没有关联任何上游账号。"
          action={
            <Button size="small" onClick={() => void load()}>
              重试
            </Button>
          }
        />
      ) : null}
      <DataTable<UserLink> columns={columns} source={{ records: links, loading, pagination: false }} />
    </SectionPanel>
  );
}

function PushChallengeRow({
  challenge,
  onRespond,
}: {
  challenge: PushChallenge;
  onRespond: (challenge: PushChallenge, approve: boolean, numberMatching?: number) => Promise<void>;
}) {
  const [number, setNumber] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);

  const respond = async (approve: boolean) => {
    setBusy(true);
    try {
      await onRespond(challenge, approve, approve ? number ?? undefined : undefined);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
      <div style={{ flex: '1 1 220px', minWidth: 0 }}>
        <div style={{ fontSize: 13 }}>{challenge.context || '一次登录请求正在等待确认'}</div>
        <Hint>
          {challenge.expireAt ? `${formatTime(challenge.expireAt)} 过期` : '发起于本次登录尝试'}
        </Hint>
      </div>
      <InputNumber
        size="small"
        style={{ width: 120 }}
        min={0}
        precision={0}
        value={number}
        placeholder="登录页显示的数字"
        onChange={(value) => setNumber(value)}
      />
      <Button size="small" type="primary" loading={busy} onClick={() => void respond(true)}>
        批准
      </Button>
      <Button size="small" danger loading={busy} onClick={() => void respond(false)}>
        拒绝
      </Button>
    </div>
  );
}

/**
 * TOTP 绑定分两步：先确定设备名（后端 setup 时即写入记录），再扫码验证。
 *
 * 中途取消必须删除该条未验证的记录：后端 totpList 会一并返回未验证的记录，
 * 用户反复操作即会累积多个永不可用的残留认证器。
 */
function TotpBindModal({
  open,
  onClose,
  onBound,
}: {
  open: boolean;
  onClose: () => void;
  onBound: () => void;
}) {
  const [phase, setPhase] = useState<'name' | 'scan'>('name');
  const [deviceName, setDeviceName] = useState('');
  const [setup, setSetup] = useState<{ id?: number; secret?: string; qrCodeDataUrl?: string; otpauthUri?: string } | null>(
    null,
  );
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setPhase('name');
      setDeviceName('');
      setSetup(null);
      setCode('');
      setError(null);
    }
  }, [open]);

  const begin = async () => {
    setBusy(true);
    setError(null);
    try {
      setSetup(await mfaApi.totpSetup(deviceName.trim() || undefined));
      setPhase('scan');
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : '生成绑定信息失败');
    } finally {
      setBusy(false);
    }
  };

  const confirm = async () => {
    if (!setup?.id) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await mfaApi.totpVerify(setup.id, code.trim());
      toastSuccess('TOTP 认证器已绑定');
      onBound();
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : '验证码校验失败');
    } finally {
      setBusy(false);
    }
  };

  const cancel = () => {
    // 已经生成但没验证的记录直接作废，别留在列表里
    if (phase === 'scan' && setup?.id) {
      mfaApi.totpDelete(setup.id).catch(() => undefined);
    }
    onClose();
  };

  return (
    <Modal
      open={open}
      title={phase === 'name' ? '添加 TOTP 认证器' : '扫码并验证'}
      okText={phase === 'name' ? '下一步' : '完成绑定'}
      cancelText={phase === 'name' ? '取消' : '放弃绑定'}
      confirmLoading={busy}
      okButtonProps={{ disabled: phase === 'name' ? false : code.trim().length === 0 }}
      // 绑定分两步，密钥已生成、验证码已输入到一半时误点遮罩会直接丢掉这一步
      mask={{ closable: false }}
      onOk={() => (phase === 'name' ? void begin() : void confirm())}
      onCancel={cancel}
    >
      {error ? <Alert type="error" showIcon title={error} style={{ marginBottom: 12 }} /> : null}

      {phase === 'name' ? (
        <Space orientation="vertical" size={10} style={{ width: '100%' }}>
          <Hint>给认证器起个名字，方便以后区分手机、平板上的多个应用。</Hint>
          <Input
            value={deviceName}
            placeholder="默认认证器"
            onChange={(event) => setDeviceName(event.target.value)}
            onPressEnter={() => void begin()}
          />
        </Space>
      ) : (
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          {/*
            二维码优先使用后端渲染的结果（它编码的即服务端登记的那条 URI）。
            后端只返回 otpauthUri 不返回图片时，这里用 antd QRCode 就地渲染，避免用户按密钥手工输入。
            两者都没有时明确说明，不留空白而被误认为加载失败。

            color / bgColor 必须显式固定为黑白：antd 的默认值是 color=token.colorText、
            bgColor='transparent'，暗色模式下即深色码位于深色弹窗上，扫码器无法识别。
          */}
          {setup?.qrCodeDataUrl ? (
            <div style={{ textAlign: 'center' }}>
              <img src={setup.qrCodeDataUrl} alt="TOTP 绑定二维码" width={180} height={180} />
            </div>
          ) : setup?.otpauthUri ? (
            <div style={{ textAlign: 'center' }}>
              <QRCode value={setup.otpauthUri} size={180} color="#000000" bgColor="#ffffff" />
            </div>
          ) : (
            <Alert
              type="warning"
              showIcon
              title="服务端没有返回绑定二维码"
              description="请用下面的密钥在认证器里手工添加，或放弃绑定后重试。"
            />
          )}
          <div>
            <Hint>无法扫码时手工输入密钥：</Hint>
            <Typography.Paragraph
              className="nx-mono"
              copyable={setup?.secret ? { text: setup.secret } : false}
              style={{ margin: '4px 0 0', fontSize: 13, wordBreak: 'break-all' }}
            >
              {setup?.secret}
            </Typography.Paragraph>
          </div>
          <Input
            value={code}
            placeholder="输入认证器上的 6 位验证码"
            onChange={(event) => setCode(event.target.value)}
            onPressEnter={() => void confirm()}
          />
        </Space>
      )}
    </Modal>
  );
}

function RecoveryCodeModal({ codes, onClose }: { codes: string[] | null; onClose: () => void }) {
  if (!codes) {
    return null;
  }
  const text = codes.join('\n');

  const download = () => {
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = 'nexusiam-recovery-codes.txt';
    anchor.click();
    URL.revokeObjectURL(url);
  };

  return (
    <Modal
      open
      title="恢复码"
      okText="我已妥善保存"
      cancelButtonProps={{ style: { display: 'none' } }}
      // 明文只显示一次：误点遮罩即丢失这批恢复码，只能重新生成
      mask={{ closable: false }}
      keyboard={false}
      onOk={onClose}
      onCancel={onClose}
    >
      <Alert
        type="warning"
        showIcon
        style={{ marginBottom: 12 }}
        title="明文只显示这一次"
        description="关闭后系统只保留哈希值，任何人都无法再次查看，丢失只能重新生成。"
      />
      <pre
        className="nx-mono"
        style={{
          margin: 0,
          padding: 12,
          background: 'var(--nx-fill)',
          border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
          fontSize: 13,
          lineHeight: 1.9,
        }}
      >
        {text}
      </pre>
      <Space style={{ marginTop: 12 }}>
        <Typography.Text copyable={{ text }}>复制全部</Typography.Text>
        <Button size="small" onClick={download}>
          下载为文本文件
        </Button>
      </Space>
    </Modal>
  );
}

/**
 * 重命名认证器。
 *
 * 名称是用户在列表中识别该密钥的唯一依据，而删除按名称选择：
 * 多个凭证同名时，用户要删除已丢失的那个只能猜测，猜错即把自身锁在门外。
 * 因此改名必须就地可完成，不应要求删除后重新注册。
 *
 * 输入框每次打开都按当前行重新初始化，否则连续修改两个密钥时，
 * 第二次弹窗中仍保留上一次的名称，连续回车会把两个改成同名。
 */
function PasskeyRenameModal({
  credential,
  onClose,
  onRenamed,
}: {
  credential: PasskeyCredential | null;
  onClose: () => void;
  onRenamed: () => void;
}) {
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (credential) {
      // 老数据没有 authenticator_name，列表上显示的是 device_name，预填就得填那一个
      setName(credential.authenticatorName ?? credential.deviceName ?? '');
      setError(null);
    }
  }, [credential]);

  const submit = async () => {
    if (!credential) {
      return;
    }
    const trimmed = name.trim();
    if (!trimmed) {
      setError('名称不能为空');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await mfaApi.passkeyRename(credential.id, trimmed);
      toastSuccess('名称已更新');
      onRenamed();
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : '重命名失败');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={credential != null}
      title="重命名认证器"
      okText="保存"
      cancelText="取消"
      confirmLoading={busy}
      okButtonProps={{ disabled: name.trim().length === 0 }}
      // 改名是删除前唯一的补救手段：填写途中误点遮罩关闭即需重新填写
      mask={{ closable: false }}
      onOk={() => void submit()}
      onCancel={onClose}
    >
      {error ? <Alert type="error" showIcon title={error} style={{ marginBottom: 12 }} /> : null}
      <Space orientation="vertical" size={10} style={{ width: '100%' }}>
        <Hint>填写便于自行识别的名称，例如「抽屉中的蓝色 YubiKey」。改名会记入审计日志。</Hint>
        <Input
          value={name}
          maxLength={PASSKEY_NAME_MAX_LENGTH}
          showCount
          placeholder="认证器名称"
          onChange={(event) => setName(event.target.value)}
          onPressEnter={() => void submit()}
        />
      </Space>
    </Modal>
  );
}

interface PushDevice {
  id: number;
  deviceName?: string | null;
  platform?: string | null;
  provider?: string | null;
  /** 后端回显前已把 appSecret / corpSecret 掩成 ****** */
  channelConfig?: string | null;
  lastUsedAt?: string | null;
  createdAt?: string | null;
}

/** 只负责把编码转成可读文本；下拉里能选什么完全由后端决定，这里不决定。 */
const PUSH_PROVIDER_TEXT: Record<string, string> = {
  INTERNAL: '站内信（在本页确认）',
  DINGTALK: '钉钉工作通知',
  FEISHU: '飞书消息',
  WECOM: '企业微信应用消息',
};

/** 各通道 channelConfig 要填的键，与后端 ImPushSenders 的契约一致，仅作输入框占位提示。 */
const PUSH_PROVIDER_CONFIG_SAMPLE: Record<string, string> = {
  DINGTALK: '{"appKey": "钉钉应用 AppKey", "appSecret": "钉钉应用 AppSecret", "agentId": 1001}',
  FEISHU: '{"appId": "cli_xxx", "appSecret": "飞书应用 AppSecret", "receiveIdType": "open_id"}',
  WECOM: '{"corpId": "ww1234567890", "corpSecret": "自建应用 Secret", "agentId": 1001}',
};

const PUSH_PROVIDER_RECIPIENT_HINT: Record<string, string> = {
  INTERNAL: '站内信通道不依赖移动端令牌，可以留空；登录时由本页轮询待确认的请求。',
  DINGTALK: '填收件人在钉钉企业内的 userid，不是手机号也不是姓名。',
  FEISHU: '填收件人的 open_id；若通道配置把 receiveIdType 改成 user_id / union_id / email，就填对应那一个。',
  WECOM: '填收件人在企业微信内的 userid。',
};

function pushProviderLabel(code?: string | null): string {
  if (!code) {
    return '-';
  }
  return PUSH_PROVIDER_TEXT[code] ?? code;
}

/**
 * 推送认证设备。
 *
 * 除 INTERNAL 走站内信外，其余三条都是企业 IM 工作通知：确认卡片直接发到用户本人的
 * 钉钉 / 飞书 / 企业微信，卡片按钮指向本平台的批准页，因此手机上不必装任何 App。
 *
 * 通道下拉的取值来自 {@code GET /api/v1/mfa/push/providers}，与后端注册表同一份清单。
 * 前端另存一份会漂移：要么选到后端不识别的通道（注册成功、登录时永远发不出去），
 * 要么后端能发的通道前端选不到。该接口取不到时直接关掉"添加设备"
 * 并说明原因，不留空下拉让用户以为没有可用通道。
 */
function PushDevicesPanel({ onChanged }: { onChanged: () => void }) {
  const [devices, setDevices] = useState<PushDevice[]>([]);
  const [providers, setProviders] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [failed, setFailed] = useState(false);
  const [providersFailed, setProvidersFailed] = useState(false);
  const [open, setOpen] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    // 两个接口分开兜错：设备列表挂了不该连带把通道清单也说成不可用，反之亦然
    const [deviceResult, providerResult] = await Promise.allSettled([
      get<PushDevice[]>('/api/v1/mfa/push/devices'),
      get<string[]>('/api/v1/mfa/push/providers'),
    ]);
    setDevices(deviceResult.status === 'fulfilled' ? deviceResult.value ?? [] : []);
    setFailed(deviceResult.status === 'rejected');
    setProviders(providerResult.status === 'fulfilled' ? providerResult.value ?? [] : []);
    setProvidersFailed(providerResult.status === 'rejected');
    setLoading(false);
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const columns: TableColumnsType<PushDevice> = [
    {
      title: '设备',
      dataIndex: 'deviceName',
      render: (value: string | null, record) => (
        <div>
          <div>{value || pushProviderLabel(record.provider)}</div>
          {record.channelConfig ? (
            <Hint>
              <span className="nx-mono" style={{ fontSize: 12, wordBreak: 'break-all' }}>
                {record.channelConfig}
              </span>
            </Hint>
          ) : null}
        </div>
      ),
    },
    { title: '下发通道', dataIndex: 'provider', render: (value: string | null) => pushProviderLabel(value) },
    { title: '平台', dataIndex: 'platform', render: (value: string | null) => value || '-' },
    {
      title: '最近使用',
      dataIndex: 'lastUsedAt',
      render: (value: string | null) => (value ? formatTime(value) : '未使用过'),
    },
    { title: '添加时间', dataIndex: 'createdAt', render: (value: string | null) => formatTime(value) },
    {
      title: '操作',
      key: 'action',
      render: (_, record) => (
        <ConfirmAction
          title="删除这台推送设备？"
          description="删除后登录时不会再向它下发确认请求。如果它是你唯一的推送设备，请先备好其它验证方式。"
          onConfirm={async () => {
            await del(`/api/v1/mfa/push/devices/${record.id}`);
            toastSuccess('已删除');
            await load();
            onChanged();
          }}
        >
          删除
        </ConfirmAction>
      ),
    },
  ];

  return (
    <SectionPanel
      title="推送认证设备"
      description="登录时把确认请求推到这里：站内信在本页确认，钉钉 / 飞书 / 企业微信直接发到你的 IM，点卡片上的按钮即可批准"
      extra={
        <Space size={0}>
          <Button size="small" onClick={() => void load()}>
            刷新
          </Button>
          <Tooltip
            title={providersFailed || providers.length === 0 ? '取不到可用通道清单，暂时无法添加设备' : undefined}
          >
            <span>
              <Button
                size="small"
                type="primary"
                disabled={providersFailed || providers.length === 0}
                onClick={() => setOpen(true)}
              >
                添加设备
              </Button>
            </span>
          </Tooltip>
        </Space>
      }
    >
      {providersFailed ? (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 12 }}
          title="可用通道清单加载失败"
          description="取不到清单就无法保证下拉里的通道后端认，因此暂时关闭添加设备。请点右上角刷新重试。"
        />
      ) : null}
      {failed ? (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          title="推送设备加载失败"
          description="下面的列表可能是空的，不代表你确实没有注册过推送设备。"
          action={
            <Button size="small" onClick={() => void load()}>
              重试
            </Button>
          }
        />
      ) : null}
      <DataTable<PushDevice> columns={columns} source={{ records: devices, loading, pagination: false }} />
      <PushDeviceAddModal
        open={open}
        providers={providers}
        onClose={() => setOpen(false)}
        onAdded={async () => {
          setOpen(false);
          await load();
          onChanged();
        }}
      />
    </SectionPanel>
  );
}

/**
 * 添加推送设备。
 *
 * 每次打开都按当前通道清单重新初始化：上一次填写的 userid 与 appSecret 绝不能保留到下一次，
 * 否则连续回车会把两台设备配置为同一个收件人。
 *
 * 通道配置在服务端按 JSON 存储，这里在提交前先解析一次：语法错误时后端只返回
 * 「不是合法的 JSON 对象」，用户无法定位错误位置，因此在此即时说明。企业 IM 通道缺凭据或缺收件人时，
 * 后端会指明缺失的键，该原因原样显示，不再包裹一层通用提示。
 */
function PushDeviceAddModal({
  open,
  providers,
  onClose,
  onAdded,
}: {
  open: boolean;
  providers: string[];
  onClose: () => void;
  onAdded: () => Promise<void>;
}) {
  const [deviceName, setDeviceName] = useState('');
  const [provider, setProvider] = useState<string | null>(null);
  const [platform, setPlatform] = useState('');
  const [recipient, setRecipient] = useState('');
  const [channelConfig, setChannelConfig] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setDeviceName('');
      setProvider(providers[0] ?? null);
      setPlatform('');
      setRecipient('');
      setChannelConfig('');
      setBusy(false);
      setError(null);
    }
  }, [open, providers]);

  const imChannel = provider != null && provider !== 'INTERNAL';

  const submit = async () => {
    if (!provider) {
      setError('请选择下发通道');
      return;
    }
    let parsed: Record<string, unknown> | undefined;
    if (channelConfig.trim()) {
      let value: unknown = null;
      try {
        value = JSON.parse(channelConfig);
      } catch {
        setError('通道配置不是合法的 JSON');
        return;
      }
      if (typeof value !== 'object' || value === null || Array.isArray(value)) {
        setError('通道配置必须是一个 JSON 对象');
        return;
      }
      parsed = value as Record<string, unknown>;
    } else if (imChannel) {
      setError(`${pushProviderLabel(provider)} 必须填写通道配置：应用凭据与 agentId 都在里面`);
      return;
    }
    if (imChannel && !recipient.trim()) {
      setError('企业 IM 通道必须填写收件人标识，否则后端不知道该发给谁');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await post('/api/v1/mfa/push/devices', {
        deviceName: deviceName.trim() || undefined,
        platform: platform.trim() || undefined,
        provider,
        pushToken: recipient.trim() || undefined,
        channelConfig: parsed,
      });
      toastSuccess('推送设备已添加');
      await onAdded();
    } catch (exception) {
      setError(reasonOf(exception));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      title="添加推送认证设备"
      okText="添加"
      cancelText="取消"
      confirmLoading={busy}
      okButtonProps={{ disabled: provider == null }}
      // 通道配置是一整段 JSON，手工输入或从外部粘贴完成后误点遮罩即全部丢失
      mask={{ closable: false }}
      onOk={() => void submit()}
      onCancel={onClose}
    >
      {error ? <Alert type="error" showIcon title={error} style={{ marginBottom: 12 }} /> : null}
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        <div>
          <Hint>下发通道</Hint>
          <Select
            style={{ width: '100%', marginTop: 4 }}
            value={provider}
            placeholder="选择推送下发通道"
            options={providers.map((code) => ({ label: pushProviderLabel(code), value: code }))}
            onChange={(value) => {
              setProvider(value);
              setChannelConfig('');
              setError(null);
            }}
          />
        </div>
        <div>
          <Hint>设备名称</Hint>
          <Input
            style={{ marginTop: 4 }}
            value={deviceName}
            placeholder="留空则按通道自动生成"
            onChange={(event) => setDeviceName(event.target.value)}
          />
        </div>
        <div>
          <Hint>平台</Hint>
          <Input
            style={{ marginTop: 4 }}
            value={platform}
            placeholder="如 iOS / Android / Web，可留空"
            onChange={(event) => setPlatform(event.target.value)}
          />
        </div>
        <div>
          <Hint>收件人标识</Hint>
          <Input
            className="nx-mono"
            style={{ marginTop: 4 }}
            value={recipient}
            placeholder={imChannel ? '收件人在该厂商里的 userid' : '可留空'}
            onChange={(event) => setRecipient(event.target.value)}
          />
          <Hint>{provider ? PUSH_PROVIDER_RECIPIENT_HINT[provider] : ''}</Hint>
        </div>
        {imChannel ? (
          <div>
            <Hint>通道配置（JSON）</Hint>
            <Input.TextArea
              className="nx-mono"
              style={{ marginTop: 4, fontSize: 12 }}
              rows={4}
              value={channelConfig}
              placeholder={provider ? PUSH_PROVIDER_CONFIG_SAMPLE[provider] : ''}
              onChange={(event) => setChannelConfig(event.target.value)}
            />
            <Hint>保存后列表里只显示掩码，密钥原值不会再回显。可选 baseUrl 用于自建网关。</Hint>
          </div>
        ) : null}
      </Space>
    </Modal>
  );
}

/** com.nexusiam.device.entity.DeviceEntity 中「我的设备」用得到的字段；trusted / blocked 是 TINYINT，取 0 或 1 */
interface MyDevice {
  id: number;
  fingerprint?: string | null;
  deviceName?: string | null;
  browser?: string | null;
  os?: string | null;
  platform?: string | null;
  userAgent?: string | null;
  trusted?: number | null;
  trustedUntil?: string | null;
  blocked?: number | null;
  firstSeenAt?: string | null;
  lastSeenAt?: string | null;
  lastSeenIp?: string | null;
  seenCount?: number | null;
}

/** POST /api/v1/devices/trust-current 的返回体 */
interface TrustCurrentResult {
  deviceId?: number | null;
  fingerprint?: string | null;
  trustDays?: number | null;
  /**
   * 控制器回填的是 trust() 之前该实体的到期时间（DeviceController:118 取的是 findByFingerprint /
   * observe 返回的对象，deviceService.trust 改的是它自己 findById 出来的另一份），首次信任时恒为 null，
   * 续期时是上一次的旧值。所以这里绝不把它当结果念给用户，一律以重拉后的设备行为准。
   */
  trustedUntil?: string | null;
}

/** 与 DevicesPage 同一套措辞；LAPSED 是本页独有的状态，见 isTrustActive */
const DEVICE_TRUST_MAP = {
  TRUSTED: { text: '可信', color: 'success' },
  UNTRUSTED: { text: '未信任' },
  LAPSED: { text: '标记已失效', color: 'warning' },
};

/** 行级可信端点被拒时要补的上下文，见 describeActionError */
const ROW_LEVEL_FORBIDDEN_HINT =
  '行级的「标记可信 / 取消可信」只允许设备本人或租户管理员操作（DeviceController.requireSelfOrAdmin）。'
  + '这里列出的本来都是你自己的设备，出现这个提示通常意味着该设备记录的归属已经变了——'
  + '比如它已不再挂在你名下。请刷新后重试；仍然如此就联系管理员核对设备台账。';

/**
 * 后端 DeviceService.isTrustedNow 的判据：trusted=1 且 trusted_until 仍在未来。
 *
 * 只看 trusted 会把已过期的标记标成「可信」，用户据此以为那台设备还能免多因素登录，
 * 而登录时的免多因素判定（LoginOrchestrator:233 的 device.isTrusted()）读的正是这个判据。
 *
 * 时间串可能是 ISO 的 "2026-09-14T12:34:56"，也可能是 "2026-09-14 12:34:56"，
 * 与 utils/format 一样先把空格换成 T 再解析；解析不出来时按库里的标记显示，不臆断成「已失效」。
 */
function isTrustActive(device: MyDevice): boolean {
  if (device.trusted !== 1) {
    return false;
  }
  const until = device.trustedUntil?.trim();
  if (!until) {
    // trusted=1 却没有到期时间：后端同样判为不可信，登录时仍会要求多因素认证
    return false;
  }
  const time = new Date(until.replace(' ', 'T')).getTime();
  return Number.isNaN(time) ? true : time > Date.now();
}

/**
 * 把一次动作失败转成面板上常驻的提示。
 *
 * 403 要单独说明：后端只回「无权操作该设备」，用户会以为是设备记录本身出了问题，
 * 反复重试也只会得到同样的结果。
 */
function describeActionError(exception: unknown, rowLevel: boolean): string {
  const reason = reasonOf(exception);
  const denied = exception instanceof ApiError
    && (exception.code === ErrorCode.FORBIDDEN || exception.status === 403);
  return denied && rowLevel ? `${reason}。${ROW_LEVEL_FORBIDDEN_HINT}` : reason;
}

/**
 * 我的设备：哪些浏览器被标记为可信、可信到什么时候，以及自行撤销该信任。
 *
 * 「可信设备」是登录时跳过多因素认证的开关，用户必须自行可见并可撤销，因此该面板不做权限门禁：
 * GET /mine 与 POST/DELETE /trust-current 在 ApiAccessRules:77-78 登记为「登录即可访问」。
 *
 * 三个动作的实际后果差别很大，按钮文案必须按后端行为编写，不能按用户的直觉编写：
 *
 * - POST /trust-current 会调用 deviceService.trust() 实际写库，并在本机写入可信凭证 Cookie，
 *   因此命名为「信任此浏览器」；成功后重新拉取列表，该行变为可信并显示到期时间。
 * - DELETE /trust-current 的整个实现是 trustedDeviceService.clearCookies(response)
 *   （DeviceController:123-127），只删除本机浏览器中的 Cookie，库中的 trusted / trusted_until
 *   保持不变；而登录时的免多因素判定读取库中的标记，登录成功后还会把 Cookie 重新写回本机
 *   （LoginOrchestrator:1157）。因此它绝不能命名为「取消信任此设备」，文案中须指明应使用行级的取消可信。
 * - DELETE /{id}/trust 才是真正撤销：清除库中的标记，该设备下次登录重新要求多因素认证。
 */
function TrustedDevicesPanel() {
  const [devices, setDevices] = useState<MyDevice[]>([]);
  const [loading, setLoading] = useState(true);
  const [listError, setListError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  /** 「信任此浏览器」成功后由服务端确认的设备行，用来在列表里标出哪一行是本机 */
  const [currentDeviceId, setCurrentDeviceId] = useState<number | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setDevices((await get<MyDevice[]>('/api/v1/devices/mine')) ?? []);
      setListError(null);
    } catch (exception) {
      // 读不到就清空并摊开原因：留一张空表会被读成「你没有任何可信设备」，掩盖真实失败
      setDevices([]);
      setListError(reasonOf(exception));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  /** 行级动作：成功后提示并重拉，失败的原因常驻在面板上（拦截器的 toast 瞬时消失） */
  const runRowAction = async (action: () => Promise<unknown>, message: string) => {
    setActionError(null);
    try {
      await action();
      toastSuccess(message);
      await load();
    } catch (exception) {
      setActionError(describeActionError(exception, true));
    }
  };

  const trustCurrentBrowser = async () => {
    setActionError(null);
    try {
      // 不带 days：有效期取后端配置的默认天数，前端另抄一个数字就一定会与配置漂移
      const result = await post<TrustCurrentResult>('/api/v1/devices/trust-current');
      setCurrentDeviceId(result?.deviceId ?? null);
      toastSuccess('已信任此浏览器');
      await load();
    } catch (exception) {
      setActionError(describeActionError(exception, false));
    }
  };

  const clearCurrentCredential = async () => {
    setActionError(null);
    try {
      await del('/api/v1/devices/trust-current');
      toastSuccess('已清除本机浏览器里的可信凭证');
      // 不重拉列表：这个端点只删 Cookie，库里的设备行没有任何变化，重拉反而让人以为改了什么
    } catch (exception) {
      setActionError(describeActionError(exception, false));
    }
  };

  const columns: TableColumnsType<MyDevice> = [
    {
      title: '设备',
      dataIndex: 'deviceName',
      render: (_, record) => (
        <div>
          <Space size={4} wrap>
            <span>{record.deviceName || record.browser || '未知设备'}</span>
            {record.id === currentDeviceId ? (
              <Tooltip title="「信任此浏览器」时由服务端确认：该行即当前使用的浏览器">
                <span>
                  <StatusTag value="CURRENT" map={{ CURRENT: { text: '本机' } }} />
                </span>
              </Tooltip>
            ) : null}
            {record.blocked === 1 ? (
              <Tooltip title="管理员已把该设备加入黑名单，它无法再建立新会话；本页的可信标记改变不了这一点">
                <span>
                  <StatusTag value="BLOCKED" map={{ BLOCKED: { text: '已拉黑', color: 'error' } }} />
                </span>
              </Tooltip>
            ) : null}
          </Space>
          <Hint>
            {[record.browser, record.os, record.platform].filter(Boolean).join(' · ') || '未识别出浏览器与系统信息'}
          </Hint>
        </div>
      ),
    },
    {
      title: '指纹',
      dataIndex: 'fingerprint',
      width: 160,
      render: (value: string | null) =>
        value ? (
          <Tooltip title={value}>
            <span className="nx-mono" style={{ fontSize: 12 }}>
              {value.length > 16 ? `${value.slice(0, 16)}…` : value}
            </span>
          </Tooltip>
        ) : (
          <span className="nx-faint">-</span>
        ),
    },
    {
      title: '可信',
      dataIndex: 'trusted',
      width: 180,
      render: (_, record) => {
        const active = isTrustActive(record);
        return (
          <div>
            <StatusTag
              value={active ? 'TRUSTED' : record.trusted === 1 ? 'LAPSED' : 'UNTRUSTED'}
              map={DEVICE_TRUST_MAP}
            />
            {record.trusted === 1 ? (
              <Hint>
                {record.trustedUntil
                  ? `${active ? '至' : '原有效期至'} ${formatTime(record.trustedUntil)}`
                  : '缺少到期时间，登录时仍会要求多因素认证'}
              </Hint>
            ) : null}
          </div>
        );
      },
    },
    {
      title: '最近 IP',
      dataIndex: 'lastSeenIp',
      width: 140,
      render: (value: string | null) => <span className="nx-mono">{value || '-'}</span>,
    },
    {
      title: '最近出现',
      dataIndex: 'lastSeenAt',
      width: 190,
      render: (value: string | null, record) => (
        <div>
          <div>{value ? formatTime(value) : '未记录'}</div>
          {record.seenCount == null ? null : <Hint>共出现 {record.seenCount} 次</Hint>}
        </div>
      ),
    },
    { title: '首次发现', dataIndex: 'firstSeenAt', width: 170, render: (value: string | null) => formatTime(value) },
    {
      title: 'User-Agent',
      dataIndex: 'userAgent',
      width: 220,
      ellipsis: { showTitle: false },
      render: (value: string | null) =>
        value ? (
          <Tooltip title={value} placement="topLeft">
            <span className="nx-mono" style={{ fontSize: 12 }}>
              {value}
            </span>
          </Tooltip>
        ) : (
          <span className="nx-faint">-</span>
        ),
    },
    {
      title: '操作',
      key: 'action',
      fixed: 'right',
      width: 120,
      render: (_, record) =>
        isTrustActive(record) ? (
          <ConfirmAction
            title="取消这台设备的可信标记？"
            description="取消后会清掉库里的可信标记，这台设备下次登录将重新要求多因素认证（登录时的免多因素判定读的就是这个标记），它已持有的可信凭证也随之失效。它可能是你另一台浏览器，请先按浏览器、系统与最近出现时间核对清楚。"
            okText="取消可信"
            onConfirm={() => runRowAction(() => del(`/api/v1/devices/${record.id}/trust`), '已取消可信标记')}
          >
            取消可信
          </ConfirmAction>
        ) : (
          <ConfirmAction
            danger={false}
            title="将该设备标记为可信？"
            description="标记后该设备在有效期内登录可以跳过多因素认证，请确认其确实归当前用户所有。有效期取平台配置的默认天数，完成后到期时间会显示在该行中。"
            okText="标记可信"
            onConfirm={() => runRowAction(() => post(`/api/v1/devices/${record.id}/trust`), '已标记为可信设备')}
          >
            标记可信
          </ConfirmAction>
        ),
    },
  ];

  return (
    <SectionPanel
      title="我的设备"
      description="登录过的浏览器与设备。标记为可信的设备在有效期内登录可以跳过多因素认证，请定期核对，发现无法识别的设备立即取消可信。"
      extra={
        <Button size="small" onClick={() => void load()}>
          刷新
        </Button>
      }
    >
      <Toolbar>
        <ConfirmAction
          type="default"
          danger={false}
          title="把这台浏览器标记为可信设备？"
          description="会在设备台账里把这台浏览器对应的记录标记为可信，并在本机写入一份可信凭证 Cookie；标记有效期内这台浏览器登录可以跳过多因素认证。公共电脑或与人共用的浏览器不要信任。有效期取平台配置的默认天数。"
          okText="信任此浏览器"
          onConfirm={trustCurrentBrowser}
        >
          信任此浏览器
        </ConfirmAction>
        <ConfirmAction
          type="default"
          title="清除本机浏览器里的可信凭证？"
          description="只删除存在这台浏览器里的可信凭证 Cookie，不会改动设备记录上的可信标记：那台设备下次登录仍可能跳过多因素认证，登录成功后凭证还会被重新写回本机。要真正撤销信任，请对下面对应的设备行点「取消可信」。"
          okText="清除凭证"
          onConfirm={clearCurrentCredential}
        >
          清除本机浏览器的可信凭证
        </ConfirmAction>
        <div className="nx-toolbar-spacer" />
        <Hint>「信任此浏览器」成功后，列表中会标出「本机」行，撤销需对该行点击「取消可信」。</Hint>
      </Toolbar>

      {actionError ? (
        <Alert
          type="warning"
          showIcon
          closable={{ onClose: () => setActionError(null) }}
          style={{ marginBottom: 12 }}
          title="操作未完成"
          description={actionError}
        />
      ) : null}

      {listError ? (
        <Alert
          type="error"
          showIcon
          title="我的设备加载失败"
          description={`${listError}。列表读不到时这里不会显示成「一台设备都没有」——那会让你误以为账号上没有任何可信设备。请点重试；若持续失败请联系管理员。`}
          action={
            <Button size="small" onClick={() => void load()}>
              重试
            </Button>
          }
        />
      ) : (
        <DataTable<MyDevice>
          rowKey="id"
          columns={columns}
          source={{ records: devices, loading, pagination: false }}
          locale={{
            emptyText: '尚未记录到任何设备。用这个账号登录一次之后，登录时使用的浏览器与设备会出现在这里。',
          }}
        />
      )}
    </SectionPanel>
  );
}

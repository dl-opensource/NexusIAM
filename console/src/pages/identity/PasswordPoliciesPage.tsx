import { useCallback, useEffect, useState } from 'react';
import { Button, Input, Modal } from 'antd';
import { get, post } from '@/api/client';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { Hint, KeyValue, SectionPanel, StatusTag } from '@/components/ui';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';
import { toastError } from '@/store/feedback';

interface PasswordPolicyRow {
  id?: number;
  tenantId?: number;
  /** 后端 PasswordPolicyVO.platform：tenant_id=0 的平台级策略 */
  platform?: boolean;
  name?: string;
  minLength?: number;
  maxLength?: number;
  requireUppercase?: boolean;
  requireLowercase?: boolean;
  requireDigit?: boolean;
  requireSpecial?: boolean;
  disallowUsername?: boolean;
  historyCount?: number;
  expireDays?: number;
  warnBeforeDays?: number;
  maxFailedAttempts?: number;
  lockDurationMinutes?: number;
  breachCheckEnabled?: boolean;
  customRegex?: string;
  isDefault?: boolean;
  status?: string;
  createdAt?: string;
  updatedAt?: string;
}

interface ValidateResult {
  valid?: boolean;
  violations?: string[];
}

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
];

/** 平台内置策略挂在租户 0 下，对所有租户可见，但后端禁止删除。 */
const PLATFORM_TENANT_ID = 0;

const fields: CrudField[] = [
  { name: 'name', label: '策略名称', required: true, placeholder: '研发人员口令策略', tooltip: '同租户内不可重名' },
  {
    name: 'status',
    label: '状态',
    type: 'select',
    options: STATUS_OPTIONS,
    initialValue: 'ACTIVE',
    tooltip: '只有启用状态的策略会参与「生效策略」判定',
  },
  { name: 'minLength', label: '最小长度', type: 'number', required: true, initialValue: 8 },
  { name: 'maxLength', label: '最大长度', type: 'number', required: true, initialValue: 64 },
  { name: 'requireUppercase', label: '需含大写字母', type: 'switch', initialValue: true },
  { name: 'requireLowercase', label: '需含小写字母', type: 'switch', initialValue: true },
  { name: 'requireDigit', label: '需含数字', type: 'switch', initialValue: true },
  { name: 'requireSpecial', label: '需含特殊字符', type: 'switch', initialValue: true },
  {
    name: 'disallowUsername',
    label: '禁止包含用户名',
    type: 'switch',
    initialValue: true,
    tooltip: '同时检查邮箱用户名前缀（@ 之前的部分）',
  },
  {
    name: 'historyCount',
    label: '历史不可复用数',
    type: 'number',
    initialValue: 5,
    tooltip: '禁止复用最近 N 个历史口令，0 表示不检查',
  },
  { name: 'expireDays', label: '有效期（天）', type: 'number', initialValue: 0, tooltip: '0 表示永不过期' },
  { name: 'warnBeforeDays', label: '到期前提醒（天）', type: 'number', initialValue: 7 },
  {
    name: 'maxFailedAttempts',
    label: '最大失败次数',
    type: 'number',
    initialValue: 5,
    tooltip: '连续失败达到该次数后锁定账号，0 表示不锁定',
  },
  { name: 'lockDurationMinutes', label: '锁定时长（分钟）', type: 'number', initialValue: 30 },
  {
    name: 'breachCheckEnabled',
    label: '弱口令库校验',
    type: 'switch',
    initialValue: false,
    tooltip: '与内置常见弱口令/泄露口令清单比对',
  },
  {
    name: 'isDefault',
    label: '设为租户默认',
    type: 'switch',
    initialValue: false,
    tooltip: '勾选保存后该策略成为租户默认，其余策略自动取消默认；取消勾选不会撤销已有的默认标记',
  },
  {
    name: 'customRegex',
    label: '自定义正则',
    span: 24,
    placeholder: '^(?=.*[A-Z])(?=.*\\d).{8,}$',
    tooltip: 'Java 正则语法，保存时先编译校验；清空后表示不再启用',
  },
];

function charsetOf(policy: PasswordPolicyRow): string {
  const parts: string[] = [];
  if (policy.requireUppercase) {
    parts.push('大写');
  }
  if (policy.requireLowercase) {
    parts.push('小写');
  }
  if (policy.requireDigit) {
    parts.push('数字');
  }
  if (policy.requireSpecial) {
    parts.push('特殊字符');
  }
  return parts.length > 0 ? parts.join(' / ') : '不限';
}

function yesNo(value?: boolean): string {
  return value ? '是' : '否';
}

/**
 * 口令策略：顶部固定展示「当前租户实际生效的策略」。
 *
 * 生效策略按 租户默认 → 租户任一启用 → 平台默认 → 内置兜底 逐级回退，只看列表无法判断
 * 当前执行的是哪一条，因此单独请求 /effective 并置于最上方。
 */
export default function PasswordPoliciesPage() {
  const { isPlatformAdmin } = useSession();
  const [effective, setEffective] = useState<PasswordPolicyRow | null>(null);
  const [testerOpen, setTesterOpen] = useState(false);
  const [candidate, setCandidate] = useState('');
  const [candidateUser, setCandidateUser] = useState('');
  const [checking, setChecking] = useState(false);
  const [verdict, setVerdict] = useState<ValidateResult | null>(null);

  const loadEffective = useCallback(async () => {
    try {
      setEffective(await get<PasswordPolicyRow>('/api/v1/password-policies/effective'));
    } catch {
      // 拦截器已弹出错误提示，顶部面板留空即可
    }
  }, []);

  useEffect(() => {
    void loadEffective();
  }, [loadEffective]);

  const closeTester = () => {
    setTesterOpen(false);
    setCandidate('');
    setCandidateUser('');
    setVerdict(null);
  };

  const runValidate = async () => {
    if (candidate === '') {
      toastError('请先输入待校验的口令');
      return;
    }
    setChecking(true);
    try {
      setVerdict(
        await post<ValidateResult>('/api/v1/password-policies/validate', {
          password: candidate,
          username: candidateUser === '' ? null : candidateUser,
        }),
      );
    } catch {
      // 拦截器已弹出错误提示，保留输入让用户改完重试
    } finally {
      setChecking(false);
    }
  };

  const effectiveItems = effective
    ? [
        { label: '策略名称', value: effective.name },
        { label: '长度', value: `${effective.minLength ?? '-'} ~ ${effective.maxLength ?? '-'}` },
        { label: '字符要求', value: charsetOf(effective) },
        { label: '禁止包含用户名', value: yesNo(effective.disallowUsername) },
        {
          label: '历史不可复用',
          value: (effective.historyCount ?? 0) > 0 ? `最近 ${effective.historyCount} 个` : '不检查',
        },
        { label: '有效期', value: (effective.expireDays ?? 0) > 0 ? `${effective.expireDays} 天` : '永不过期' },
        { label: '到期前提醒', value: `${effective.warnBeforeDays ?? 0} 天` },
        {
          label: '失败锁定',
          value: `${effective.maxFailedAttempts ?? 0} 次 / ${effective.lockDurationMinutes ?? 0} 分钟`,
        },
        { label: '弱口令库校验', value: yesNo(effective.breachCheckEnabled) },
        {
          label: '自定义正则',
          value: effective.customRegex ? <span className="nx-mono">{effective.customRegex}</span> : undefined,
        },
        { label: '状态', value: <StatusTag value={effective.status ?? null} /> },
        { label: '策略 ID', value: effective.id ?? '内置兜底（未落库）' },
      ]
    : [{ label: '当前生效策略', value: '未取得' }];

  /** 平台级策略：tenant_id=0。后端 delete 对所有人一律拒绝，update 只放行平台管理员。 */
  const isPlatformRow = (record: PasswordPolicyRow) =>
    record.platform === true || record.tenantId === PLATFORM_TENANT_ID;

  const config: CrudConfig<PasswordPolicyRow> = {
    title: '口令策略',
    description: (
      <>
        <div>
          租户内实际执行的口令强度、有效期与锁定规则
        </div>
        <div style={{ marginTop: 12, maxWidth: 900, color: 'var(--nx-black)' }}>
          <SectionPanel
            title="当前生效策略"
            extra={
              <Button type="link" size="small" onClick={() => void loadEffective()}>
                刷新
              </Button>
            }
          >
            <KeyValue columns={3} items={effectiveItems} />
          </SectionPanel>
        </div>
      </>
    ),
    api: '/api/v1/password-policies',
    permission: { write: 'user:write', delete: 'user:delete' },
    rowEditable: (record) => !isPlatformRow(record) || isPlatformAdmin,
    rowDeletable: (record) => !isPlatformRow(record),
    createText: '新增策略',
    columns: [
      { title: '策略名称', dataIndex: 'name', width: 180 },
      {
        title: '来源',
        dataIndex: 'tenantId',
        width: 100,
        render: (value) => (Number(value) === PLATFORM_TENANT_ID ? '平台内置' : '本租户'),
      },
      { title: '默认', dataIndex: 'isDefault', width: 70 },
      {
        title: '长度',
        dataIndex: 'minLength',
        width: 90,
        render: (value, record) => `${String(value ?? '-')} ~ ${record.maxLength ?? '-'}`,
      },
      { title: '大写', dataIndex: 'requireUppercase', width: 70 },
      { title: '小写', dataIndex: 'requireLowercase', width: 70 },
      { title: '数字', dataIndex: 'requireDigit', width: 70 },
      { title: '特殊字符', dataIndex: 'requireSpecial', width: 90 },
      { title: '历史', dataIndex: 'historyCount', width: 70 },
      {
        title: '有效期',
        dataIndex: 'expireDays',
        width: 100,
        render: (value) => (Number(value) > 0 ? `${Number(value)} 天` : '永不过期'),
      },
      {
        title: '失败锁定',
        dataIndex: 'maxFailedAttempts',
        width: 130,
        render: (value, record) => `${Number(value ?? 0)} 次 / ${record.lockDurationMinutes ?? 0} 分钟`,
      },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    fields,
    toolbarExtra: () => <Button onClick={() => setTesterOpen(true)}>口令试算</Button>,
    transform: (values) => {
      const body: Record<string, unknown> = { ...values };
      // 后端只有收到"非 null 的空白串"才会清空正则，转成 null 反而会让旧值原样留下
      if (typeof body.customRegex === 'string') {
        body.customRegex = body.customRegex.trim();
      }
      return body;
    },
    detailExtra: (record) => [
      { label: '策略 ID', value: record.id },
      { label: '禁止包含用户名', value: yesNo(record.disallowUsername) },
      { label: '到期前提醒', value: `${record.warnBeforeDays ?? 0} 天` },
      { label: '弱口令库校验', value: yesNo(record.breachCheckEnabled) },
      { label: '创建时间', value: formatTime(record.createdAt) },
      {
        label: '自定义正则',
        value: record.customRegex ? <span className="nx-mono">{record.customRegex}</span> : undefined,
      },
    ],
  };

  return (
    <>
      <CrudPage<PasswordPolicyRow> {...config} />
      <Modal
        title="口令合规试算"
        open={testerOpen}
        onCancel={closeTester}
        onOk={() => void runValidate()}
        okText="校验"
        cancelText="关闭"
        confirmLoading={checking}
        // 候选口令是一格格敲进去的（还可能从别处粘贴），误点遮罩就等于把自己刚写的口令抹了
        mask={{ closable: false }}
        width={520}
        destroyOnHidden
      >
        <Hint>按当前生效策略校验候选口令，不会写入任何数据。</Hint>
        <div style={{ marginTop: 14 }}>
          <Hint>候选口令</Hint>
          <div style={{ marginTop: 6 }}>
            <Input.Password
              autoComplete="new-password"
              value={candidate}
              placeholder="输入一个待校验的口令"
              onChange={(event) => setCandidate(event.target.value)}
              onPressEnter={() => void runValidate()}
            />
          </div>
        </div>
        <div style={{ marginTop: 14 }}>
          <Hint>用户名（可选，用于「不得包含用户名」检查）</Hint>
          <div style={{ marginTop: 6 }}>
            <Input
              allowClear
              value={candidateUser}
              placeholder="zhangsan"
              onChange={(event) => setCandidateUser(event.target.value)}
              onPressEnter={() => void runValidate()}
            />
          </div>
        </div>
        {verdict ? (
          <div style={{ marginTop: 18 }}>
            <StatusTag
              value={verdict.valid ? 'PASS' : 'FAIL'}
              map={{
                PASS: { text: '符合当前生效策略', color: 'success' },
                FAIL: { text: `不符合，${(verdict.violations ?? []).length} 项违规`, color: 'error' },
              }}
            />
            {(verdict.violations ?? []).length > 0 ? (
              <ul style={{ margin: '10px 0 0', paddingLeft: 18, fontSize: 13 }}>
                {(verdict.violations ?? []).map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            ) : null}
          </div>
        ) : null}
      </Modal>
    </>
  );
}

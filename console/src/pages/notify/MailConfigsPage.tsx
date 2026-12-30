import { useEffect, useRef, useState } from 'react';
import { Button } from 'antd';
import { get, post } from '@/api/client';
import { CrudPage, type CrudConfig } from '@/components/CrudPage';
import { Hint, StatusTag } from '@/components/ui';
import { renderSendOutcome, RunModal, UpsertModal, type FormField } from '@/pages/notify/channelConfig';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';

interface MailRow {
  id: number;
  provider?: string;
  host?: string;
  port?: number;
  username?: string;
  /** 后端 VO 返回的是 ****** 占位符，不是密文，任何情况下都不要回传 */
  password?: string | null;
  apiKey?: string | null;
  useSsl?: number;
  useStarttls?: number;
  fromAddress?: string;
  fromName?: string;
  replyTo?: string;
  apiEndpoint?: string;
  region?: string;
  dailyLimit?: number;
  ratePerMinute?: number;
  connectionTimeoutMs?: number;
  readTimeoutMs?: number;
  isDefault?: number;
  lastTestAt?: string;
  lastTestResult?: string;
  status?: string;
  updatedAt?: string;
}

const PROVIDER_TEXT: Record<string, string> = {
  SMTP: 'SMTP',
  SENDGRID: 'SendGrid',
  ALIYUN_DM: '阿里云邮件推送',
  TENCENT_SES: '腾讯云 SES',
};

const SECRET_STATE: Record<string, { text: string; color?: string }> = {
  CONFIGURED: { text: '已配置', color: 'success' },
  MISSING: { text: '未配置', color: 'warning' },
};

const TEST_FIELDS: FormField[] = [
  {
    name: 'to',
    label: '收件邮箱',
    required: true,
    span: 24,
    placeholder: 'someone@example.com',
    tooltip: '测试邮件的主题固定为「【NexusIAM】邮件通道测试」',
  },
];

function labelOf(code?: string | null): string {
  if (!code) {
    return '-';
  }
  const label = PROVIDER_TEXT[code];
  return label && label !== code ? `${label}（${code}）` : code;
}

function limitText(value: unknown): string {
  const parsed = Number(value ?? 0);
  return Number.isFinite(parsed) && parsed > 0 ? String(parsed) : '不限';
}

/**
 * "设为默认"复用的是 POST upsert，因此要把整条记录回传一遍。
 *
 * 这里刻意逐字段白名单构造请求体，并且不带 password / apiKey ——
 * VO 给回来的是 ****** 占位符，原样回传虽然会被后端忽略，但一旦后端某天改了判定
 * 就会把真实密钥覆盖成六个星号。
 */
function defaultBody(row: MailRow): Record<string, unknown> {
  return {
    id: row.id,
    provider: row.provider ?? 'SMTP',
    host: row.host ?? null,
    port: row.port ?? null,
    username: row.username ?? null,
    useSsl: row.useSsl ?? 0,
    useStarttls: row.useStarttls ?? 1,
    fromAddress: row.fromAddress ?? '',
    fromName: row.fromName ?? null,
    replyTo: row.replyTo ?? null,
    apiEndpoint: row.apiEndpoint ?? null,
    region: row.region ?? null,
    dailyLimit: row.dailyLimit ?? 0,
    ratePerMinute: row.ratePerMinute ?? 0,
    connectionTimeoutMs: row.connectionTimeoutMs ?? 5000,
    readTimeoutMs: row.readTimeoutMs ?? 10000,
    isDefault: 1,
  };
}

/**
 * 邮件通道。
 *
 * 后端只有 POST 的 upsert（body 带 id 即更新），没有 PUT，所以 CrudPage 不配 fields 与
 * permission.write，新增与编辑都由本页的 UpsertModal 承担。
 */
export default function MailConfigsPage() {
  const { hasPermission } = useSession();
  const [providers, setProviders] = useState<string[]>([]);
  const [current, setCurrent] = useState<MailRow | null>(null);
  const [form, setForm] = useState<MailRow | null | undefined>(undefined);
  const [test, setTest] = useState<MailRow | null>(null);
  const [nonce, setNonce] = useState(0);
  // CrudPage 只在 toolbarExtra 的上下文里暴露 reload，用 ref 接住给测试发送后刷新最近测试结果
  const listReload = useRef<(() => void) | null>(null);

  useEffect(() => {
    void get<string[]>('/api/v1/mail-configs/providers')
      .then((list) => setProviders(list ?? []))
      .catch(() => setProviders([]));
  }, []);

  useEffect(() => {
    let alive = true;
    get<MailRow | null>('/api/v1/mail-configs/default')
      .then((row) => {
        if (alive) {
          setCurrent(row ?? null);
        }
      })
      .catch(() => {
        if (alive) {
          setCurrent(null);
        }
      });
    return () => {
      alive = false;
    };
  }, [nonce]);

  const canWrite = hasPermission('mail:write');
  const providerOptions = providers.map((code) => ({ label: labelOf(code), value: code }));

  const fields: FormField[] = [
    {
      name: 'provider',
      label: '服务商',
      type: 'select',
      options: providerOptions,
      required: true,
      initialValue: 'SMTP',
      tooltip: 'SMTP 走 host/port/username/password；SENDGRID 走 apiKey；ALIYUN_DM 走 host/username/password（密码格式 AccessKeyId:AccessKeySecret）与 region；TENCENT_SES 走 apiKey/region',
    },
    { name: 'fromAddress', label: '发件地址', required: true, placeholder: 'no-reply@example.com' },
    { name: 'fromName', label: '发件人名称', placeholder: 'NexusIAM' },
    { name: 'replyTo', label: '回复地址', tooltip: '留空则回复到发件地址' },
    {
      name: 'host',
      label: 'SMTP 主机',
      placeholder: 'smtp.exmail.qq.com',
      tooltip: 'SMTP 与阿里云邮件推送必填；SendGrid / 腾讯 SES 走 API，可留空',
    },
    { name: 'port', label: '端口', type: 'number', placeholder: '465（SSL）/ 587（STARTTLS）/ 25' },
    {
      name: 'username',
      label: '登录名',
      tooltip: 'SMTP 为邮箱账号；阿里云邮件推送为发信地址；SendGrid 固定填 apikey',
    },
    {
      name: 'password',
      label: '密码 / Secret',
      type: 'password',
      placeholder: '留空表示不修改',
      tooltip: 'SMTP 登录密码；阿里云邮件推送为 AccessKeyId:AccessKeySecret。后端只回传 ****** 占位符，留空即保持原密钥不变',
    },
    {
      name: 'apiKey',
      label: 'API Key',
      type: 'password',
      placeholder: '留空表示不修改',
      tooltip: 'SendGrid API Key / 腾讯云 SES 密钥。留空即保持原密钥不变',
    },
    { name: 'apiEndpoint', label: 'API 地址', tooltip: '仅 API 类服务商需要，留空用服务商默认地址' },
    { name: 'region', label: '区域', placeholder: 'cn-hangzhou / ap-guangzhou' },
    { name: 'useSsl', label: '启用 SSL', type: 'switch', intFlag: true, initialValue: false, tooltip: '465 端口通常需要开启' },
    { name: 'useStarttls', label: '启用 STARTTLS', type: 'switch', intFlag: true, initialValue: true, tooltip: '587 端口通常需要开启' },
    { name: 'dailyLimit', label: '日发送上限', type: 'number', initialValue: 0, tooltip: '0 表示不限' },
    { name: 'ratePerMinute', label: '每分钟上限', type: 'number', initialValue: 0, tooltip: '0 表示不限' },
    { name: 'connectionTimeoutMs', label: '连接超时（毫秒）', type: 'number', initialValue: 5000 },
    { name: 'readTimeoutMs', label: '读取超时（毫秒）', type: 'number', initialValue: 10000 },
    {
      name: 'isDefault',
      label: '设为默认通道',
      type: 'switch',
      intFlag: true,
      initialValue: false,
      tooltip: '开启后本通道成为租户默认，其他通道的默认标记会被自动清除；后端不支持把已生效的默认通道改回非默认，要切换默认请把另一条设为默认',
    },
  ];

  const config: CrudConfig<MailRow> = {
    title: '邮件通道',
    description: current
      ? `当前生效通道：${labelOf(current.provider)} · ${current.fromAddress ?? '-'}`
      : '尚未配置默认邮件通道，模板测试发送与业务通知都会因为找不到通道而失败',
    api: '/api/v1/mail-configs',
    permission: { delete: 'mail:delete' },
    searchable: false,
    columns: [
      { title: '服务商', dataIndex: 'provider', width: 170, render: (value) => labelOf(value == null ? null : String(value)) },
      { title: '发件地址', dataIndex: 'fromAddress', width: 220, mono: true },
      { title: '发件人', dataIndex: 'fromName', width: 130 },
      { title: '主机', dataIndex: 'host', width: 190, mono: true },
      { title: '端口', dataIndex: 'port', width: 80 },
      { title: '区域', dataIndex: 'region', width: 120 },
      {
        title: '密钥',
        dataIndex: 'password',
        width: 100,
        render: (value, record) => {
          const configured = Boolean(value) || Boolean(record.apiKey);
          return <StatusTag value={configured ? 'CONFIGURED' : 'MISSING'} map={SECRET_STATE} />;
        },
      },
      { title: '日限额', dataIndex: 'dailyLimit', width: 90, render: (value) => limitText(value) },
      { title: '每分钟', dataIndex: 'ratePerMinute', width: 90, render: (value) => limitText(value) },
      {
        title: '默认',
        dataIndex: 'isDefault',
        width: 70,
        render: (value) => (Number(value) === 1 ? '是' : <Hint>否</Hint>),
      },
      {
        title: '最近测试',
        dataIndex: 'lastTestResult',
        width: 100,
        render: (value) => <StatusTag value={value == null ? null : String(value)} />,
      },
      { title: '测试时间', dataIndex: 'lastTestAt', width: 170, time: true },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    detailExtra: (record) => [
      { label: '配置 ID', value: record.id },
      { label: '登录名', value: record.username },
      { label: '回复地址', value: record.replyTo },
      { label: 'API 地址', value: record.apiEndpoint },
      { label: 'SSL / STARTTLS', value: `${record.useSsl === 1 ? 'SSL 开' : 'SSL 关'} · ${record.useStarttls === 1 ? 'STARTTLS 开' : 'STARTTLS 关'}` },
      { label: '连接 / 读取超时', value: `${record.connectionTimeoutMs ?? '-'} ms / ${record.readTimeoutMs ?? '-'} ms` },
    ],
    toolbarExtra: ({ reload }) => {
      listReload.current = reload;
      return canWrite ? (
        <Button type="primary" onClick={() => setForm(null)}>
          新增通道
        </Button>
      ) : null;
    },
    actions: [
      { key: 'edit', label: '编辑', permission: 'mail:write', run: (record) => setForm(record) },
      { key: 'test', label: '测试', permission: 'mail:write', run: (record) => setTest(record) },
      {
        key: 'default',
        label: '设为默认',
        permission: 'mail:write',
        visible: (record) => Number(record.isDefault) !== 1,
        confirm: {
          title: '把该通道设为租户默认？',
          description: '其他通道的默认标记会被清除，之后所有业务邮件都从这里发出。',
        },
        run: async (record) => {
          await post('/api/v1/mail-configs', defaultBody(record));
          toastSuccess('已设为默认通道');
          setNonce((value) => value + 1);
        },
      },
    ],
  };

  return (
    <>
      <CrudPage<MailRow> {...config} />

      <UpsertModal
        open={form !== undefined}
        api="/api/v1/mail-configs"
        title={form == null ? '新增邮件通道' : '编辑邮件通道'}
        width={860}
        fields={fields}
        record={form}
        onClose={() => setForm(undefined)}
        onSaved={() => {
          setForm(undefined);
          setNonce((value) => value + 1);
          listReload.current?.();
        }}
      />

      <RunModal
        key={test?.id}
        open={test !== null}
        title={`测试邮件通道 · ${labelOf(test?.provider)}`}
        description="向填写的地址真实发送一封测试邮件，用于验证主机、端口、账号与密钥是否可用。"
        api={`/api/v1/mail-configs/${test?.id ?? ''}/test`}
        okText="发送测试邮件"
        fields={TEST_FIELDS}
        confirm={{ title: '确认发送测试邮件？', description: '这会通过该通道向填写的地址真实发出一封邮件。' }}
        renderResult={renderSendOutcome}
        onClose={() => setTest(null)}
        onSubmitted={() => {
          setNonce((value) => value + 1);
          listReload.current?.();
        }}
      />
    </>
  );
}

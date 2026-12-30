import { useEffect, useRef, useState } from 'react';
import { Button } from 'antd';
import { get, post } from '@/api/client';
import { CrudPage, type CrudConfig } from '@/components/CrudPage';
import { Hint, JsonBlock, StatusTag } from '@/components/ui';
import { renderSendOutcome, RunModal, UpsertModal, type FormField } from '@/pages/notify/channelConfig';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';

interface SmsRow {
  id: number;
  provider?: string;
  /** 后端 VO 返回的是 ****** 占位符，不是密文，任何情况下都不要回传 */
  accessKey?: string | null;
  accessSecret?: string | null;
  endpoint?: string;
  region?: string;
  signName?: string;
  extra?: Record<string, unknown> | null;
  isDefault?: number;
  status?: string;
  updatedAt?: string;
}

const PROVIDER_TEXT: Record<string, string> = {
  ALIYUN: '阿里云短信',
  TENCENT: '腾讯云短信',
  HUAWEI: '华为云短信',
  CUSTOM: '自定义 HTTP 网关',
  MOCK: 'Mock（只记日志不真实发送）',
};

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
];

const SECRET_STATE: Record<string, { text: string; color?: string }> = {
  CONFIGURED: { text: '已配置', color: 'success' },
  MISSING: { text: '未配置', color: 'warning' },
};

const TEST_FIELDS: FormField[] = [
  { name: 'mobile', label: '测试手机号', required: true, span: 24, placeholder: '13800000000' },
  {
    name: 'content',
    label: '短信内容',
    type: 'textarea',
    span: 24,
    rows: 3,
    placeholder: '留空则发送「【NexusIAM】短信通道测试」',
    tooltip: '签名取自本通道配置的 signName；部分服务商要求内容与已报备的模板一致，否则会被拒发',
  },
];

function labelOf(code?: string | null): string {
  if (!code) {
    return '-';
  }
  return PROVIDER_TEXT[code] ?? code;
}

/**
 * "设为默认"复用的是 POST upsert，逐字段白名单构造请求体，且不带 AK/SK ——
 * VO 给回来的是 ****** 占位符，回传等于把真实密钥覆盖成六个星号。
 */
function defaultBody(row: SmsRow): Record<string, unknown> {
  return {
    id: row.id,
    provider: row.provider ?? 'ALIYUN',
    endpoint: row.endpoint ?? null,
    region: row.region ?? null,
    signName: row.signName ?? null,
    extra: row.extra ?? null,
    status: row.status ?? 'ACTIVE',
    isDefault: 1,
  };
}

/**
 * 短信通道。
 *
 * 后端只有 POST 的 upsert（body 带 id 即更新），没有 PUT，所以 CrudPage 不配 fields 与
 * permission.write，新增与编辑都由本页的 UpsertModal 承担。
 * 短信模板 ID（smsTplId）不在通道上，它跟着消息模板走，见"消息模板"页。
 */
export default function SmsConfigsPage() {
  const { hasPermission } = useSession();
  const [providers, setProviders] = useState<string[]>([]);
  const [current, setCurrent] = useState<SmsRow | null>(null);
  const [form, setForm] = useState<SmsRow | null | undefined>(undefined);
  const [test, setTest] = useState<SmsRow | null>(null);
  const [nonce, setNonce] = useState(0);
  // CrudPage 只在 toolbarExtra 的上下文里暴露 reload，用 ref 接住给测试发送后刷新列表
  const listReload = useRef<(() => void) | null>(null);

  useEffect(() => {
    void get<string[]>('/api/v1/sms-configs/providers')
      .then((list) => setProviders(list ?? []))
      .catch(() => setProviders([]));
  }, []);

  useEffect(() => {
    let alive = true;
    get<SmsRow | null>('/api/v1/sms-configs/default')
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

  const canWrite = hasPermission('sms:write');
  const providerOptions = providers.map((code) => ({ label: labelOf(code), value: code }));

  const fields: FormField[] = [
    {
      name: 'provider',
      label: '服务商',
      type: 'select',
      options: providerOptions,
      required: true,
      initialValue: 'ALIYUN',
      tooltip: 'MOCK 只写发送日志不真实出网，适合联调环境',
    },
    {
      name: 'signName',
      label: '短信签名',
      placeholder: '如：某某科技',
      tooltip: '需在服务商侧报备通过；不带方括号，发送时由服务商自动拼装',
    },
    {
      name: 'accessKey',
      label: 'AccessKey / SecretId',
      type: 'password',
      placeholder: '留空表示不修改',
      tooltip: '阿里云 AccessKeyId、腾讯云 SecretId、华为云 AK。后端只回传 ****** 占位符，留空即保持原值不变',
    },
    {
      name: 'accessSecret',
      label: 'AccessSecret / SecretKey',
      type: 'password',
      placeholder: '留空表示不修改',
      tooltip: '阿里云 AccessKeySecret、腾讯云 SecretKey、华为云 SK。留空即保持原值不变',
    },
    {
      name: 'endpoint',
      label: '接入地址',
      placeholder: 'dysmsapi.aliyuncs.com',
      tooltip: '留空用服务商默认地址；CUSTOM 通道填自己的 HTTP 网关地址',
    },
    { name: 'region', label: '区域', placeholder: 'cn-hangzhou / ap-guangzhou / cn-north-4' },
    {
      name: 'extra',
      label: '扩展参数',
      type: 'json',
      jsonShape: 'object',
      span: 24,
      rows: 4,
      placeholder: '{"smsSdkAppId":"1400000000"}',
      tooltip: '服务商特有参数。腾讯云必填 smsSdkAppId；华为云必填 from（通道号码，如 csms12345678），可选 region（默认 cn-north-4）、statusCallback、extend；自定义网关可配 bodyTemplate/headers/contentType/accessKeyHeader/signature{enabled,algorithm,encoding,header,payload,timestampHeader,nonceHeader}/response{codeField,successCode,messageField,idField}，占位符 ${mobile} ${content} ${signName} ${templateId} ${code} ${templateParams} ${accessKey} ${timestamp} ${nonce} ${body} ${param.变量名}（不提供 ${accessSecret}，避免密钥被网关回显进发送日志）。headers 的值与键名含 token / secret / password / credential / apikey / authorization 的项是静态凭据，读接口一律返回 ******；原样提交即表示不修改，要换值就直接覆盖成新的明文',
    },
    { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, initialValue: 'ACTIVE' },
    {
      name: 'isDefault',
      label: '设为默认通道',
      type: 'switch',
      intFlag: true,
      initialValue: false,
      tooltip: '开启后本通道成为租户默认，其他通道的默认标记会被自动清除；后端不支持把已生效的默认通道改回非默认，要切换默认请把另一条设为默认',
    },
  ];

  const config: CrudConfig<SmsRow> = {
    title: '短信通道',
    description: current
      ? `当前生效通道：${labelOf(current.provider)}${current.signName ? ` · 签名 ${current.signName}` : ''}`
      : '尚未配置默认短信通道，MFA 验证码与口令重置短信会因找不到通道而发送失败',
    api: '/api/v1/sms-configs',
    permission: { delete: 'sms:delete' },
    searchable: false,
    columns: [
      { title: '服务商', dataIndex: 'provider', width: 180, render: (value) => labelOf(value == null ? null : String(value)) },
      { title: '短信签名', dataIndex: 'signName', width: 150 },
      { title: '区域', dataIndex: 'region', width: 130 },
      { title: '接入地址', dataIndex: 'endpoint', width: 230, mono: true },
      {
        title: '密钥',
        dataIndex: 'accessKey',
        width: 100,
        render: (value, record) => {
          const configured = Boolean(value) || Boolean(record.accessSecret);
          return <StatusTag value={configured ? 'CONFIGURED' : 'MISSING'} map={SECRET_STATE} />;
        },
      },
      {
        title: '默认',
        dataIndex: 'isDefault',
        width: 70,
        render: (value) => (Number(value) === 1 ? '是' : <Hint>否</Hint>),
      },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    detailExtra: (record) => [
      { label: '配置 ID', value: record.id },
      {
        label: '扩展参数',
        value: (
          <>
            <JsonBlock value={record.extra ?? {}} maxHeight={180} />
            <Hint>
              headers 的值与键名含 token / secret / password / credential / apikey / authorization 的项是静态凭据，
              一律显示为 ******；编辑时原样提交即表示不修改。
            </Hint>
          </>
        ),
      },
      { label: '密钥状态', value: <StatusTag value={record.accessSecret ? 'CONFIGURED' : 'MISSING'} map={SECRET_STATE} /> },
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
      { key: 'edit', label: '编辑', permission: 'sms:write', run: (record) => setForm(record) },
      { key: 'test', label: '测试', permission: 'sms:write', run: (record) => setTest(record) },
      {
        key: 'default',
        label: '设为默认',
        permission: 'sms:write',
        visible: (record) => Number(record.isDefault) !== 1,
        confirm: {
          title: '把该通道设为租户默认？',
          description: '其他通道的默认标记会被清除，之后所有验证码与通知短信都从这里发出。',
        },
        run: async (record) => {
          await post('/api/v1/sms-configs', defaultBody(record));
          toastSuccess('已设为默认通道');
          setNonce((value) => value + 1);
        },
      },
    ],
  };

  return (
    <>
      <CrudPage<SmsRow> {...config} />

      <UpsertModal
        open={form !== undefined}
        api="/api/v1/sms-configs"
        title={form == null ? '新增短信通道' : '编辑短信通道'}
        width={820}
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
        title={`测试短信通道 · ${labelOf(test?.provider)}`}
        description="向填写的手机号真实发送一条测试短信，用于验证密钥、签名与区域是否可用，会产生短信费用。"
        api={`/api/v1/sms-configs/${test?.id ?? ''}/test`}
        okText="发送测试短信"
        fields={TEST_FIELDS}
        confirm={{ title: '确认发送测试短信？', description: '这会通过该通道向填写的手机号真实发出一条短信。' }}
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

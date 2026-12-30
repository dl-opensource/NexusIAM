import { useEffect, useLayoutEffect, useState, type ReactNode } from 'react';
import { Button, Col, Drawer, Form, Input, Modal, Row, Select, Space, type TableColumnsType } from 'antd';
import { get, post } from '@/api/client';
import { CrudPage, type CrudConfig } from '@/components/CrudPage';
import { DataTable } from '@/components/DataTable';
import { ConfirmAction, Hint, JsonBlock, KeyValue, SectionPanel, StatusTag, TagList } from '@/components/ui';
import { RunModal, UpsertModal, type FormField } from '@/pages/notify/channelConfig';
import { toastError, toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';

interface WebhookRow {
  id: number;
  name?: string;
  description?: string;
  url?: string;
  httpMethod?: string;
  /** 逗号分隔的事件类型，或 * */
  events?: string;
  contentType?: string;
  /** 后端 VO 返回的是 ****** 占位符，不是密文，任何情况下都不要回传 */
  secret?: string | null;
  signatureAlgorithm?: string;
  signatureHeader?: string;
  headers?: Record<string, unknown> | null;
  includeDetail?: number;
  filterExpression?: string;
  retryMax?: number;
  retryBackoffSeconds?: number;
  timeoutMs?: number;
  rateLimitPerMinute?: number;
  ipAllowList?: string;
  enabled?: number;
  autoDisabled?: number;
  failureCount?: number;
  lastDeliveryAt?: string;
  lastDeliveryStatus?: string;
  updatedAt?: string;
}

interface DeliveryRow {
  id: number;
  webhookId?: number;
  eventId?: string;
  eventType?: string;
  deliveryNo?: number;
  requestPayload?: string;
  requestHeaders?: string;
  responseStatus?: number;
  responseBody?: string;
  signature?: string;
  status?: string;
  errorMessage?: string;
  durationMs?: number;
  nextRetryAt?: string;
  createdAt?: string;
}

const ALGORITHM_OPTIONS = [
  { label: 'HMAC-SHA256', value: 'SHA256' },
  { label: 'HMAC-SM3（国密）', value: 'SM3' },
];

const METHOD_OPTIONS = [
  { label: 'POST', value: 'POST' },
  { label: 'PUT', value: 'PUT' },
];

const ENABLED_FILTER = [
  { label: '已启用', value: 'true' },
  { label: '已停用', value: 'false' },
];

const AUTO_DISABLED_STATE: Record<string, { text: string; color?: string }> = {
  AUTO_DISABLED: { text: '自动停用', color: 'warning' },
};

const VERIFY_STATE: Record<string, { text: string; color?: string }> = {
  MATCHED: { text: '签名匹配', color: 'success' },
  MISMATCH: { text: '签名不匹配', color: 'error' },
};

/**
 * 投递台账的四态。FAILED 与 DEAD 须明确区分：前者自动重试，后者需人工介入。
 * 两者都标红会让「明早会好」和「永远不会好」看起来一样，而排查「下游说没收到」
 * 须先判断该记录是否仍在队列中。
 */
const DELIVERY_STATE: Record<string, { text: string; color?: string }> = {
  SUCCESS: { text: '成功', color: 'success' },
  FAILED: { text: '失败待重试', color: 'warning' },
  DEAD: { text: '已放弃', color: 'error' },
  SKIPPED: { text: '已跳过', color: 'default' },
};

const TEST_FIELDS: FormField[] = [
  {
    name: 'data',
    label: '测试事件 data',
    type: 'json',
    jsonShape: 'object',
    span: 24,
    rows: 5,
    placeholder: '{"message":"自定义测试内容"}',
    tooltip: '留空则发送默认的 webhook.test 事件；请求体仍会带上 eventId / eventType / tenantId / occurredAt',
  },
];

function timeText(value: unknown): string {
  return value == null || value === '' ? '-' : formatTime(String(value));
}

function renderDelivery(value: unknown): ReactNode {
  const delivery = value != null && typeof value === 'object' ? (value as Record<string, unknown>) : null;
  const text = (key: string): string | null => {
    const raw = delivery?.[key];
    return raw == null || raw === '' ? null : String(raw);
  };
  return (
    <>
      <KeyValue
        columns={2}
        items={[
          { label: '投递结果', value: <StatusTag value={text('status')} map={DELIVERY_STATE} /> },
          { label: 'HTTP 状态', value: text('responseStatus') },
          { label: '耗时', value: delivery?.durationMs == null ? null : `${String(delivery.durationMs)} ms` },
          { label: '事件 ID', value: text('eventId') },
          { label: '下次重试', value: text('nextRetryAt') },
          { label: '错误信息', value: text('errorMessage') },
          { label: '签名', value: text('signature') },
        ]}
      />
      <div style={{ marginTop: 12 }}>
        <Hint>对端响应内容</Hint>
        <div style={{ marginTop: 6 }}>
          <JsonBlock value={delivery?.responseBody ?? ''} maxHeight={240} />
        </div>
      </div>
    </>
  );
}

/**
 * 投递记录 + 签名验证工具。
 *
 * 验签工具放在这里而不是页面上，是因为对接方自查时需要的那四个原文
 * （eventId、timestamp、body、signature）均存在于投递记录中，自动填入优于手工录入。
 * 时间戳从 requestHeaders 的 X-NexusIAM-Timestamp 取，签名原文是 eventId.timestamp.body。
 */
function WebhookDeliveriesDrawer({
  webhook,
  canWrite,
  onClose,
}: {
  webhook: WebhookRow | null;
  canWrite: boolean;
  onClose: () => void;
}) {
  const webhookId = webhook?.id ?? null;
  const [rows, setRows] = useState<DeliveryRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [nonce, setNonce] = useState(0);
  const [form] = Form.useForm<Record<string, unknown>>();
  const [verifying, setVerifying] = useState(false);
  const [matched, setMatched] = useState<boolean | null>(null);

  /**
   * 抽屉打开时把验签工具清空。
   *
   * <p>FormStore 由 Form.useForm() 持有、活在本组件里，而本组件在页面中常驻（不传 key），
   * Drawer 的 destroyOnHidden 只销毁 {@code <Form>} 而不销毁 store。这里的字段没有
   * initialValues，全靠「填入验签」按钮 setFieldsValue 推入，而 setFieldsValue 是合并语义：
   * 换一个订阅再打开，上一份投递的 eventId / 时间戳 / 请求体 / 签名会原样留着，
   * 配上本次的 webhookId 提交，得到的是一句误导性的「签名不匹配」。</p>
   *
   * <p>用 useLayoutEffect 而非 useEffect：后者在绘制后才跑，会闪一帧上一次的原文。
   * matched 是属于被清除原文的校验结论，必须一并清除，否则空表单旁仍显示上次的判定。
   * canWrite 为 false 时验签区根本不渲染，跳过以免 useForm 报「未连接任何 Form 元素」。</p>
   */
  useLayoutEffect(() => {
    if (webhook && canWrite) {
      form.resetFields();
      setMatched(null);
    }
  }, [webhook, canWrite, form]);

  useEffect(() => {
    if (webhookId == null) {
      setRows([]);
      return;
    }
    let alive = true;
    setLoading(true);
    get<DeliveryRow[]>(`/api/v1/webhooks/${webhookId}/deliveries`, { limit: 50 })
      .then((list) => {
        if (alive) {
          setRows(list ?? []);
        }
      })
      .catch(() => {
        if (alive) {
          setRows([]);
        }
      })
      .finally(() => {
        if (alive) {
          setLoading(false);
        }
      });
    return () => {
      alive = false;
    };
  }, [webhookId, nonce]);

  const prefill = (record: DeliveryRow) => {
    let timestamp = '';
    try {
      const headers = record.requestHeaders
        ? (JSON.parse(record.requestHeaders) as Record<string, unknown>)
        : {};
      const raw = headers['X-NexusIAM-Timestamp'];
      timestamp = raw == null ? '' : String(raw);
    } catch {
      // 历史数据的请求头不是合法 JSON 时留空，让对接方自己填
      timestamp = '';
    }
    form.setFieldsValue({
      eventId: record.eventId ?? '',
      timestamp,
      body: record.requestPayload ?? '',
      signature: record.signature ?? '',
      algorithm: webhook?.signatureAlgorithm ?? undefined,
    });
    setMatched(null);
  };

  const verify = async () => {
    if (webhookId == null) {
      return;
    }
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setVerifying(true);
    try {
      // 留空即传 null，后端会退回该订阅自己配置的算法
      const algorithm = typeof values.algorithm === 'string' && values.algorithm !== '' ? values.algorithm : null;
      const ok = await post<boolean>(
        '/api/v1/webhooks/verify-signature',
        {
          webhookId,
          eventId: values.eventId,
          timestamp: values.timestamp,
          body: values.body,
          signature: values.signature,
          algorithm,
        },
        { silent: true },
      );
      setMatched(ok === true);
    } catch (error) {
      setMatched(null);
      toastError(error instanceof Error ? error.message : '校验请求失败');
    } finally {
      setVerifying(false);
    }
  };

  const columns: TableColumnsType<DeliveryRow> = [
    { title: '投递时间', dataIndex: 'createdAt', width: 170, render: (value) => timeText(value) },
    { title: '事件类型', dataIndex: 'eventType', width: 170, render: (value) => <span className="nx-mono">{String(value ?? '-')}</span> },
    { title: '第几次', dataIndex: 'deliveryNo', width: 80 },
    { title: 'HTTP', dataIndex: 'responseStatus', width: 80 },
    { title: '耗时', dataIndex: 'durationMs', width: 90, render: (value) => (value == null ? '-' : `${String(value)} ms`) },
    { title: '结果', dataIndex: 'status', width: 110, render: (value) => <StatusTag value={value == null ? null : String(value)} map={DELIVERY_STATE} /> },
    { title: '错误信息', dataIndex: 'errorMessage', width: 220 },
    { title: '下次重试', dataIndex: 'nextRetryAt', width: 170, render: (value) => timeText(value) },
  ];
  if (canWrite) {
    columns.push({
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 150,
      render: (_: unknown, record: DeliveryRow) => (
        <Space size={2}>
          <Button type="link" size="small" onClick={() => prefill(record)}>
            填入验签
          </Button>
          <ConfirmAction
            title="重放这次投递？"
            description="会用原始请求体重新向对端地址发一次真实请求，并生成一条新的投递记录。"
            onConfirm={async () => {
              await post(`/api/v1/webhooks/deliveries/${record.id}/replay`);
              toastSuccess('已重放');
              setNonce((value) => value + 1);
            }}
          >
            重放
          </ConfirmAction>
        </Space>
      ),
    });
  }

  return (
    <Drawer
      title={webhook ? `投递记录 · ${webhook.name ?? webhook.id}` : '投递记录'}
      size={1000}
      open={webhook !== null}
      onClose={onClose}
      destroyOnHidden
    >
      <SectionPanel
        title="投递记录"
        description="最近 50 次投递；失败会按 retryMax 与退避秒数自动重试，超出后订阅会被自动停用"
        extra={
          <Button size="small" onClick={() => setNonce((value) => value + 1)}>
            刷新
          </Button>
        }
      >
        <DataTable<DeliveryRow>
          source={{ records: rows, loading, pagination: false }}
          columns={columns}
          expandable={{
            expandedRowRender: (record) => (
              <KeyValue
                columns={1}
                items={[
                  { label: '事件 ID', value: record.eventId },
                  { label: '签名', value: record.signature },
                  { label: '请求头', value: <JsonBlock value={record.requestHeaders ?? ''} maxHeight={160} /> },
                  { label: '请求体', value: <JsonBlock value={record.requestPayload ?? ''} maxHeight={260} /> },
                  { label: '响应内容', value: <JsonBlock value={record.responseBody ?? ''} maxHeight={200} /> },
                ]}
              />
            ),
          }}
        />
      </SectionPanel>

      {canWrite ? (
        <SectionPanel
          title="签名验证工具"
          description="给接收方自查用：签名原文为 eventId.timestamp.body，密钥取自该订阅当前生效的签名密钥"
          extra={
            <Button type="primary" size="small" loading={verifying} onClick={() => void verify()}>
              校验签名
            </Button>
          }
        >
          <Form form={form} layout="vertical">
            <Row gutter={16}>
              <Col span={12}>
                <Form.Item name="eventId" label="事件 ID" rules={[{ required: true, message: '请填写事件 ID' }]}>
                  <Input allowClear className="nx-mono" />
                </Form.Item>
              </Col>
              <Col span={12}>
                <Form.Item name="timestamp" label="时间戳" rules={[{ required: true, message: '请填写时间戳' }]}>
                  <Input allowClear className="nx-mono" placeholder="X-NexusIAM-Timestamp 头部的值" />
                </Form.Item>
              </Col>
              <Col span={24}>
                <Form.Item name="signature" label="签名值" rules={[{ required: true, message: '请填写签名值' }]}>
                  <Input allowClear className="nx-mono" placeholder="形如 sha256=<hex> 或 sm3=<hex>" />
                </Form.Item>
              </Col>
              <Col span={12}>
                <Form.Item name="algorithm" label="算法" tooltip="留空则使用该订阅配置的算法">
                  <Select allowClear options={ALGORITHM_OPTIONS} placeholder="留空使用订阅配置的算法" />
                </Form.Item>
              </Col>
              <Col span={24}>
                <Form.Item name="body" label="请求体原文" rules={[{ required: true, message: '请填写请求体原文' }]}>
                  <Input.TextArea rows={6} className="nx-mono" placeholder="必须是收到的原始字节，重新序列化会改变签名结果" />
                </Form.Item>
              </Col>
            </Row>
          </Form>
          {matched === null ? null : (
            <div>
              <StatusTag value={matched ? 'MATCHED' : 'MISMATCH'} map={VERIFY_STATE} />
              <Hint style={{ marginLeft: 8 }}>
                {matched ? '接收方可以信任这条投递' : '密钥不一致，或参与签名的原文被改动过'}
              </Hint>
            </div>
          )}
        </SectionPanel>
      ) : null}
    </Drawer>
  );
}

/**
 * Webhook 订阅：把 IAM 事件推给 SIEM、工单与 IM 系统。
 *
 * 后端只有 POST 的 upsert（body 带 id 即更新），没有 PUT，所以 CrudPage 不配 fields 与
 * permission.write，新增与编辑都由本页的 UpsertModal 承担。
 */
export default function WebhooksPage() {
  const { hasPermission } = useSession();
  const [events, setEvents] = useState<string[]>([]);
  const [form, setForm] = useState<WebhookRow | null | undefined>(undefined);
  const [test, setTest] = useState<WebhookRow | null>(null);
  const [deliveries, setDeliveries] = useState<WebhookRow | null>(null);
  const [rotated, setRotated] = useState<{ name: string; secret: string } | null>(null);

  useEffect(() => {
    void get<string[]>('/api/v1/webhooks/events')
      .then((list) => setEvents(list ?? []))
      .catch(() => setEvents([]));
  }, []);

  const canWrite = hasPermission('webhook:write');
  const eventOptions = [
    { label: '*（全部事件）', value: '*' },
    ...events.map((code) => ({ label: code, value: code })),
  ];

  const fields: FormField[] = [
    { name: 'name', label: '订阅名称', required: true },
    {
      name: 'url',
      label: '回调地址',
      required: true,
      placeholder: 'https://siem.example.com/hooks/nexusiam',
      tooltip: '必须以 http:// 或 https:// 开头',
    },
    { name: 'httpMethod', label: '请求方法', type: 'select', options: METHOD_OPTIONS, initialValue: 'POST' },
    { name: 'contentType', label: 'Content-Type', initialValue: 'application/json' },
    {
      name: 'events',
      label: '订阅事件',
      type: 'multiselect',
      span: 24,
      required: true,
      options: eventOptions,
      placeholder: '可直接输入 user.* 这类前缀通配后回车',
      tooltip: '* 表示全部事件；支持 user.* 前缀通配。提交时拼成逗号分隔字符串',
    },
    {
      name: 'secret',
      label: '签名密钥',
      type: 'password',
      placeholder: '留空表示不修改',
      tooltip: '编辑时留空保持原密钥不变；新建时留空后端会自动生成，但生成的明文不会返回，需要再点一次「轮换密钥」才能拿到',
    },
    { name: 'signatureAlgorithm', label: '签名算法', type: 'select', options: ALGORITHM_OPTIONS, initialValue: 'SHA256' },
    {
      name: 'signatureHeader',
      label: '签名头部名',
      placeholder: 'X-NexusIAM-Signature',
      tooltip: '留空则使用 X-NexusIAM-Signature',
    },
    {
      name: 'headers',
      label: '附加请求头',
      type: 'json',
      jsonShape: 'object',
      span: 24,
      rows: 4,
      placeholder: '{"X-Api-Key":"..."}',
      tooltip: '每次投递都会带上的自定义头部，会覆盖同名内置头部',
    },
    { name: 'includeDetail', label: '携带事件详情', type: 'switch', intFlag: true, initialValue: true },
    {
      name: 'filterExpression',
      label: '过滤表达式',
      span: 24,
      placeholder: "data.level == 'HIGH' && tenantId == 1",
      tooltip: '命中表达式的事件才投递，留空表示不过滤',
    },
    { name: 'retryMax', label: '最大重试次数', type: 'number', tooltip: '留空使用服务端默认值' },
    { name: 'retryBackoffSeconds', label: '重试退避基数（秒）', type: 'number', initialValue: 30, tooltip: '按 2 的幂递增' },
    { name: 'timeoutMs', label: '请求超时（毫秒）', type: 'number', tooltip: '留空使用服务端默认值' },
    { name: 'rateLimitPerMinute', label: '每分钟投递上限', type: 'number', initialValue: 0, tooltip: '0 表示不限' },
    { name: 'ipAllowList', label: '目标 IP 白名单（CIDR）', span: 24, placeholder: '10.0.0.0/8,192.168.1.5', tooltip: '逗号分隔的 IP 或 CIDR：只允许回调地址解析出的 IP 落在这个范围内，留空表示不限制' },
    { name: 'enabled', label: '启用', type: 'switch', intFlag: true, initialValue: true },
    { name: 'description', label: '描述', type: 'textarea', span: 24, rows: 3 },
  ];

  const copySecret = async () => {
    const secret = rotated?.secret;
    if (!secret) {
      return;
    }
    try {
      if (!navigator.clipboard) {
        throw new Error('clipboard unavailable');
      }
      await navigator.clipboard.writeText(secret);
      toastSuccess('已复制到剪贴板');
    } catch {
      toastError('复制失败，请手动选中文本复制');
    }
  };

  const config: CrudConfig<WebhookRow> = {
    title: 'Webhook',
    description: '把 IAM 事件推送给下游的 SIEM、工单与 IM 系统，投递失败按退避策略自动重试',
    api: '/api/v1/webhooks',
    permission: { delete: 'webhook:delete' },
    columns: [
      { title: '订阅名称', dataIndex: 'name', width: 170 },
      { title: '回调地址', dataIndex: 'url', width: 260, mono: true },
      {
        title: '订阅事件',
        dataIndex: 'events',
        width: 230,
        render: (value) => (
          <TagList values={String(value ?? '').split(',').filter((part) => part !== '')} max={3} />
        ),
      },
      { title: '方法', dataIndex: 'httpMethod', width: 80 },
      {
        title: '状态',
        dataIndex: 'enabled',
        width: 90,
        render: (value) => <StatusTag value={Number(value) === 1 ? 'ENABLED' : 'DISABLED'} />,
      },
      {
        title: '自动停用',
        dataIndex: 'autoDisabled',
        width: 100,
        render: (value) =>
          Number(value) === 1 ? <StatusTag value="AUTO_DISABLED" map={AUTO_DISABLED_STATE} /> : <Hint>否</Hint>,
      },
      { title: '连续失败', dataIndex: 'failureCount', width: 90 },
      { title: '最近投递', dataIndex: 'lastDeliveryStatus', width: 100, render: (value) => <StatusTag value={value == null ? null : String(value)} /> },
      { title: '投递时间', dataIndex: 'lastDeliveryAt', width: 170, time: true },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [{ name: 'enabled', label: '启用状态', type: 'select', options: ENABLED_FILTER, width: 140 }],
    detailExtra: (record) => [
      { label: '订阅 ID', value: record.id },
      { label: '签名算法 / 头部', value: `${record.signatureAlgorithm ?? '-'} · ${record.signatureHeader ?? 'X-NexusIAM-Signature'}` },
      { label: '签名密钥', value: record.secret ? '已配置（密文保存，明文只在轮换时返回一次）' : '未配置' },
      { label: '附加请求头', value: <JsonBlock value={record.headers ?? {}} maxHeight={160} /> },
      { label: '过滤表达式', value: record.filterExpression },
      { label: '重试策略', value: `最多 ${record.retryMax ?? '-'} 次，退避基数 ${record.retryBackoffSeconds ?? '-'} 秒，超时 ${record.timeoutMs ?? '-'} ms` },
      { label: '目标 IP 白名单', value: record.ipAllowList },
    ],
    toolbarExtra: () =>
      canWrite ? (
        <Button type="primary" onClick={() => setForm(null)}>
          新增订阅
        </Button>
      ) : null,
    actions: [
      { key: 'edit', label: '编辑', permission: 'webhook:write', run: (record) => setForm(record) },
      {
        key: 'disable',
        label: '停用',
        permission: 'webhook:write',
        visible: (record) => Number(record.enabled) === 1,
        confirm: { title: '停用该订阅？', description: '停用后不再投递任何事件，历史投递记录保留。' },
        run: async (record) => {
          await post(`/api/v1/webhooks/${record.id}/toggle?enabled=false`);
          toastSuccess('已停用');
        },
      },
      {
        key: 'enable',
        label: '启用',
        permission: 'webhook:write',
        visible: (record) => Number(record.enabled) !== 1,
        confirm: { title: '启用该订阅？', description: '启用会清零失败计数与自动停用标记，并立即恢复投递。' },
        run: async (record) => {
          await post(`/api/v1/webhooks/${record.id}/toggle?enabled=true`);
          toastSuccess('已启用');
        },
      },
      {
        key: 'rotate-secret',
        label: '轮换密钥',
        permission: 'webhook:write',
        danger: true,
        confirm: {
          title: '轮换该订阅的签名密钥？',
          description: '旧密钥立即失效，新密钥明文只在本次返回一次；接收方未同步更新就会开始验签失败。',
        },
        run: async (record) => {
          const secret = await post<string>(`/api/v1/webhooks/${record.id}/rotate-secret`);
          setRotated({ name: record.name ?? String(record.id), secret: secret ?? '' });
        },
      },
      { key: 'test', label: '测试投递', permission: 'webhook:write', run: (record) => setTest(record) },
      { key: 'deliveries', label: '投递记录', permission: 'webhook:read', run: (record) => setDeliveries(record) },
    ],
  };

  return (
    <>
      <CrudPage<WebhookRow> {...config} />

      <UpsertModal
        open={form !== undefined}
        api="/api/v1/webhooks"
        title={form == null ? '新增订阅' : '编辑订阅'}
        width={900}
        fields={fields}
        record={form}
        onClose={() => setForm(undefined)}
        onSaved={() => setForm(undefined)}
      />

      <RunModal
        key={test?.id}
        open={test !== null}
        title={`测试投递 · ${test?.name ?? ''}`}
        description={`会向 ${test?.url ?? ''} 真实发送一次 webhook.test 事件，投递结果会记入投递记录。`}
        api={`/api/v1/webhooks/${test?.id ?? ''}/test`}
        okText="发送测试事件"
        fields={TEST_FIELDS}
        confirm={{ title: '确认发送测试事件？', description: '这会向订阅的回调地址真实发出一次 HTTP 请求。' }}
        renderResult={renderDelivery}
        onClose={() => setTest(null)}
      />

      <WebhookDeliveriesDrawer
        webhook={deliveries}
        canWrite={canWrite}
        onClose={() => setDeliveries(null)}
      />

      <Modal
        title={`新的签名密钥 · ${rotated?.name ?? ''}`}
        open={rotated !== null}
        onCancel={() => setRotated(null)}
        width={640}
        mask={{ closable: false }}
        // Esc 也是关闭，而且比点遮罩更容易误触：旧密钥已即时失效，误关一次就得再轮换一遍
        keyboard={false}
        destroyOnHidden
        footer={
          <Space>
            <Button onClick={() => void copySecret()}>复制</Button>
            <Button type="primary" onClick={() => setRotated(null)}>
              我已保存，关闭
            </Button>
          </Space>
        }
      >
        <Hint>
          明文只返回这一次，关闭后不再显示，请立即保存到接收方配置里。旧密钥已即时失效，未更新签名的接收方会开始验签失败。
        </Hint>
        <div style={{ marginTop: 10 }}>
          <JsonBlock value={rotated?.secret ?? ''} maxHeight={120} />
        </div>
      </Modal>
    </>
  );
}

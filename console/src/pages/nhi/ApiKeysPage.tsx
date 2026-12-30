import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import {
  Button,
  Col,
  DatePicker,
  Drawer,
  Form,
  Input,
  InputNumber,
  Modal,
  Row,
  Select,
  Space,
  type TableColumnsType,
} from 'antd';
import dayjs, { type Dayjs } from 'dayjs';
import { emptyPage, get, post, reasonOf, type PageResult } from '@/api/client';
import { CrudPage, type CrudConfig } from '@/components/CrudPage';
import { DataTable } from '@/components/DataTable';
import { SubjectIdField, useWatchedString } from '@/components/SubjectIdField';
import { Hint, KeyValue, MetricGrid, SectionPanel, StatusTag, TagList, Toolbar } from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastError, toastSuccess } from '@/store/feedback';
import { formatDay, formatTime } from '@/utils/format';

const API = '/api/v1/api-keys';

interface ApiKeyRow {
  id: number;
  keyId?: string;
  name?: string;
  description?: string;
  ownerType?: string;
  ownerId?: number;
  ownerName?: string;
  secretPrefix?: string;
  algorithm?: string;
  scopes?: string[];
  permissionCodes?: string[];
  roleIds?: number[];
  ipAllowList?: string[];
  rateLimitPerMinute?: number;
  currentMinuteCalls?: number;
  rotateAfterDays?: number;
  lastRotatedAt?: string;
  rotateDueAt?: string;
  rotateOverdue?: boolean;
  rotationGraceUntil?: string;
  inGracePeriod?: boolean;
  expiresAt?: string;
  expired?: boolean;
  revokedAt?: string;
  revokeReason?: string;
  lastUsedAt?: string;
  lastUsedIp?: string;
  useCount?: number;
  status?: string;
  usable?: boolean;
  createdBy?: string;
  createdAt?: string;
  updatedAt?: string;
}

interface ApiKeyIssued {
  id?: number;
  keyId?: string;
  name?: string;
  apiKey?: string;
  secretPrefix?: string;
  algorithm?: string;
  ownerType?: string;
  ownerId?: number;
  scopes?: string[];
  permissionCodes?: string[];
  rateLimitPerMinute?: number;
  issuedAt?: string;
  expiresAt?: string;
  rotationGraceUntil?: string;
  rotated?: boolean;
}

interface UsageStat {
  bucket?: string;
  method?: string;
  totalCalls?: number;
  allowedCalls?: number;
  deniedCalls?: number;
  rateLimitedCalls?: number;
  avgDurationMs?: number;
  maxDurationMs?: number;
  firstUsedAt?: string;
  lastUsedAt?: string;
}

interface UsageReport {
  apiKeyId?: number;
  keyId?: string;
  name?: string;
  from?: string;
  to?: string;
  useCount?: number;
  overview?: UsageStat;
  daily?: UsageStat[];
  topPaths?: UsageStat[];
}

interface UsageRow {
  id: number;
  keyId?: string;
  method?: string;
  path?: string;
  statusCode?: number;
  ip?: string;
  userAgent?: string;
  durationMs?: number;
  result?: string;
  createdAt?: string;
}

interface RoleOption {
  id: number;
  code?: string;
  name?: string;
}

interface SecretView {
  title: string;
  note: string;
  entries: { label: string; secret: string; meta: { label: string; value?: string | number | null }[] }[];
}

/** 需要补充输入的动作：轮换要宽限天数，吊销要原因（后端 @NotBlank）。 */
interface KeyAction {
  record: ApiKeyRow;
  kind: 'rotate' | 'revoke';
}

type FormValues = Record<string, unknown>;

const OWNER_TYPE_OPTIONS = [
  { label: 'USER（用户）', value: 'USER' },
  { label: 'SERVICE_ACCOUNT（服务账号）', value: 'SERVICE_ACCOUNT' },
  { label: 'AGENT（Agent 身份）', value: 'AGENT' },
];

const OWNER_TYPE_TEXT: Record<string, string> = {
  USER: '用户',
  SERVICE_ACCOUNT: '服务账号',
  AGENT: 'Agent',
};

const STATUS_OPTIONS = [
  { label: '生效中', value: 'ACTIVE' },
  { label: '已过期', value: 'EXPIRED' },
  { label: '已吊销', value: 'REVOKED' },
  { label: '已停用', value: 'DISABLED' },
];

const ALGORITHM_OPTIONS = [
  { label: 'SHA256', value: 'SHA256' },
  { label: 'SHA512', value: 'SHA512' },
  { label: 'SM3（国密）', value: 'SM3' },
];

const RESULT_MAP: Record<string, { text: string; color?: string }> = {
  ALLOW: { text: '放行', color: 'success' },
  DENY: { text: '拒绝', color: 'error' },
  RATE_LIMITED: { text: '被限流', color: 'warning' },
};

function emptyToNull(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  return value.trim() === '' ? null : value;
}

function toLines(value: unknown): string[] {
  return String(value ?? '')
    .split('\n')
    .map((item) => item.trim())
    .filter((item) => item !== '');
}

function toIso(value: unknown): string | null {
  return dayjs.isDayjs(value) && value.isValid() ? value.format('YYYY-MM-DDTHH:mm:ss') : null;
}

function millis(value?: number | null): string {
  return value == null ? '-' : `${Math.round(value)} ms`;
}

async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text);
    toastSuccess('已复制到剪贴板');
  } catch {
    toastError('复制失败，请手动选中明文复制');
  }
}

function issuedView(issued: ApiKeyIssued): SecretView | null {
  if (!issued.apiKey) {
    return null;
  }
  return {
    title: issued.rotated ? '轮换后的 API Key（只显示一次）' : '新签发的 API Key（只显示一次）',
    note: '库里只保存摘要与非机密前缀，明文离开本次响应后永久不可复原 —— 丢失只能重新签发或轮换。请立即写入调用方的机密保管系统。',
    entries: [
      {
        label: `${issued.name ?? ''} · ${issued.keyId ?? ''}`,
        secret: issued.apiKey,
        meta: [
          { label: '公开标识 key_id', value: issued.keyId },
          { label: '机密前缀', value: issued.secretPrefix },
          { label: '摘要算法', value: issued.algorithm },
          { label: '属主', value: `${OWNER_TYPE_TEXT[issued.ownerType ?? ''] ?? issued.ownerType ?? '-'} #${issued.ownerId ?? '-'}` },
          { label: '签发时间', value: issued.issuedAt ? formatTime(issued.issuedAt) : null },
          { label: '过期时间', value: issued.expiresAt ? formatTime(issued.expiresAt) : '永不过期' },
          {
            label: '旧 Key 宽限期至',
            value: issued.rotationGraceUntil ? formatTime(issued.rotationGraceUntil) : '无宽限期（立即切换）',
          },
          { label: '每分钟上限', value: issued.rateLimitPerMinute },
        ],
      },
    ],
  };
}

/**
 * API 密钥：机器凭据的签发、轮换、吊销与用量审计。
 *
 * <p>后端没有 PUT —— 密钥的作用域、属主与限流在签发那一刻就定死了，要改只能轮换机密段或重新签发，
 * 因此这里不提供"编辑"，只留只读列表 + 行操作。</p>
 */
export default function ApiKeysPage() {
  const reloadRef = useRef<() => void>(() => {});
  const [roleOptions, setRoleOptions] = useState<RoleOption[]>([]);
  const [creating, setCreating] = useState(false);
  const [action, setAction] = useState<KeyAction | null>(null);
  const [usage, setUsage] = useState<ApiKeyRow | null>(null);
  const [topUsage, setTopUsage] = useState(false);
  const [secret, setSecret] = useState<SecretView | null>(null);

  useEffect(() => {
    // 角色下拉属于 role 模块，没有 role:read 的管理员这里会 403，静默降级为空选项
    get<PageResult<RoleOption>>('/api/v1/roles', { pageNum: 1, pageSize: 200 }, { silent: true })
      .then((page) => setRoleOptions(page?.records ?? []))
      .catch(() => setRoleOptions([]));
  }, []);

  const config: CrudConfig<ApiKeyRow> = {
    title: 'API 密钥',
    description:
      '用户、服务账号与 Agent 都能持有的机器凭据；明文只在签发与轮换时返回一次，之后不可复原。吊销立即失效（含轮换宽限期里的旧机密），密钥记录与用量明细保留作为审计证据；删除是逻辑删除，生效中的密钥必须先吊销才能删除。',
    api: API,
    permission: { delete: 'api-key:delete' },
    columns: [
      { title: 'Key ID', dataIndex: 'keyId', width: 210, mono: true },
      { title: '名称', dataIndex: 'name', width: 160 },
      {
        title: '属主',
        dataIndex: 'ownerType',
        width: 180,
        render: (value, record) => (
          <Space size={6}>
            <span>{OWNER_TYPE_TEXT[String(value ?? '')] ?? String(value ?? '-')}</span>
            <Hint>{record.ownerName ?? `#${record.ownerId ?? '-'}`}</Hint>
          </Space>
        ),
      },
      { title: '机密前缀', dataIndex: 'secretPrefix', width: 160, mono: true },
      { title: 'Scope', dataIndex: 'scopes', width: 180, render: (value) => <TagList values={value as string[] | undefined} max={3} /> },
      {
        title: '直接授权',
        dataIndex: 'permissionCodes',
        width: 180,
        render: (value) =>
          (value as string[] | undefined)?.length
            ? <TagList values={value as string[]} max={2} />
            : <span className="nx-faint">继承属主</span>,
      },
      { title: '限流/分钟', dataIndex: 'rateLimitPerMinute', width: 100 },
      {
        title: '下次轮换截止',
        dataIndex: 'rotateDueAt',
        width: 190,
        render: (value, record) => (
          <Space size={6}>
            <span style={{ whiteSpace: 'nowrap' }}>{value ? formatTime(String(value)) : '-'}</span>
            {record.rotateOverdue ? (
              <StatusTag value="OVERDUE" map={{ OVERDUE: { text: '已逾期', color: 'error' } }} />
            ) : record.inGracePeriod ? (
              <StatusTag value="GRACE" map={{ GRACE: { text: '宽限期中', color: 'warning' } }} />
            ) : null}
          </Space>
        ),
      },
      { title: '过期时间', dataIndex: 'expiresAt', width: 170, time: true },
      { title: '最近使用', dataIndex: 'lastUsedAt', width: 170, time: true },
      { title: '累计调用', dataIndex: 'useCount', width: 100 },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
    ],
    filters: [
      { name: 'ownerType', label: '属主类型', type: 'select', options: OWNER_TYPE_OPTIONS, width: 170 },
      { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, width: 130 },
      { name: 'keyId', label: 'Key ID', width: 200 },
      { name: 'secretPrefix', label: '机密前缀', width: 160 },
      { name: 'scope', label: 'Scope', width: 140 },
    ],
    toolbarExtra: (context) => {
      // CrudPage 自己持有表格，页面内的弹窗提交后需要借它刷新列表
      reloadRef.current = context.reload;
      return (
        <>
          <Button onClick={() => setTopUsage(true)}>调用量 Top</Button>
          {context.hasPermission('api-key:write') ? (
            <Button type="primary" onClick={() => setCreating(true)}>
              签发密钥
            </Button>
          ) : null}
        </>
      );
    },
    actions: [
      {
        key: 'usage',
        label: '用量',
        run: (record) => setUsage(record),
      },
      {
        key: 'rotate',
        label: '轮换',
        permission: 'api-key:rotate',
        visible: (record) => record.status !== 'REVOKED',
        run: (record) => setAction({ record, kind: 'rotate' }),
      },
      {
        key: 'revoke',
        label: '吊销',
        permission: 'api-key:write',
        danger: true,
        visible: (record) => record.status !== 'REVOKED',
        run: (record) => setAction({ record, kind: 'revoke' }),
      },
    ],
    detailExtra: (record) => [
      { label: '主键 ID', value: record.id },
      { label: '可用于认证', value: record.usable ? '是' : '否' },
      { label: '描述', value: record.description },
      { label: '摘要算法', value: record.algorithm },
      { label: '绑定角色 ID', value: <TagList values={(record.roleIds ?? []).map(String)} max={6} /> },
      { label: 'IP 白名单', value: <TagList values={record.ipAllowList} max={6} /> },
      { label: '当前这一分钟已用', value: record.currentMinuteCalls },
      { label: '强制轮换周期（天）', value: record.rotateAfterDays },
      { label: '上次轮换', value: record.lastRotatedAt ? formatTime(record.lastRotatedAt) : null },
      { label: '宽限期至', value: record.rotationGraceUntil ? formatTime(record.rotationGraceUntil) : null },
      { label: '吊销时间', value: record.revokedAt ? formatTime(record.revokedAt) : null },
      { label: '吊销原因', value: record.revokeReason },
      { label: '最近使用来源 IP', value: record.lastUsedIp },
      { label: '属主 ID', value: record.ownerId },
      { label: '创建人', value: record.createdBy },
      { label: '创建时间', value: record.createdAt ? formatTime(record.createdAt) : null },
      { label: '更新时间', value: record.updatedAt ? formatTime(record.updatedAt) : null },
    ],
  };

  return (
    <>
      <CrudPage<ApiKeyRow> {...config} />
      <IssueKeyModal
        open={creating}
        roleOptions={roleOptions}
        onCancel={() => setCreating(false)}
        onIssued={(view) => {
          setCreating(false);
          reloadRef.current();
          if (view) {
            setSecret(view);
          }
        }}
      />
      <KeyActionModal
        action={action}
        onCancel={() => setAction(null)}
        onDone={(view) => {
          setAction(null);
          reloadRef.current();
          if (view) {
            setSecret(view);
          }
        }}
      />
      <UsageDrawer apiKey={usage} onClose={() => setUsage(null)} />
      <TopUsageDrawer open={topUsage} onClose={() => setTopUsage(false)} onOpenKey={setUsage} />
      <SecretModal view={secret} onClose={() => setSecret(null)} />
    </>
  );
}

function SecretModal({ view, onClose }: { view: SecretView | null; onClose: () => void }) {
  return (
    <Modal
      title={view?.title ?? 'API Key'}
      open={view !== null}
      onCancel={onClose}
      destroyOnHidden
      mask={{ closable: false }}
      // Esc 也是关闭，而且比点遮罩更容易误触：明文关掉就取不回来，只能重新轮换
      keyboard={false}
      width={700}
      footer={[
        <Button key="close" type="primary" onClick={onClose}>
          我已保存，关闭
        </Button>,
      ]}
    >
      {view ? (
        <>
          <div style={{ marginBottom: 14 }}>
            <Hint>{view.note}</Hint>
          </div>
          {view.entries.map((entry) => (
            <div key={entry.label} style={{ marginBottom: 16 }}>
              <Space size={8} style={{ marginBottom: 6 }}>
                <span style={{ fontSize: 13, fontWeight: 600 }}>{entry.label}</span>
                <Button size="small" onClick={() => void copyText(entry.secret)}>
                  复制
                </Button>
              </Space>
              <pre
                className="nx-mono"
                style={{
                  margin: 0,
                  padding: 10,
                  background: 'var(--nx-fill)',
                  border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
                  borderRadius: 'var(--nx-radius, 0px)',
                  fontSize: 13,
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-all',
                }}
              >
                {entry.secret}
              </pre>
              <div style={{ marginTop: 8 }}>
                <KeyValue items={entry.meta} columns={2} />
              </div>
            </div>
          ))}
        </>
      ) : null}
    </Modal>
  );
}

function IssueKeyModal({
  open,
  roleOptions,
  onCancel,
  onIssued,
}: {
  open: boolean;
  roleOptions: RoleOption[];
  onCancel: () => void;
  onIssued: (view: SecretView | null) => void;
}) {
  const [form] = Form.useForm<FormValues>();
  const [saving, setSaving] = useState(false);

  /**
   * 打开弹窗时把表单 store 重置为本次的 initialValues。
   *
   * <p>FormStore 由 Form.useForm() 持有、存在于本组件中，Modal 的 destroyOnHidden 只销毁
   * {@code <Form>} 组件而不销毁 store。重挂载时 rc-field-form 执行的是
   * {@code store = merge(initialValues, store)}，旧 store 会覆盖新 initialValues，
   * 因此「填写一半 → 取消 → 再点签发」看到的仍是上一次填写的内容，而签发应从空表单开始。
   * resetFields() 执行 {@code store = merge(initialValues)}，可将其重置，
   * 同时清除上次签发失败留下的校验红字。</p>
   *
   * <p>用 useLayoutEffect 而非 useEffect：后者在绘制后才执行，会闪现一帧旧数据。这里只写 resetFields()
   * 即可，前提是**initialValues 是固定常量**（algorithm / rateLimitPerMinute / rotateAfterDays /
   * roleIds）。实际时序：rc-dialog 重开弹窗时 animatedVisible 由 useEffect 在渲染
   * 之后才置位（DialogWrap 在此之前直接 return null），因此 {@code <Form>} 比本 effect 晚一个 commit
   * 挂载，挂载时执行的 merge(initialValues, store) 会用旧 store 覆盖新值。常量场景下两边是同一份值，
   * 不显现问题；一旦把 initialValues 改为按记录取值，「编辑 A → 关闭 → 签发」就会显示 A 的数据。
   * 该场景的正确写法是不给 {@code <Form>} 传 initialValues，改为在这里 resetFields() 之后
   * setFieldsValue(本次的值)，见 components/CrudPage.tsx。</p>
   *
   * <p>即使用户在关闭动画未结束时立即再次点开（Form 未卸载、store 不会被 destroyOnHidden 清除），
   * open 由 false 变回 true 同样会触发这里。</p>
   */
  useLayoutEffect(() => {
    if (open) {
      form.resetFields();
    }
  }, [open, form]);

  const ownerType = useWatchedString(form, 'ownerType');

  const submit = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setSaving(true);
    try {
      const issued = await post<ApiKeyIssued>(API, {
        name: values.name,
        description: emptyToNull(values.description),
        ownerType: values.ownerType,
        ownerId: values.ownerId ?? null,
        algorithm: emptyToNull(values.algorithm),
        scopes: toLines(values.scopes),
        permissionCodes: toLines(values.permissionCodes),
        roleIds: Array.isArray(values.roleIds) ? values.roleIds : [],
        ipAllowList: toLines(values.ipAllowList),
        rateLimitPerMinute: values.rateLimitPerMinute ?? null,
        rotateAfterDays: values.rotateAfterDays ?? null,
        expiresInDays: values.expiresInDays ?? null,
        expiresAt: toIso(values.expiresAt),
      });
      toastSuccess('密钥已签发');
      onIssued(issuedView(issued ?? {}));
    } catch {
      // 拦截器已提示，保留表单内容让用户改完重试
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      title="签发 API 密钥"
      open={open}
      onCancel={onCancel}
      onOk={() => void submit()}
      confirmLoading={saving}
      okText="签发"
      cancelText="取消"
      width={820}
      destroyOnHidden
      mask={{ closable: false }}
    >
      <div style={{ marginBottom: 12 }}>
        <Hint>
          签发后密钥的作用域、属主与限流不可再修改（后端没有更新接口），需要调整只能吊销后重新签发。明文只返回一次。
        </Hint>
      </div>
      <Form
        form={form}
        layout="vertical"
        initialValues={{ algorithm: 'SHA256', rateLimitPerMinute: 0, rotateAfterDays: 0, roleIds: [] }}
      >
        <Row gutter={16}>
          <Col span={12}>
            <Form.Item name="name" label="名称" rules={[{ required: true, message: '请填写名称' }]}>
              <Input allowClear placeholder="如：结算服务生产密钥" />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="algorithm" label="摘要算法">
              <Select allowClear options={ALGORITHM_OPTIONS} />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item
              name="ownerType"
              label="属主类型"
              rules={[{ required: true, message: '请选择属主类型' }]}
              tooltip="密钥的权限默认完全继承属主，除非下面另外指定 scope / 权限点 / 角色"
            >
              <Select
                options={OWNER_TYPE_OPTIONS}
                // 换类型连带清掉已选属主：把用户 ID 当成 Agent ID 提交，密钥会挂到另一个主体上，
                // 而界面上只会显示一个数字，看不出挂错了
                onChange={() => form.setFieldValue('ownerId', undefined)}
              />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item
              name="ownerId"
              label="属主"
              rules={[{ required: true, message: '请选择或填写属主' }]}
              tooltip="按名字搜索对应用户 / 服务账号 / Agent；没有对应查询权限时退回填主键 ID，可在各自列表页的详情里看到"
            >
              <SubjectIdField subjectType={ownerType} />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="scopes" label="限定的 scope" tooltip="每行一条；留空表示不额外限定">
              <Input.TextArea rows={3} className="nx-mono" placeholder={'openid\napi:read'} />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="permissionCodes" label="直接授予的权限点" tooltip="每行一条；留空表示完全继承属主权限">
              <Input.TextArea rows={3} className="nx-mono" placeholder={'user:read\norder:write'} />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="ipAllowList" label="来源 IP 白名单（CIDR）" tooltip="每行一条；留空表示不限制来源">
              <Input.TextArea rows={3} className="nx-mono" placeholder={'10.0.0.0/8'} />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="roleIds" label="直接绑定的角色">
              <Select
                mode="multiple"
                allowClear
                optionFilterProp="label"
                placeholder={roleOptions.length === 0 ? '无可读角色（缺少 role:read 权限）' : '选择角色'}
                options={roleOptions.map((role) => ({
                  value: role.id,
                  label: role.name ? `${role.code ?? role.id}（${role.name}）` : role.code ?? String(role.id),
                }))}
              />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="rateLimitPerMinute" label="每分钟调用上限" tooltip="0 表示不限流">
              <InputNumber style={{ width: '100%' }} min={0} max={1000000} />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="rotateAfterDays" label="强制轮换周期（天）" tooltip="0 表示不强制轮换">
              <InputNumber style={{ width: '100%' }} min={0} max={3650} />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="expiresInDays" label="有效期（天）" tooltip="与「过期时间」二选一，同时填写时以过期时间为准">
              <InputNumber style={{ width: '100%' }} min={1} max={3650} />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="expiresAt" label="过期时间" tooltip="留空且未填有效期天数表示永不过期">
              <DatePicker style={{ width: '100%' }} showTime format="YYYY-MM-DD HH:mm:ss" />
            </Form.Item>
          </Col>
          <Col span={16}>
            <Form.Item name="description" label="描述">
              <Input.TextArea rows={2} maxLength={512} />
            </Form.Item>
          </Col>
        </Row>
      </Form>
    </Modal>
  );
}

/** 轮换与吊销共用一个弹窗：轮换可选宽限天数，吊销必须写原因。 */
function KeyActionModal({
  action,
  onCancel,
  onDone,
}: {
  action: KeyAction | null;
  onCancel: () => void;
  onDone: (view: SecretView | null) => void;
}) {
  const [reason, setReason] = useState('');
  const [graceDays, setGraceDays] = useState<number>(0);
  const [saving, setSaving] = useState(false);
  const rotate = action?.kind === 'rotate';
  const reasonRequired = !rotate;

  const submit = async () => {
    if (!action) {
      return;
    }
    const text = reason.trim();
    if (reasonRequired && text === '') {
      toastError('请填写吊销原因');
      return;
    }
    setSaving(true);
    try {
      if (rotate) {
        const issued = await post<ApiKeyIssued>(`${API}/${action.record.id}/rotate`, {
          graceDays: graceDays ?? 0,
          reason: text === '' ? null : text,
        });
        toastSuccess('密钥已轮换');
        onDone(issuedView(issued ?? {}));
      } else {
        await post<void>(`${API}/${action.record.id}/revoke`, { reason: text });
        toastSuccess('密钥已吊销');
        onDone(null);
      }
      setReason('');
      setGraceDays(0);
    } catch {
      // 拦截器已提示
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      title={rotate ? '轮换 API 密钥' : '吊销 API 密钥'}
      open={action !== null}
      onCancel={() => {
        setReason('');
        setGraceDays(0);
        onCancel();
      }}
      onOk={() => void submit()}
      okText={rotate ? '轮换并显示新密钥' : '确认吊销'}
      okButtonProps={{ danger: !rotate, disabled: reasonRequired && reason.trim() === '' }}
      confirmLoading={saving}
      cancelText="取消"
      destroyOnHidden
      mask={{ closable: false }}
    >
      <div style={{ marginBottom: 10 }}>
        <Hint>
          {action?.record.keyId ?? ''} · {action?.record.name ?? ''}
        </Hint>
      </div>
      <div style={{ marginBottom: 12 }}>
        <Hint>
          {rotate
            ? '公开标识 key_id 保持不变，只更换机密段。宽限期内新旧机密同时可用，用于无损切换；0 表示立即切换。轮换会清零限流计数。已吊销的密钥不能轮换。'
            : '吊销立即生效且不可逆，同时会清空宽限期里的旧机密摘要；记录与用量流水会保留下来作为审计证据。要恢复只能重新签发。'}
        </Hint>
      </div>
      <Form layout="vertical">
        {rotate ? (
          <Form.Item label="旧密钥宽限天数（0-90）">
            <InputNumber
              style={{ width: 200 }}
              min={0}
              max={90}
              value={graceDays}
              onChange={(value) => setGraceDays(value ?? 0)}
            />
          </Form.Item>
        ) : null}
        <Form.Item label={rotate ? '原因（写入审计，可空）' : '原因（必填，写入审计）'} required={reasonRequired}>
          <Input.TextArea
            rows={3}
            maxLength={255}
            showCount
            value={reason}
            placeholder={rotate ? '如：例行轮换' : '如：密钥泄露于公开仓库'}
            onChange={(event) => setReason(event.target.value)}
          />
        </Form.Item>
      </Form>
    </Modal>
  );
}

const DAILY_COLUMNS: TableColumnsType<UsageStat> = [
  { title: '日期', dataIndex: 'bucket', width: 120, render: (value) => (value ? formatDay(String(value)) : '-') },
  { title: '调用总数', dataIndex: 'totalCalls', width: 100 },
  { title: '放行', dataIndex: 'allowedCalls', width: 90 },
  { title: '拒绝', dataIndex: 'deniedCalls', width: 90 },
  { title: '限流', dataIndex: 'rateLimitedCalls', width: 90 },
  { title: '平均耗时', dataIndex: 'avgDurationMs', width: 110, render: (value) => millis(value as number | undefined) },
  { title: '最大耗时', dataIndex: 'maxDurationMs', width: 110, render: (value) => millis(value as number | undefined) },
];

const TOP_PATH_COLUMNS: TableColumnsType<UsageStat> = [
  { title: '方法', dataIndex: 'method', width: 90 },
  { title: '路径', dataIndex: 'bucket' },
  { title: '调用总数', dataIndex: 'totalCalls', width: 100 },
  { title: '拒绝', dataIndex: 'deniedCalls', width: 90 },
  { title: '限流', dataIndex: 'rateLimitedCalls', width: 90 },
  { title: '平均耗时', dataIndex: 'avgDurationMs', width: 110, render: (value) => millis(value as number | undefined) },
];

/** 单把密钥的用量：总览指标 + 按天趋势 + 热点路径 + 逐次调用明细。 */
function UsageDrawer({ apiKey, onClose }: { apiKey: ApiKeyRow | null; onClose: () => void }) {
  const [report, setReport] = useState<UsageReport | null>(null);
  const [reportError, setReportError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const table = usePagedTable<UsageRow, { result?: string }>(
    async (query) => {
      if (!apiKey) {
        return emptyPage<UsageRow>();
      }
      return get<PageResult<UsageRow>>(`${API}/${apiKey.id}/usage`, query);
    },
    { manual: true, pageSize: 10 },
  );

  useEffect(() => {
    if (!apiKey) {
      setReport(null);
      return;
    }
    let active = true;
    setLoading(true);
    setReportError(null);
    get<UsageReport>(`${API}/${apiKey.id}/usage-report`, {}, { silent: true })
      .then((data) => {
        if (active) {
          setReport(data ?? null);
        }
      })
      .catch((error: unknown) => {
        if (active) {
          setReport(null);
          // 取不到时全部指标都是破折号、两张表都是空表，与「这把密钥从没用过」一模一样
          setReportError(reasonOf(error));
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });
    void table.reload();
    return () => {
      active = false;
    };
    // 只在切换密钥时重新拉取
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [apiKey?.id]);

  const overview = report?.overview;

  return (
    <Drawer
      title={apiKey ? `用量 · ${apiKey.name ?? apiKey.keyId ?? apiKey.id}` : '用量'}
      size={920}
      open={apiKey !== null}
      onClose={onClose}
      destroyOnHidden
    >
      <SectionPanel
        title="总览"
        description={
          report?.from && report?.to
            ? `统计窗口 ${formatTime(report.from)} ~ ${formatTime(report.to)}；库中累计使用 ${report.useCount ?? 0} 次`
            : '统计窗口由后端默认收敛'
        }
      >
        {reportError ? (
          <div style={{ marginBottom: 10 }}>
            <Hint style={{ color: 'var(--nx-warn)' }}>
              用量统计读取失败：{reportError}。下面的破折号与空表是取不到数据，不代表这把密钥没有被调用过。
            </Hint>
          </div>
        ) : null}
        <MetricGrid
          items={[
            { label: '调用总数', value: overview?.totalCalls ?? null },
            { label: '放行', value: overview?.allowedCalls ?? null },
            { label: '拒绝', value: overview?.deniedCalls ?? null, tone: overview?.deniedCalls ? 'danger' : undefined },
            {
              label: '被限流',
              value: overview?.rateLimitedCalls ?? null,
              tone: overview?.rateLimitedCalls ? 'warning' : undefined,
            },
            { label: '平均耗时', value: overview ? millis(overview.avgDurationMs) : null },
            { label: '最大耗时', value: overview ? millis(overview.maxDurationMs) : null },
            { label: '首次使用', value: overview?.firstUsedAt ? formatTime(overview.firstUsedAt) : null },
            { label: '最近使用', value: overview?.lastUsedAt ? formatTime(overview.lastUsedAt) : null },
          ]}
        />
        {loading ? (
          <div style={{ marginTop: 8 }}>
            <Hint>加载中…</Hint>
          </div>
        ) : null}
      </SectionPanel>

      <SectionPanel title="按天趋势">
        <DataTable<UsageStat>
          source={{ records: report?.daily ?? [], loading, pagination: false }}
          rowKey="bucket"
          size="small"
          columns={DAILY_COLUMNS}
        />
      </SectionPanel>

      <SectionPanel title="热点路径 Top">
        <DataTable<UsageStat>
          source={{ records: report?.topPaths ?? [], loading, pagination: false }}
          rowKey="bucket"
          size="small"
          columns={TOP_PATH_COLUMNS}
        />
      </SectionPanel>

      <SectionPanel title="调用明细" description="逐次调用一行，用于下钻排查">
        <Toolbar>
          <Select
            allowClear
            placeholder="裁决结果"
            style={{ width: 150 }}
            options={[
              { label: '放行', value: 'ALLOW' },
              { label: '拒绝', value: 'DENY' },
              { label: '被限流', value: 'RATE_LIMITED' },
            ]}
            value={table.query.result}
            onChange={(value) => table.setQuery({ result: value })}
          />
          <Button onClick={() => void table.reload()}>刷新</Button>
        </Toolbar>
        <DataTable<UsageRow>
          source={table}
          rowKey="id"
          size="small"
          columns={[
            { title: '时间', dataIndex: 'createdAt', width: 170, render: (value) => (value ? formatTime(String(value)) : '-') },
            { title: '方法', dataIndex: 'method', width: 80 },
            { title: '路径', dataIndex: 'path' },
            { title: '响应码', dataIndex: 'statusCode', width: 90 },
            { title: '来源 IP', dataIndex: 'ip', width: 140 },
            { title: '耗时', dataIndex: 'durationMs', width: 100, render: (value) => millis(value as number | undefined) },
            {
              title: '裁决',
              dataIndex: 'result',
              width: 100,
              render: (value) => <StatusTag value={value == null ? null : String(value)} map={RESULT_MAP} />,
            },
          ]}
        />
      </SectionPanel>
    </Drawer>
  );
}

const TOP_USAGE_COLUMNS: TableColumnsType<UsageStat> = [
  { title: 'Key ID', dataIndex: 'bucket', width: 220, render: (value) => <span className="nx-mono">{String(value ?? '-')}</span> },
  { title: '调用总数', dataIndex: 'totalCalls', width: 100 },
  { title: '放行', dataIndex: 'allowedCalls', width: 90 },
  { title: '拒绝', dataIndex: 'deniedCalls', width: 90 },
  { title: '限流', dataIndex: 'rateLimitedCalls', width: 90 },
  { title: '平均耗时', dataIndex: 'avgDurationMs', width: 110, render: (value) => millis(value as number | undefined) },
  { title: '最近使用', dataIndex: 'lastUsedAt', width: 170, render: (value) => (value ? formatTime(String(value)) : '-') },
];

/** 租户维度调用量 Top Key：谁在拼命调，是配额巡检与泄露排查的第一入口。 */
function TopUsageDrawer({
  open,
  onClose,
  onOpenKey,
}: {
  open: boolean;
  onClose: () => void;
  onOpenKey: (key: ApiKeyRow) => void;
}) {
  const [rows, setRows] = useState<UsageStat[]>([]);
  const [loading, setLoading] = useState(false);
  const [days, setDays] = useState(7);
  const [from, setFrom] = useState<Dayjs | null>(null);
  const [to, setTo] = useState<Dayjs | null>(null);
  const latest = useRef(0);

  const load = (nextDays: number, nextFrom: Dayjs | null, nextTo: Dayjs | null) => {
    // 连点几个时间段时，先发的聚合查询可能后到；不校验序号就会用旧区间的结果覆盖新区间
    const seq = latest.current + 1;
    latest.current = seq;
    setLoading(true);
    const start = nextFrom ?? (nextDays > 0 ? dayjs().startOf('day').subtract(nextDays - 1, 'day') : null);
    get<UsageStat[]>(
      `${API}/top-usage`,
      {
        from: start ? start.format('YYYY-MM-DDTHH:mm:ss') : undefined,
        to: nextTo ? nextTo.format('YYYY-MM-DDTHH:mm:ss') : undefined,
        limit: 20,
      },
      { silent: true },
    )
      .then((list) => {
        if (latest.current === seq) {
          setRows(list ?? []);
        }
      })
      .catch(() => {
        if (latest.current === seq) {
          setRows([]);
        }
      })
      .finally(() => {
        if (latest.current === seq) {
          setLoading(false);
        }
      });
  };

  /** 统计行只带 key_id，下钻前先用列表接口的精确过滤换回完整记录。 */
  const openUsage = async (keyId?: string) => {
    if (!keyId) {
      return;
    }
    try {
      const page = await get<PageResult<ApiKeyRow>>(API, { keyId, pageNum: 1, pageSize: 1 }, { silent: true });
      const record = page?.records?.[0];
      if (!record) {
        toastError(`未找到 key_id 为 ${keyId} 的密钥`);
        return;
      }
      onClose();
      onOpenKey(record);
    } catch {
      toastError('查询密钥失败');
    }
  };

  useEffect(() => {
    if (open) {
      load(7, null, null);
      setDays(7);
      setFrom(null);
      setTo(null);
    }
    // 只在抽屉打开时拉取
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  return (
    <Drawer title="调用量 Top Key" size={900} open={open} onClose={onClose} destroyOnHidden>
      <Toolbar>
        <Select
          value={days}
          style={{ width: 130 }}
          options={[
            { label: '最近 1 天', value: 1 },
            { label: '最近 7 天', value: 7 },
            { label: '最近 30 天', value: 30 },
          ]}
          onChange={(value) => {
            setDays(value);
            setFrom(null);
            load(value, null, to);
          }}
        />
        {/*
          两个时间选择器只改草稿，由「查询」提交，与 CrudPage 工具栏同一套口径。
          showTime 的 DatePicker 每点一次日期、时、分、秒都会触发 onChange，
          直接挂 load 就是选一个时间点打出四条聚合查询。
        */}
        <DatePicker
          showTime
          format="YYYY-MM-DD HH:mm:ss"
          placeholder="起始时间"
          value={from}
          onChange={setFrom}
        />
        <DatePicker
          showTime
          format="YYYY-MM-DD HH:mm:ss"
          placeholder="截止时间"
          value={to}
          onChange={setTo}
        />
        <Button loading={loading} onClick={() => load(days, from, to)}>
          查询
        </Button>
        <div style={{ flex: 1 }} />
        <Hint>首列为 key_id；点「用量」可下钻到该密钥的调用明细</Hint>
      </Toolbar>
      <DataTable<UsageStat>
        source={{ records: rows, loading, pagination: false }}
        rowKey="bucket"
        size="small"
        columns={[
          ...TOP_USAGE_COLUMNS,
          {
            title: '操作',
            key: '__actions',
            fixed: 'right',
            width: 80,
            render: (_: unknown, record: UsageStat) => (
              <Button type="link" size="small" onClick={() => void openUsage(record.bucket)}>
                用量
              </Button>
            ),
          },
        ]}
      />
    </Drawer>
  );
}

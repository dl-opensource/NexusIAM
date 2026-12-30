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
  Switch,
  type TableColumnsType,
} from 'antd';
import dayjs, { type Dayjs } from 'dayjs';
import { del, get, post, put, type PageResult } from '@/api/client';
import { CrudPage, type CrudConfig } from '@/components/CrudPage';
import { DataTable } from '@/components/DataTable';
import { ServiceAccountSelect } from '@/components/EntitySelects';
import { OrgTreeSelect } from '@/components/OrgTreeSelect';
import { PersonSelect } from '@/components/PersonSelect';
import { ConfirmAction, Hint, KeyValue, StatusTag, TagList, Toolbar } from '@/components/ui';
import { toastError, toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';
import { jsonRule } from '@/utils/json';

const API = '/api/v1/agents';

interface AgentRow {
  id: number;
  agentId?: string;
  name?: string;
  description?: string;
  kind?: string;
  vendor?: string;
  model?: string;
  version?: string;
  ownerUserId?: number;
  ownerUserName?: string;
  ownerOrgId?: number;
  serviceAccountId?: number;
  credentialType?: string;
  publicKeyFingerprint?: string;
  publicKeyConfigured?: boolean;
  mtlsEnabled?: boolean;
  trustLevel?: string;
  sandboxMode?: boolean;
  maxConcurrency?: number;
  rateLimitPerMinute?: number;
  dailyTokenBudget?: number;
  dataScope?: Record<string, unknown>;
  allowedToolPatterns?: string[];
  deniedToolPatterns?: string[];
  delegationEnabled?: boolean;
  delegationMaxLevel?: number;
  requireHumanApprovalFor?: string[];
  lifecycleStage?: string;
  decommissionAt?: string;
  reviewIntervalDays?: number;
  lastReviewAt?: string;
  reviewDueAt?: string;
  reviewOverdue?: boolean;
  lastActiveAt?: string;
  status?: string;
  usable?: boolean;
  roleCodes?: string[];
  permissionCodes?: string[];
  activeDelegations?: number;
  createdBy?: string;
  createdAt?: string;
  updatedAt?: string;
}

interface SubjectRoleRow {
  id: number;
  roleId: number;
  roleCode?: string;
  roleName?: string;
  source?: string;
  status?: string;
  expireAt?: string;
  createdAt?: string;
}

interface RoleOption {
  id: number;
  code?: string;
  name?: string;
}

interface LifecycleEventRow {
  id: number;
  agentRef?: string;
  fromStage?: string;
  toStage?: string;
  eventType?: string;
  reason?: string;
  operator?: string;
  createdAt?: string;
}

interface ApiKeyIssued {
  id?: number;
  keyId?: string;
  name?: string;
  apiKey?: string;
  secretPrefix?: string;
  issuedAt?: string;
  expiresAt?: string;
  rotationGraceUntil?: string;
}

interface ServiceAccountSecret {
  clientId?: string;
  clientSecret?: string;
  secretFingerprint?: string;
  rotatedAt?: string;
  rotationDueAt?: string;
}

interface CredentialRotation {
  agent?: AgentRow;
  rotatedApiKeys?: ApiKeyIssued[];
  rotatedClientSecret?: ServiceAccountSecret;
}

/** 明文只出现一次的凭据展示数据。 */
interface SecretEntry {
  label: string;
  secret: string;
  meta: { label: string; value?: string | number | null }[];
}

interface SecretView {
  title: string;
  note: string;
  entries: SecretEntry[];
}

interface EditingState {
  mode: 'create' | 'edit';
  record?: AgentRow;
  roleIds: number[];
}

type FormValues = Record<string, unknown>;

const KIND_OPTIONS = [
  { label: 'GENERIC（通用）', value: 'GENERIC' },
  { label: 'CHATBOT（对话机器人）', value: 'CHATBOT' },
  { label: 'AUTOMATION（自动化流程）', value: 'AUTOMATION' },
  { label: 'COPILOT（辅助副驾）', value: 'COPILOT' },
];

const CREDENTIAL_OPTIONS = [
  { label: 'CLIENT_SECRET（复用服务账号密钥）', value: 'CLIENT_SECRET' },
  { label: 'JWT_BEARER（JWT 断言 + 验签公钥）', value: 'JWT_BEARER' },
  { label: 'MTLS（双向 TLS）', value: 'MTLS' },
  { label: 'API_KEY（平台签发的 API Key）', value: 'API_KEY' },
];

const TRUST_OPTIONS = [
  { label: 'SANDBOX（沙箱）', value: 'SANDBOX' },
  { label: 'STANDARD（标准）', value: 'STANDARD' },
  { label: 'TRUSTED（可信）', value: 'TRUSTED' },
];

const STAGE_OPTIONS = [
  { label: 'DRAFT（草稿）', value: 'DRAFT' },
  { label: 'REVIEW（审查中）', value: 'REVIEW' },
  { label: 'ACTIVE（已激活）', value: 'ACTIVE' },
  { label: 'SUSPENDED（已暂停）', value: 'SUSPENDED' },
  { label: 'DECOMMISSIONED（已退役）', value: 'DECOMMISSIONED' },
];

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
  { label: '吊销', value: 'REVOKED' },
];

const TRUST_MAP: Record<string, { text: string; color?: string }> = {
  SANDBOX: { text: '沙箱', color: 'warning' },
  STANDARD: { text: '标准' },
  TRUSTED: { text: '可信', color: 'success' },
};

const STAGE_MAP: Record<string, { text: string; color?: string }> = {
  DRAFT: { text: '草稿' },
  REVIEW: { text: '审查中', color: 'warning' },
  ACTIVE: { text: '已激活', color: 'success' },
  SUSPENDED: { text: '已暂停', color: 'warning' },
  DECOMMISSIONED: { text: '已退役' },
};

const EVENT_MAP: Record<string, string> = {
  CREATE: '注册',
  REVIEW: '提交审查',
  APPROVE: '审批通过',
  SUSPEND: '暂停',
  RESUME: '恢复',
  DECOMMISSION: '退役注销',
  ROTATE: '凭证轮换',
  SCOPE_CHANGE: '治理属性变更',
};

/**
 * 生命周期状态机，与 NhiAgentService.TRANSITIONS 一一对应。
 * 前端按当前阶段过滤合法动作，避免管理员点出一个必然被后端拒绝的跃迁。
 */
const TRANSITIONS: Record<string, string[]> = {
  SUBMIT_REVIEW: ['DRAFT', 'ACTIVE', 'SUSPENDED'],
  APPROVE: ['REVIEW'],
  ACTIVATE: ['DRAFT', 'REVIEW'],
  SUSPEND: ['DRAFT', 'REVIEW', 'ACTIVE'],
  RESUME: ['SUSPENDED'],
  DECOMMISSION: ['DRAFT', 'REVIEW', 'ACTIVE', 'SUSPENDED'],
};

function canTransition(stage: string | undefined, action: string): boolean {
  return stage != null && (TRANSITIONS[action] ?? []).includes(stage);
}

function emptyToNull(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  return value.trim() === '' ? null : value;
}

/** 每行一个模式的文本域 → 后端要的字符串数组。 */
function toLines(value: unknown): string[] {
  return String(value ?? '')
    .split('\n')
    .map((item) => item.trim())
    .filter((item) => item !== '');
}

function toIso(value: unknown): string | null {
  return dayjs.isDayjs(value) && value.isValid() ? value.format('YYYY-MM-DDTHH:mm:ss') : null;
}

async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text);
    toastSuccess('已复制到剪贴板');
  } catch {
    toastError('复制失败，请手动选中明文复制');
  }
}

/**
 * AI Agent 身份：一个 Agent 有自己的身份、凭据、工具白名单、预算限流与生命周期状态。
 *
 * <p>列表与详情走 CrudPage，但新增/编辑用页面自己的表单：后端 PUT 会把 roleIds、
 * allowedToolPatterns、dataScope 等字段按"请求里给的"全量覆盖，而 DTO 的默认值是非空空集合 ——
 * 少传一个字段等于把它清空。因此编辑前必须先拉一次当前角色绑定，表单也必须回显全部治理字段。</p>
 */
export default function AgentsPage() {
  const { hasPermission } = useSession();
  const reloadRef = useRef<() => void>(() => {});
  const [roleOptions, setRoleOptions] = useState<RoleOption[]>([]);
  const [editing, setEditing] = useState<EditingState | null>(null);
  const [binding, setBinding] = useState<AgentRow | null>(null);
  const [tracing, setTracing] = useState<AgentRow | null>(null);
  const [pending, setPending] = useState<{ record: AgentRow; action: string } | null>(null);
  const [secret, setSecret] = useState<SecretView | null>(null);

  useEffect(() => {
    // 角色下拉属于 role 模块，只有 agent:write 而没有 role:read 的管理员这里会 403，静默降级为空选项
    get<PageResult<RoleOption>>('/api/v1/roles', { pageNum: 1, pageSize: 200 }, { silent: true })
      .then((page) => setRoleOptions(page?.records ?? []))
      .catch(() => setRoleOptions([]));
  }, []);

  const openEdit = async (record: AgentRow) => {
    try {
      const bound = await get<SubjectRoleRow[]>(`${API}/${record.id}/roles`, undefined, { silent: true });
      setEditing({
        mode: 'edit',
        record,
        roleIds: (bound ?? []).map((item) => item.roleId).filter((value): value is number => value != null),
      });
    } catch {
      toastError('读取当前角色绑定失败；为避免保存时清空角色，请稍后重试');
    }
  };

  const transition = async (record: AgentRow, action: string, reason?: string) => {
    await post<AgentRow>(`${API}/${record.id}/transition`, { action, reason: reason ?? null });
    toastSuccess('生命周期已更新');
  };

  const rotateCredential = async (record: AgentRow) => {
    const result = await post<CredentialRotation>(`${API}/${record.id}/rotate-credential`, {});
    const entries: SecretEntry[] = [];
    for (const key of result?.rotatedApiKeys ?? []) {
      if (!key.apiKey) {
        continue;
      }
      entries.push({
        label: `API Key ${key.keyId ?? ''}${key.name ? ` · ${key.name}` : ''}`,
        secret: key.apiKey,
        meta: [
          { label: '机密前缀', value: key.secretPrefix },
          { label: '轮换时间', value: key.issuedAt ? formatTime(key.issuedAt) : null },
          { label: '宽限期至', value: key.rotationGraceUntil ? formatTime(key.rotationGraceUntil) : '无宽限期' },
          { label: '过期时间', value: key.expiresAt ? formatTime(key.expiresAt) : '永不过期' },
        ],
      });
    }
    const rotated = result?.rotatedClientSecret;
    if (rotated?.clientSecret) {
      entries.push({
        label: `服务账号 ${rotated.clientId ?? ''} 的客户端密钥`,
        secret: rotated.clientSecret,
        meta: [
          { label: '密钥指纹', value: rotated.secretFingerprint },
          { label: '轮换时间', value: rotated.rotatedAt ? formatTime(rotated.rotatedAt) : null },
          { label: '下次轮换截止', value: rotated.rotationDueAt ? formatTime(rotated.rotationDueAt) : null },
        ],
      });
    }
    if (entries.length === 0) {
      toastSuccess('凭证已轮换；公钥类凭证需在编辑表单登记新的验签公钥后才生效');
      return;
    }
    setSecret({
      title: 'Agent 凭证轮换结果',
      note: '以下明文只在本次响应中出现一次，服务端仅保留摘要与密文，关闭后无法再次查看。请立即写入调用方的机密保管系统。',
      entries,
    });
  };

  const config: CrudConfig<AgentRow> = {
    title: 'Agent 身份',
    description: '非人类身份治理的核心：每个 AI Agent 都有自己的凭据、工具白名单、预算限流、委派策略与生命周期状态',
    api: API,
    permission: { delete: 'agent:delete' },
    columns: [
      { title: 'Agent ID', dataIndex: 'agentId', width: 200, mono: true },
      { title: '名称', dataIndex: 'name', width: 170 },
      { title: '类型', dataIndex: 'kind', width: 110 },
      {
        title: '信任级别',
        dataIndex: 'trustLevel',
        width: 100,
        render: (value) => <StatusTag value={value == null ? null : String(value)} map={TRUST_MAP} />,
      },
      { title: '厂商 / 模型', dataIndex: 'model', width: 170, render: (value, record) => [record.vendor, value == null ? '' : String(value)].filter(Boolean).join(' / ') || '-' },
      { title: '凭证类型', dataIndex: 'credentialType', width: 130 },
      { title: '工具白名单', dataIndex: 'allowedToolPatterns', width: 200, render: (value) => <TagList values={value as string[] | undefined} max={3} /> },
      { title: '工具黑名单', dataIndex: 'deniedToolPatterns', width: 160, render: (value) => <TagList values={value as string[] | undefined} max={2} /> },
      {
        title: '委派',
        dataIndex: 'delegationEnabled',
        width: 110,
        render: (value, record) =>
          value === true ? `允许（深度 ${record.delegationMaxLevel ?? 1}）` : <span className="nx-faint">不允许</span>,
      },
      {
        title: '生命周期',
        dataIndex: 'lifecycleStage',
        width: 100,
        render: (value) => <StatusTag value={value == null ? null : String(value)} map={STAGE_MAP} />,
      },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
      { title: '责任人', dataIndex: 'ownerUserName', width: 120 },
      { title: '有效委派', dataIndex: 'activeDelegations', width: 90 },
      { title: '最近活动', dataIndex: 'lastActiveAt', width: 170, time: true },
      { title: '角色', dataIndex: 'roleCodes', width: 180, render: (value) => <TagList values={value as string[] | undefined} max={3} /> },
    ],
    filters: [
      { name: 'kind', label: 'Agent 类型', type: 'select', options: KIND_OPTIONS, width: 150 },
      { name: 'trustLevel', label: '信任级别', type: 'select', options: TRUST_OPTIONS, width: 140 },
      { name: 'lifecycleStage', label: '生命周期', type: 'select', options: STAGE_OPTIONS, width: 150 },
      { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, width: 120 },
      { name: 'vendor', label: '厂商', width: 130 },
      { name: 'model', label: '模型', width: 150 },
    ],
    toolbarExtra: (context) => {
      // CrudPage 自己持有表格，页面内的表单保存后需要借它刷新列表
      reloadRef.current = context.reload;
      return context.hasPermission('agent:write') ? (
        <Button type="primary" onClick={() => setEditing({ mode: 'create', roleIds: [] })}>
          注册 Agent
        </Button>
      ) : null;
    },
    actions: [
      {
        key: 'edit',
        label: '编辑',
        permission: 'agent:write',
        run: (record) => void openEdit(record),
      },
      {
        key: 'roles',
        label: '角色',
        run: (record) => setBinding(record),
      },
      {
        key: 'events',
        label: '轨迹',
        run: (record) => setTracing(record),
      },
      {
        key: 'rotate',
        label: '轮换凭证',
        permission: 'agent:write',
        confirm: {
          title: '轮换该 Agent 的凭证？',
          description: 'API_KEY 类型轮换其名下密钥的机密段（key_id 不变），CLIENT_SECRET 类型需勾选轮换服务账号密钥。新明文只返回一次，旧凭证立即失效。',
        },
        run: (record) => rotateCredential(record),
      },
      {
        key: 'submit-review',
        label: '提交评审',
        permission: 'agent:write',
        confirm: { title: '把该 Agent 提交评审？', description: '阶段将变为 REVIEW，评审通过前网关不会放行它。' },
        visible: (record) => canTransition(record.lifecycleStage, 'SUBMIT_REVIEW'),
        run: (record) => transition(record, 'SUBMIT_REVIEW'),
      },
      {
        key: 'approve',
        label: '审批激活',
        permission: 'agent:write',
        confirm: { title: '评审通过并激活该 Agent？', description: '激活后它的凭据与工具调用会被网关放行，请确认治理字段已复核。' },
        visible: (record) => canTransition(record.lifecycleStage, 'APPROVE'),
        run: (record) => transition(record, 'APPROVE'),
      },
      {
        key: 'activate',
        label: '直接激活',
        permission: 'agent:write',
        confirm: { title: '跳过评审直接激活该 Agent？', description: '仅建议在低风险沙箱 Agent 上使用，该操作会写入生命周期事件。' },
        visible: (record) => record.lifecycleStage === 'DRAFT',
        run: (record) => transition(record, 'ACTIVATE'),
      },
      {
        key: 'suspend',
        label: '暂停',
        permission: 'agent:suspend',
        danger: true,
        visible: (record) => canTransition(record.lifecycleStage, 'SUSPEND'),
        run: (record) => setPending({ record, action: 'SUSPEND' }),
      },
      {
        key: 'resume',
        label: '恢复',
        permission: 'agent:suspend',
        confirm: { title: '恢复该 Agent？', description: '阶段回到 ACTIVE，其凭据与名下 API Key 重新可用。' },
        visible: (record) => canTransition(record.lifecycleStage, 'RESUME'),
        run: (record) => post<AgentRow>(`${API}/${record.id}/resume`, {}).then(() => toastSuccess('已恢复')),
      },
      {
        key: 'decommission',
        label: '退役',
        permission: 'agent:suspend',
        danger: true,
        visible: (record) => canTransition(record.lifecycleStage, 'DECOMMISSION'),
        run: (record) => setPending({ record, action: 'DECOMMISSION' }),
      },
      {
        key: 'force-delete',
        label: '强制删除',
        permission: 'agent:delete',
        danger: true,
        // 刻意不做 visible 收窄：行 VO 只带 activeDelegations、不带生效 API Key 数，
        // 按委派数隐藏会让「仍有生效 Key」的行无法处置 —— 后端 CONFLICT 要求 force=true，按钮却不见了。
        // 内置「删除」保持原样（force=false）：干净记录走它，被拒后错误提示里的 force=true 在这里有对应入口。
        confirm: {
          title: '强制删除该 Agent？',
          description:
            '将同时吊销该 Agent 名下所有生效中的 API Key（轮换宽限期内的旧机密一并作废），并撤销它作为受托方或授权方的全部委派（含已挂起的），然后删除该 Agent。此操作不可撤销，仍在使用这些凭证与委派的调用方会立即失败。',
        },
        run: async (record) => {
          // 第二个参数是查询参数：DELETE /api/v1/agents/{id}?force=true
          await del<void>(`${API}/${record.id}`, { force: true });
          toastSuccess('Agent 已强制删除，名下 API Key 与委派已级联吊销');
        },
      },
    ],
    detailExtra: (record) => [
      { label: '主键 ID', value: record.id },
      { label: '可用于认证与工具调用', value: record.usable ? '是' : '否' },
      { label: '沙箱模式（高危操作需人工确认）', value: record.sandboxMode ? '开启' : '关闭' },
      { label: '最大并发', value: record.maxConcurrency },
      { label: '每分钟调用上限', value: record.rateLimitPerMinute },
      { label: '每日 Token 预算（登记值，不拦截）', value: record.dailyTokenBudget },
      { label: '验签公钥', value: record.publicKeyConfigured ? record.publicKeyFingerprint ?? '已登记' : '未登记' },
      { label: 'mTLS', value: record.mtlsEnabled ? '启用' : '未启用' },
      { label: '复用服务账号 ID', value: record.serviceAccountId },
      { label: '数据域', value: <TagList values={Object.keys(record.dataScope ?? {})} max={6} /> },
      { label: '需人工确认的动作', value: <TagList values={record.requireHumanApprovalFor} max={6} /> },
      { label: '生效权限点', value: <TagList values={record.permissionCodes} max={8} /> },
      { label: '审查间隔（天）', value: record.reviewIntervalDays },
      { label: '上次审查', value: record.lastReviewAt ? formatTime(record.lastReviewAt) : null },
      { label: '下次审查截止', value: record.reviewDueAt ? formatTime(record.reviewDueAt) : null },
      { label: '审查逾期', value: record.reviewOverdue ? '是' : '否' },
      { label: '计划退役时间', value: record.decommissionAt ? formatTime(record.decommissionAt) : null },
      { label: '所属组织 ID', value: record.ownerOrgId },
      { label: '责任人 ID', value: record.ownerUserId },
      { label: '创建人', value: record.createdBy },
      { label: '创建时间', value: record.createdAt ? formatTime(record.createdAt) : null },
      { label: '更新时间', value: record.updatedAt ? formatTime(record.updatedAt) : null },
    ],
  };

  return (
    <>
      <CrudPage<AgentRow> {...config} />
      <AgentFormModal
        state={editing}
        roleOptions={roleOptions}
        onCancel={() => setEditing(null)}
        onSaved={() => {
          setEditing(null);
          reloadRef.current();
        }}
      />
      <AgentRolesDrawer
        agent={binding}
        roleOptions={roleOptions}
        readOnly={!hasPermission('agent:write')}
        onClose={() => setBinding(null)}
        onChanged={() => reloadRef.current()}
      />
      <LifecycleDrawer
        agent={tracing}
        canReview={hasPermission('agent:write')}
        onClose={() => setTracing(null)}
        onChanged={() => reloadRef.current()}
      />
      <LifecycleReasonModal
        pending={pending}
        onCancel={() => setPending(null)}
        onDone={() => {
          setPending(null);
          reloadRef.current();
        }}
      />
      <SecretModal view={secret} onClose={() => setSecret(null)} />
    </>
  );
}

/** 明文凭据的一次性展示：关闭即不可再取，因此把"请立即保存"写死在标题下方。 */
function SecretModal({ view, onClose }: { view: SecretView | null; onClose: () => void }) {
  return (
    <Modal
      title={view?.title ?? '凭据'}
      open={view !== null}
      onCancel={onClose}
      destroyOnHidden
      mask={{ closable: false }}
      // Esc 也是关闭，而且比点遮罩更容易误触：明文关掉就取不回来，只能重新轮换
      keyboard={false}
      width={680}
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

/** 暂停与退役必须填原因（后端强校验），因此这两个动作走带原因输入的弹窗而不是 Popconfirm。 */
function LifecycleReasonModal({
  pending,
  onCancel,
  onDone,
}: {
  pending: { record: AgentRow; action: string } | null;
  onCancel: () => void;
  onDone: () => void;
}) {
  const [reason, setReason] = useState('');
  const [saving, setSaving] = useState(false);
  const suspend = pending?.action === 'SUSPEND';

  const submit = async () => {
    if (!pending || reason.trim() === '') {
      return;
    }
    setSaving(true);
    try {
      await post<AgentRow>(`${API}/${pending.record.id}/transition`, {
        action: pending.action,
        reason: reason.trim(),
      });
      toastSuccess(suspend ? 'Agent 已暂停' : 'Agent 已退役');
      setReason('');
      onDone();
    } catch {
      // 拦截器已提示
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      title={suspend ? '暂停 Agent' : '退役注销 Agent'}
      open={pending !== null}
      onCancel={() => {
        setReason('');
        onCancel();
      }}
      onOk={() => void submit()}
      okText={suspend ? '确认暂停' : '确认退役'}
      okButtonProps={{ danger: true, disabled: reason.trim() === '' }}
      confirmLoading={saving}
      cancelText="取消"
      destroyOnHidden
      mask={{ closable: false }}
    >
      <div style={{ marginBottom: 10 }}>
        <Hint>
          {pending?.record.agentId ?? ''} · {pending?.record.name ?? ''}
        </Hint>
      </div>
      <div style={{ marginBottom: 10 }}>
        <Hint>
          {suspend
            ? '暂停立即作用于认证路径：该 Agent 的客户端密钥、JWT 断言、mTLS 与名下 API Key 都会被拒绝，可通过「恢复」回到 ACTIVE。'
            : '退役不可逆：阶段置为 DECOMMISSIONED 后无法再激活，只能重新注册；名下 API Key 与在途委派需另行处理。'}
        </Hint>
      </div>
      <Form layout="vertical">
        <Form.Item label="原因（必填，写入生命周期事件与审计）" required>
          <Input.TextArea
            rows={3}
            maxLength={512}
            showCount
            value={reason}
            placeholder={suspend ? '如：检测到异常工具调用，暂停排查' : '如：业务下线，Agent 不再使用'}
            onChange={(event) => setReason(event.target.value)}
          />
        </Form.Item>
      </Form>
    </Modal>
  );
}

function initialValues(state: EditingState | null): FormValues {
  if (!state) {
    return {};
  }
  if (state.mode === 'create') {
    return {
      kind: 'GENERIC',
      credentialType: 'CLIENT_SECRET',
      trustLevel: 'STANDARD',
      sandboxMode: true,
      delegationEnabled: false,
      delegationMaxLevel: 1,
      mtlsEnabled: false,
      lifecycleStage: 'DRAFT',
      reviewIntervalDays: 90,
      roleIds: [],
    };
  }
  const record = state.record;
  return {
    agentId: record?.agentId,
    name: record?.name,
    description: record?.description,
    kind: record?.kind,
    vendor: record?.vendor,
    model: record?.model,
    version: record?.version,
    ownerUserId: record?.ownerUserId,
    ownerOrgId: record?.ownerOrgId,
    serviceAccountId: record?.serviceAccountId,
    credentialType: record?.credentialType,
    mtlsEnabled: record?.mtlsEnabled === true,
    trustLevel: record?.trustLevel,
    sandboxMode: record?.sandboxMode === true,
    maxConcurrency: record?.maxConcurrency,
    rateLimitPerMinute: record?.rateLimitPerMinute,
    dailyTokenBudget: record?.dailyTokenBudget,
    dataScope:
      record?.dataScope && Object.keys(record.dataScope).length > 0
        ? JSON.stringify(record.dataScope, null, 2)
        : '',
    allowedToolPatterns: (record?.allowedToolPatterns ?? []).join('\n'),
    deniedToolPatterns: (record?.deniedToolPatterns ?? []).join('\n'),
    requireHumanApprovalFor: (record?.requireHumanApprovalFor ?? []).join('\n'),
    delegationEnabled: record?.delegationEnabled === true,
    delegationMaxLevel: record?.delegationMaxLevel,
    reviewIntervalDays: record?.reviewIntervalDays,
    decommissionAt: record?.decommissionAt ? dayjs(record.decommissionAt) : undefined,
    roleIds: state.roleIds,
  };
}

function toBody(values: FormValues, state: EditingState): Record<string, unknown> {
  let dataScope: unknown = null;
  const raw = values.dataScope;
  if (typeof raw === 'string' && raw.trim() !== '') {
    dataScope = JSON.parse(raw);
  }
  const body: Record<string, unknown> = {
    name: values.name,
    description: emptyToNull(values.description),
    kind: emptyToNull(values.kind),
    vendor: emptyToNull(values.vendor),
    model: emptyToNull(values.model),
    version: emptyToNull(values.version),
    ownerUserId: values.ownerUserId ?? null,
    ownerOrgId: values.ownerOrgId ?? null,
    serviceAccountId: values.serviceAccountId ?? null,
    credentialType: emptyToNull(values.credentialType),
    publicKeyPem: emptyToNull(values.publicKeyPem),
    mtlsEnabled: values.mtlsEnabled === true,
    trustLevel: emptyToNull(values.trustLevel),
    sandboxMode: values.sandboxMode === true,
    maxConcurrency: values.maxConcurrency ?? null,
    rateLimitPerMinute: values.rateLimitPerMinute ?? null,
    dailyTokenBudget: values.dailyTokenBudget ?? null,
    dataScope,
    allowedToolPatterns: toLines(values.allowedToolPatterns),
    deniedToolPatterns: toLines(values.deniedToolPatterns),
    requireHumanApprovalFor: toLines(values.requireHumanApprovalFor),
    delegationEnabled: values.delegationEnabled === true,
    delegationMaxLevel: values.delegationMaxLevel ?? null,
    reviewIntervalDays: values.reviewIntervalDays ?? null,
    decommissionAt: toIso(values.decommissionAt),
    roleIds: Array.isArray(values.roleIds) ? values.roleIds : [],
  };
  // agent_id 是对外契约：新增时可留空由平台生成，编辑时原样回传，后端只在与库中不一致时拒绝
  body.agentId = emptyToNull(values.agentId);
  if (state.mode === 'create') {
    body.lifecycleStage = emptyToNull(values.lifecycleStage);
  }
  return body;
}

function AgentFormModal({
  state,
  roleOptions,
  onCancel,
  onSaved,
}: {
  state: EditingState | null;
  roleOptions: RoleOption[];
  onCancel: () => void;
  onSaved: () => void;
}) {
  const [form] = Form.useForm<FormValues>();
  const [saving, setSaving] = useState(false);
  const isEdit = state?.mode === 'edit';

  /**
   * 打开弹窗时把表单 store 对齐到本次应该有的值。
   *
   * <p>刻意不给 {@code <Form initialValues>}：FormStore 由 useForm() 持有、存在于本组件中，Modal 的
   * destroyOnHidden 只销毁 {@code <Form>} 而不销毁它，rc-field-form 的 destroyForm 也只清 store、
   * 从不清 initialValues。而 rc-dialog 重开弹窗时 animatedVisible 由 useEffect 在渲染**之后**才
   * 置位（DialogWrap 在此之前直接 return null），因此 {@code <Form>} 比本 effect 晚一个 commit
   * 挂载：本 effect 先 resetFields() 把 store 填成**上一次**的 initialValues，随后挂载执行的
   * merge(新值, store) 又让旧 store 覆盖新值，表现为「编辑某个 Agent → 关闭 → 点注册」时
   * 注册窗口中是上一个 Agent 的治理字段，点击保存会把它们写入一条新注册的记录。</p>
   *
   * <p>让 FormStore 的 initialValues 恒为 {}、本次的值一律用 setFieldsValue 显式写入后，结果与
   * 挂载时序无关。同时清除上次保存失败留下的校验红字（数据域的 JSON 校验就在此处，红字残留尤其
   * 容易被误认为新报错）。用 useLayoutEffect 而非 useEffect：后者在绘制后才执行，会闪现一帧旧数据。
   * state 引用变化同样会触发这里，因此在关闭动画未结束、Form 尚未卸载时切换到另一行也能对齐。</p>
   */
  useLayoutEffect(() => {
    if (state) {
      form.resetFields();
      // setFieldsValue 的形参是 RecursivePartial<FormValues>，索引签名要求 {} | undefined；
      // 而 FormValues 是 Record<string, unknown>，值来自后端记录，在这一个调用点做窄化断言。
      form.setFieldsValue(initialValues(state) as Parameters<typeof form.setFieldsValue>[0]);
    }
  }, [state, form]);

  const submit = async () => {
    if (!state) {
      return;
    }
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    let body: Record<string, unknown>;
    try {
      body = toBody(values, state);
    } catch {
      toastError('数据域不是合法的 JSON');
      return;
    }
    setSaving(true);
    try {
      if (state.mode === 'create') {
        await post<AgentRow>(API, body);
        toastSuccess('Agent 已注册；需经生命周期审批激活后才会被网关放行');
      } else {
        await put<AgentRow>(`${API}/${state.record?.id}`, body);
        toastSuccess('已保存');
      }
      onSaved();
    } catch {
      // 拦截器已提示，保留表单内容让用户改完重试
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      title={isEdit ? `编辑 Agent · ${state?.record?.agentId ?? ''}` : '注册 Agent'}
      open={state !== null}
      onCancel={onCancel}
      onOk={() => void submit()}
      confirmLoading={saving}
      okText="保存"
      cancelText="取消"
      width={880}
      destroyOnHidden
      mask={{ closable: false }}
    >
      {/* 不给 initialValues：FormStore 自己会存一份，而 destroyForm 清 store 时不清它，
          留着就会在下次打开时被 merge 回来（详见上面 useLayoutEffect 的说明）。
          值统一由那个 effect 用 setFieldsValue 写入。关闭时那次 resetFields 负责清空 store。 */}
      <Form form={form} layout="vertical">
        <Row gutter={16}>
          <Col span={24}>
            <Hint>基本信息</Hint>
          </Col>
          <Col span={12}>
            <Form.Item
              name="agentId"
              label="Agent ID"
              tooltip="对外契约：审计记录、调用日志与 API Key 属主都引用它，创建后不可修改；留空由平台生成 nxi_ag_xxx"
              rules={[{ pattern: /^[A-Za-z0-9._-]*$/, message: '只允许字母、数字、点、下划线与短横线' }]}
            >
              <Input allowClear disabled={isEdit} className="nx-mono" placeholder="留空自动生成" />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="name" label="名称" rules={[{ required: true, message: '请填写名称' }]}>
              <Input allowClear placeholder="如：客服工单 Agent" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="kind" label="类型">
              <Select allowClear options={KIND_OPTIONS} />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="vendor" label="厂商">
              <Input allowClear />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="model" label="底层模型">
              <Input allowClear placeholder="如：gpt-4o / qwen-max" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="version" label="版本">
              <Input allowClear />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="ownerUserId" label="责任人" tooltip="Agent 必须可追溯到人；按登录名、姓名或邮箱搜索">
              <PersonSelect placeholder="搜索并选择责任人" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="ownerOrgId" label="所属组织">
              <OrgTreeSelect placeholder="选择组织，可留空" />
            </Form.Item>
          </Col>
          <Col span={24}>
            <Form.Item name="description" label="描述">
              <Input.TextArea rows={2} maxLength={512} />
            </Form.Item>
          </Col>

          <Col span={24}>
            <Hint>凭据</Hint>
          </Col>
          <Col span={8}>
            <Form.Item
              name="credentialType"
              label="凭证类型"
              tooltip="CLIENT_SECRET 需绑定服务账号；JWT_BEARER / MTLS 需登记验签公钥；API_KEY 由平台签发"
            >
              <Select allowClear options={CREDENTIAL_OPTIONS} />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item
              name="serviceAccountId"
              label="复用的服务账号"
              tooltip="credentialType 为 CLIENT_SECRET / MTLS 时必填；按名称或 client_id 搜索"
            >
              <ServiceAccountSelect placeholder="选择要复用的服务账号" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="mtlsEnabled" label="启用 mTLS" valuePropName="checked" tooltip="credentialType=MTLS 时必须开启">
              <Switch />
            </Form.Item>
          </Col>
          <Col span={24}>
            <Form.Item name="publicKeyPem" label="验签公钥（PEM 或裸 Base64）" tooltip="仅 JWT_BEARER / MTLS 需要；编辑时留空表示不更换现有公钥">
              <Input.TextArea rows={3} className="nx-mono" placeholder={isEdit ? '留空表示保持不变' : '-----BEGIN PUBLIC KEY-----'} />
            </Form.Item>
          </Col>

          <Col span={24}>
            <Hint>治理：工具与数据域</Hint>
          </Col>
          <Col span={8}>
            <Form.Item name="trustLevel" label="信任级别">
              <Select allowClear options={TRUST_OPTIONS} />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="sandboxMode" label="高危操作强制人工确认" valuePropName="checked">
              <Switch />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="reviewIntervalDays" label="定期审查间隔（天）" tooltip="0 表示不做定期审查">
              <InputNumber style={{ width: '100%' }} min={0} max={3650} />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item
              name="allowedToolPatterns"
              label="工具白名单模式"
              tooltip="每行一条，支持 * 通配，如 crm:*；留空表示未限定（由黑名单与 RBAC 兜底）"
            >
              <Input.TextArea rows={4} className="nx-mono" placeholder={'crm:read\nhr:vacation:apply'} />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="deniedToolPatterns" label="工具黑名单模式" tooltip="每行一条，一票否决，优先级高于白名单">
              <Input.TextArea rows={4} className="nx-mono" placeholder={'*:delete\nbilling:*'} />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="requireHumanApprovalFor" label="需人工确认的工具/动作" tooltip="每行一条，命中后裁决为 APPROVAL_REQUIRED">
              <Input.TextArea rows={3} className="nx-mono" />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item
              name="dataScope"
              label="数据域（JSON）"
              tooltip="可访问的数据范围，结构由策略引擎解释，如 {&quot;orgIds&quot;:[12],&quot;rowFilter&quot;:&quot;region='CN'&quot;}"
              rules={[jsonRule('数据域', 'object')]}
            >
              <Input.TextArea rows={3} className="nx-mono" />
            </Form.Item>
          </Col>

          <Col span={24}>
            <Hint>预算与限流</Hint>
          </Col>
          <Col span={8}>
            <Form.Item
              name="maxConcurrency"
              label="最大并发"
              tooltip="同时在途的调用数上限：认证时占位，调用结束（含失败）即释放，占满后新的认证请求被拒绝并写入审计。作用于 Agent 断言认证路径；用 API Key 调用时按该 Key 自己的限额判定"
            >
              <InputNumber style={{ width: '100%' }} min={1} max={10000} />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="rateLimitPerMinute" label="每分钟调用上限" tooltip="0 表示不限">
              <InputNumber style={{ width: '100%' }} min={0} max={1000000} />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item
              name="dailyTokenBudget"
              label="每日 Token 预算（登记值）"
              tooltip="平台未接入 LLM 网关，拿不到每次调用的 Token 用量，因此该预算只登记供治理与审计参考，不做运行时拦截；0 表示不限"
            >
              <InputNumber style={{ width: '100%' }} min={0} />
            </Form.Item>
          </Col>
          <Col span={24}>
            <Hint>
              并发与每分钟上限在认证路径上实时生效；Token 预算只是登记值 —— 平台无法获知 Token 用量，不参与拦截。
            </Hint>
          </Col>

          <Col span={24}>
            <Hint>委派策略与生命周期</Hint>
          </Col>
          <Col span={8}>
            <Form.Item name="delegationEnabled" label="允许代表用户行动" valuePropName="checked" tooltip="关闭时任何委派给它的授权都无法行使">
              <Switch />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="delegationMaxLevel" label="委派链最大深度" tooltip="1 表示只接受直接委派，不允许再委派">
              <InputNumber style={{ width: '100%' }} min={1} max={5} />
            </Form.Item>
          </Col>
          <Col span={8}>
            {isEdit ? null : (
              <Form.Item name="lifecycleStage" label="初始生命周期阶段" tooltip="ACTIVE 只能通过生命周期审批进入">
                <Select
                  options={[
                    { label: 'DRAFT（草稿）', value: 'DRAFT' },
                    { label: 'REVIEW（审查中）', value: 'REVIEW' },
                  ]}
                />
              </Form.Item>
            )}
          </Col>
          <Col span={8}>
            <Form.Item name="decommissionAt" label="计划退役时间">
              <DatePicker style={{ width: '100%' }} showTime format="YYYY-MM-DD HH:mm:ss" />
            </Form.Item>
          </Col>
          <Col span={16}>
            <Form.Item
              name="roleIds"
              label="角色"
              tooltip="保存会按此列表全量替换该 Agent 的角色绑定（后端 PUT 语义），未勾选的角色会被解绑"
            >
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
        </Row>
      </Form>
    </Modal>
  );
}

/**
 * Agent 角色绑定。
 *
 * 与服务账号的"逐个授予"不同，Agent 的 POST /{id}/roles 是全量替换（传空列表即解绑全部），
 * 因此抽屉里的多选框回显当前绑定，保存即覆盖；逐行解绑走 DELETE。
 *
 * readOnly 一个开关管住保存与逐行解绑两侧：POST /{id}/roles 与 DELETE /{id}/roles/{roleId}
 * 要的是同一个 agent:write（回收单个角色绑定是「改这个账号的授权」，不是「删这个账号」，
 * 所以 ApiAccessRules 把那条 DELETE 显式登记成了 agent:write，而不是按动词推成 agent:delete）。
 * 两侧同码，就不该拆成两个开关：拆了只会让真正能解绑的人看不到解绑列。
 */
function AgentRolesDrawer({
  agent,
  roleOptions,
  readOnly,
  onClose,
  onChanged,
}: {
  agent: AgentRow | null;
  roleOptions: RoleOption[];
  readOnly: boolean;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [rows, setRows] = useState<SubjectRoleRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [selected, setSelected] = useState<number[]>([]);
  const [expireAt, setExpireAt] = useState<Dayjs | null>(null);
  const [reason, setReason] = useState('');
  const [saving, setSaving] = useState(false);

  const load = async (id: number) => {
    setLoading(true);
    try {
      const list = await get<SubjectRoleRow[]>(`${API}/${id}/roles`, undefined, { silent: true });
      setRows(list ?? []);
      setSelected((list ?? []).map((item) => item.roleId).filter((value) => value != null));
    } catch {
      setRows([]);
      setSelected([]);
      toastError('读取角色绑定失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (agent) {
      setExpireAt(null);
      setReason('');
      void load(agent.id);
    }
    // 只在切换 Agent 时重新拉取
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [agent?.id]);

  const save = async () => {
    if (!agent) {
      return;
    }
    setSaving(true);
    try {
      await post<SubjectRoleRow[]>(`${API}/${agent.id}/roles`, {
        roleIds: selected,
        expireAt: expireAt ? expireAt.format('YYYY-MM-DDTHH:mm:ss') : null,
        reason: reason.trim() === '' ? null : reason.trim(),
      });
      toastSuccess(`角色绑定已更新，当前 ${selected.length} 个角色`);
      await load(agent.id);
      onChanged();
    } catch {
      // 拦截器已提示
    } finally {
      setSaving(false);
    }
  };

  const unbind = async (roleId: number) => {
    if (!agent) {
      return;
    }
    await del<number>(`${API}/${agent.id}/roles/${roleId}`, { reason: '管理端解绑' });
    toastSuccess('已解绑');
    await load(agent.id);
    onChanged();
  };

  const columns: TableColumnsType<SubjectRoleRow> = [
    { title: '角色编码', dataIndex: 'roleCode', width: 170, render: (value) => <span className="nx-mono">{String(value ?? '-')}</span> },
    { title: '角色名称', dataIndex: 'roleName', width: 160 },
    { title: '来源', dataIndex: 'source', width: 100 },
    { title: '状态', dataIndex: 'status', width: 90, render: (value) => <StatusTag value={value == null ? null : String(value)} /> },
    {
      title: '到期时间',
      dataIndex: 'expireAt',
      width: 170,
      render: (value) => (value ? formatTime(String(value)) : <span className="nx-faint">长期</span>),
    },
  ];

  if (!readOnly) {
    columns.push({
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 90,
      render: (_: unknown, record: SubjectRoleRow) => (
        <ConfirmAction title="解绑该角色？" description="解绑立即生效，并写入审计。" onConfirm={() => unbind(record.roleId)}>
          解绑
        </ConfirmAction>
      ),
    });
  }

  return (
    <Drawer
      title={agent ? `角色绑定 · ${agent.name ?? agent.agentId ?? agent.id}` : '角色绑定'}
      size={780}
      open={agent !== null}
      onClose={onClose}
      destroyOnHidden
    >
      {readOnly ? null : (
        <>
          <div style={{ marginBottom: 12 }}>
            <Hint>
              保存会按下方所选角色全量替换该 Agent 的绑定（后端 POST /agents/&#123;id&#125;/roles 是替换语义），未勾选的角色将被解绑。
            </Hint>
          </div>
          <Toolbar>
            <Select
              mode="multiple"
              allowClear
              optionFilterProp="label"
              style={{ minWidth: 300, flex: 1 }}
              placeholder={roleOptions.length === 0 ? '无可读角色（缺少 role:read 权限）' : '选择角色'}
              value={selected}
              onChange={setSelected}
              options={roleOptions.map((role) => ({
                value: role.id,
                label: role.name ? `${role.code ?? role.id}（${role.name}）` : role.code ?? String(role.id),
              }))}
            />
            <DatePicker
              showTime
              format="YYYY-MM-DD HH:mm:ss"
              placeholder="绑定到期时间（可空）"
              value={expireAt}
              onChange={setExpireAt}
              disabledDate={(current) => current.isBefore(dayjs().startOf('day'))}
            />
            <Input
              allowClear
              placeholder="变更原因（写入审计）"
              style={{ width: 220 }}
              value={reason}
              onChange={(event) => setReason(event.target.value)}
            />
            <Button type="primary" loading={saving} onClick={() => void save()}>
              保存角色集合
            </Button>
          </Toolbar>
        </>
      )}
      <DataTable<SubjectRoleRow>
        source={{ records: rows, loading, pagination: false }}
        rowKey="id"
        columns={columns}
      />
    </Drawer>
  );
}

/** 生命周期事件轨迹：append-only 的治理证据，回答"谁在什么时候放行/暂停过它"。 */
function LifecycleDrawer({
  agent,
  canReview,
  onClose,
  onChanged,
}: {
  agent: AgentRow | null;
  canReview: boolean;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [rows, setRows] = useState<LifecycleEventRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [reviewing, setReviewing] = useState(false);

  const load = async (id: number) => {
    setLoading(true);
    try {
      const list = await get<LifecycleEventRow[]>(`${API}/${id}/lifecycle-events`, { limit: 100 }, { silent: true });
      setRows(list ?? []);
    } catch {
      setRows([]);
      toastError('读取生命周期事件失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (agent) {
      void load(agent.id);
    }
    // 只在切换 Agent 时重新拉取
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [agent?.id]);

  const recordReview = async () => {
    if (!agent) {
      return;
    }
    setReviewing(true);
    try {
      await post<AgentRow>(`${API}/${agent.id}/transition`, { action: 'REVIEW', reason: '管理端记录定期审查' });
      toastSuccess('已记录一次审查');
      await load(agent.id);
      onChanged();
    } catch {
      // 拦截器已提示
    } finally {
      setReviewing(false);
    }
  };

  const columns: TableColumnsType<LifecycleEventRow> = [
    { title: '时间', dataIndex: 'createdAt', width: 170, render: (value) => (value ? formatTime(String(value)) : '-') },
    {
      title: '事件',
      dataIndex: 'eventType',
      width: 130,
      render: (value) => EVENT_MAP[String(value)] ?? String(value ?? '-'),
    },
    {
      title: '阶段变化',
      dataIndex: 'toStage',
      width: 190,
      render: (_: unknown, record) => (
        <Space size={4}>
          <StatusTag value={record.fromStage} map={STAGE_MAP} />
          <span className="nx-faint">→</span>
          <StatusTag value={record.toStage} map={STAGE_MAP} />
        </Space>
      ),
    },
    { title: '原因', dataIndex: 'reason', width: 220 },
    { title: '操作人', dataIndex: 'operator', width: 130 },
  ];

  return (
    <Drawer
      title={agent ? `生命周期轨迹 · ${agent.name ?? agent.agentId ?? agent.id}` : '生命周期轨迹'}
      size={880}
      open={agent !== null}
      onClose={onClose}
      destroyOnHidden
      extra={
        canReview && agent?.lifecycleStage !== 'DECOMMISSIONED' ? (
          <Button size="small" loading={reviewing} onClick={() => void recordReview()}>
            记录一次审查
          </Button>
        ) : null
      }
    >
      {agent ? (
        <div style={{ marginBottom: 12 }}>
          <KeyValue
            columns={3}
            items={[
              { label: '当前阶段', value: <StatusTag value={agent.lifecycleStage} map={STAGE_MAP} /> },
              { label: '状态', value: <StatusTag value={agent.status} /> },
              {
                label: '下次审查截止',
                value: agent.reviewDueAt ? (
                  <Space size={6}>
                    {formatTime(agent.reviewDueAt)}
                    {agent.reviewOverdue ? <StatusTag value="OVERDUE" map={{ OVERDUE: { text: '已逾期', color: 'error' } }} /> : null}
                  </Space>
                ) : null,
              },
            ]}
          />
        </div>
      ) : null}
      <DataTable<LifecycleEventRow>
        source={{ records: rows, loading, pagination: false }}
        rowKey="id"
        columns={columns}
      />
    </Drawer>
  );
}

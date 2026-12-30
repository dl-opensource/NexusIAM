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
import { del, get, patch, post, put, type PageResult } from '@/api/client';
import { CrudPage, type CrudConfig } from '@/components/CrudPage';
import { DataTable } from '@/components/DataTable';
import { OrgTreeSelect } from '@/components/OrgTreeSelect';
import { PersonSelect } from '@/components/PersonSelect';
import { ConfirmAction, Hint, KeyValue, StatusTag, TagList, Toolbar } from '@/components/ui';
import { toastError, toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';

const API = '/api/v1/service-accounts';

interface ServiceAccountRow {
  id: number;
  clientId?: string;
  name?: string;
  description?: string;
  kind?: string;
  ownerUserId?: number;
  ownerUserName?: string;
  ownerOrgId?: number;
  environment?: string;
  secretConfigured?: boolean;
  secretLastRotated?: string;
  rotationPolicyDays?: number;
  rotationWarnDays?: number;
  rotationDueAt?: string;
  rotationOverdue?: boolean;
  rotationWarning?: boolean;
  keyPairType?: string;
  publicKeyFingerprint?: string;
  mtlsEnabled?: boolean;
  mtlsCaFingerprint?: string;
  ipAllowList?: string[];
  maxTokenTtlSeconds?: number;
  scopes?: string[];
  expiresAt?: string;
  expired?: boolean;
  lastUsedAt?: string;
  lastUsedIp?: string;
  status?: string;
  usable?: boolean;
  roleCodes?: string[];
  permissionCodes?: string[];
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

interface ServiceAccountSecret {
  id?: number;
  clientId?: string;
  clientSecret?: string;
  secretFingerprint?: string;
  rotatedAt?: string;
  rotationDueAt?: string;
  expiresAt?: string;
}

interface CreatedServiceAccount {
  serviceAccount?: ServiceAccountRow;
  secret?: ServiceAccountSecret;
}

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
  record?: ServiceAccountRow;
  roleIds: number[];
}

type FormValues = Record<string, unknown>;

const KIND_OPTIONS = [
  { label: 'SERVICE（业务服务）', value: 'SERVICE' },
  { label: 'CICD（构建流水线）', value: 'CICD' },
  { label: 'SCRIPT（脚本）', value: 'SCRIPT' },
  { label: 'WORKLOAD（工作负载）', value: 'WORKLOAD' },
  { label: 'BOT（机器人）', value: 'BOT' },
];

const STATUS_OPTIONS = [
  { label: '活跃', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
  { label: '过期', value: 'EXPIRED' },
  { label: '吊销', value: 'REVOKED' },
];

const KEY_PAIR_OPTIONS = [
  { label: 'SYMMETRIC（对称密钥）', value: 'SYMMETRIC' },
  { label: 'RSA', value: 'RSA' },
  { label: 'SM2（国密）', value: 'SM2' },
];

function emptyToNull(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  return value.trim() === '' ? null : value;
}

/** 每行一个条目的文本域 → 后端要的字符串数组（scope、IP 白名单）。 */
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

function secretEntry(secret: ServiceAccountSecret): SecretEntry | null {
  if (!secret.clientSecret) {
    return null;
  }
  return {
    label: `客户端密钥 · ${secret.clientId ?? ''}`,
    secret: secret.clientSecret,
    meta: [
      { label: '密钥指纹', value: secret.secretFingerprint },
      { label: '签发 / 轮换时间', value: secret.rotatedAt ? formatTime(secret.rotatedAt) : null },
      { label: '下次轮换截止', value: secret.rotationDueAt ? formatTime(secret.rotationDueAt) : null },
      { label: '账号过期时间', value: secret.expiresAt ? formatTime(secret.expiresAt) : '永不过期' },
    ],
  };
}

/**
 * 服务账号：机器对机器身份的入口，也是 Agent 复用密钥材料的载体。
 *
 * <p>新增/编辑没有交给 CrudPage 的内置表单：一是创建响应里的明文密钥必须当场展示（内置表单会把它丢掉），
 * 二是后端 PUT 会用请求里的 roleIds 全量替换角色绑定，而 DTO 默认值是非空空集合 —— 不带上当前绑定就等于清空。</p>
 */
export default function ServiceAccountsPage() {
  const { hasPermission } = useSession();
  const reloadRef = useRef<() => void>(() => {});
  const [roleOptions, setRoleOptions] = useState<RoleOption[]>([]);
  const [editing, setEditing] = useState<EditingState | null>(null);
  const [binding, setBinding] = useState<ServiceAccountRow | null>(null);
  const [secret, setSecret] = useState<SecretView | null>(null);

  useEffect(() => {
    // 角色下拉属于 role 模块，只有 service-account:write 而没有 role:read 的管理员这里会 403，静默降级
    get<PageResult<RoleOption>>('/api/v1/roles', { pageNum: 1, pageSize: 200 }, { silent: true })
      .then((page) => setRoleOptions(page?.records ?? []))
      .catch(() => setRoleOptions([]));
  }, []);

  const openEdit = async (record: ServiceAccountRow) => {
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

  const rotateSecret = async (record: ServiceAccountRow) => {
    const result = await post<ServiceAccountSecret>(`${API}/${record.id}/rotate-secret`, {
      reason: '管理端轮换客户端密钥',
    });
    const entry = secretEntry(result ?? {});
    if (!entry) {
      toastSuccess('已提交轮换，但本次响应未返回明文');
      return;
    }
    setSecret({
      title: '新的客户端密钥（只显示一次）',
      note: '旧密钥已立即失效且没有宽限期。明文只在本次响应中出现一次，服务端仅保存租户密钥加密后的密文，关闭后需要重新走「显示密钥」并留下审计记录才能再次取回。',
      entries: [entry],
    });
  };

  const revealSecret = async (record: ServiceAccountRow) => {
    const result = await post<ServiceAccountSecret>(`${API}/${record.id}/reveal-secret`);
    const entry = secretEntry(result ?? {});
    if (!entry) {
      toastSuccess('该服务账号尚未配置客户端密钥');
      return;
    }
    setSecret({
      title: '当前客户端密钥明文',
      note: '本次查看已写入一条 SECRET_REVEALED 审计记录。明文只在本次响应中出现，请立即写入机密保管系统；若怀疑已泄露请改用"轮换密钥"。',
      entries: [entry],
    });
  };

  const changeStatus = async (record: ServiceAccountRow, status: string) => {
    await patch<void>(`${API}/${record.id}/status`, {
      status,
      reason: status === 'DISABLED' ? '管理端停用' : '管理端启用',
    });
    toastSuccess(status === 'DISABLED' ? '已停用' : '已启用');
  };

  const config: CrudConfig<ServiceAccountRow> = {
    title: '服务账号',
    description: '面向机器与服务的非人类身份（等同 OIDC client），持有客户端密钥、scope 与角色绑定',
    api: API,
    permission: { delete: 'service-account:delete' },
    columns: [
      { title: 'Client ID', dataIndex: 'clientId', width: 220, mono: true },
      { title: '名称', dataIndex: 'name', width: 170 },
      { title: '类型', dataIndex: 'kind', width: 100 },
      { title: '环境', dataIndex: 'environment', width: 90 },
      { title: '责任人', dataIndex: 'ownerUserName', width: 120 },
      {
        title: '密钥',
        dataIndex: 'secretConfigured',
        width: 90,
        render: (value) => (value === true ? '已配置' : <span className="nx-faint">未配置</span>),
      },
      {
        title: '下次轮换截止',
        dataIndex: 'rotationDueAt',
        width: 190,
        render: (value, record) => (
          <Space size={6}>
            <span style={{ whiteSpace: 'nowrap' }}>{value ? formatTime(String(value)) : '-'}</span>
            {record.rotationOverdue ? (
              <StatusTag value="OVERDUE" map={{ OVERDUE: { text: '已逾期', color: 'error' } }} />
            ) : record.rotationWarning ? (
              <StatusTag value="EXPIRING" />
            ) : null}
          </Space>
        ),
      },
      { title: 'Scope', dataIndex: 'scopes', width: 200, render: (value) => <TagList values={value as string[] | undefined} max={3} /> },
      { title: '角色', dataIndex: 'roleCodes', width: 180, render: (value) => <TagList values={value as string[] | undefined} max={3} /> },
      { title: '最近使用', dataIndex: 'lastUsedAt', width: 170, time: true },
      { title: '过期时间', dataIndex: 'expiresAt', width: 170, time: true },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
    ],
    filters: [
      { name: 'kind', label: '账号类型', type: 'select', options: KIND_OPTIONS, width: 150 },
      { name: 'environment', label: '环境', width: 120 },
      { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, width: 120 },
      { name: 'clientId', label: 'Client ID', width: 200 },
    ],
    toolbarExtra: (context) => {
      // CrudPage 自己持有表格，页面内的表单保存后需要借它刷新列表
      reloadRef.current = context.reload;
      return context.hasPermission('service-account:write') ? (
        <Button type="primary" onClick={() => setEditing({ mode: 'create', roleIds: [] })}>
          新增服务账号
        </Button>
      ) : null;
    },
    actions: [
      {
        key: 'edit',
        label: '编辑',
        permission: 'service-account:write',
        run: (record) => void openEdit(record),
      },
      {
        key: 'roles',
        label: '角色',
        run: (record) => setBinding(record),
      },
      {
        key: 'rotate',
        label: '轮换密钥',
        permission: 'service-account:write',
        danger: true,
        confirm: {
          title: '轮换该服务账号的客户端密钥？',
          description: '旧密钥立即失效且没有宽限期，仍在使用旧密钥的调用方会立刻认证失败。新明文只返回一次。',
        },
        run: (record) => rotateSecret(record),
      },
      {
        key: 'reveal',
        label: '显示密钥',
        permission: 'service-account:write',
        confirm: {
          title: '查看当前密钥明文？',
          description: '密文可解，这是丢失凭据后的唯一找回途径；每次查看都会留下一条 SECRET_REVEALED 审计记录。',
        },
        visible: (record) => record.secretConfigured === true,
        run: (record) => revealSecret(record),
      },
      {
        key: 'disable',
        label: '停用',
        permission: 'service-account:write',
        danger: true,
        confirm: {
          title: '停用该服务账号？',
          description: '立即在认证路径生效，但保留数据与角色绑定以便恢复；停用不是删除。',
        },
        visible: (record) => record.status === 'ACTIVE',
        run: (record) => changeStatus(record, 'DISABLED'),
      },
      {
        key: 'enable',
        label: '启用',
        permission: 'service-account:write',
        confirm: { title: '重新启用该服务账号？' },
        visible: (record) => record.status === 'DISABLED',
        run: (record) => changeStatus(record, 'ACTIVE'),
      },
      {
        key: 'force-delete',
        label: '强制删除',
        permission: 'service-account:delete',
        danger: true,
        // 刻意不做 visible 收窄：行 VO 既不带生效 API Key 数、也不带被 Agent 引用数，
        // 前端无从判断哪一行会被后端 CONFLICT 拒绝，藏错一行会让该行无法删除。
        // 内置「删除」保持原样（force=false）：干净记录走它，被拒后错误提示里的 force=true 在这里有对应入口。
        confirm: {
          title: '强制删除该服务账号？',
          description:
            '将同时吊销该服务账号名下所有生效中的 API Key，然后删除该账号。引用它的 Agent 不会被一并注销或删除，但复用其客户端密钥的 Agent 会立即无法认证，请先确认影响面。此操作不可撤销。',
        },
        run: async (record) => {
          // 第二个参数是查询参数：DELETE /api/v1/service-accounts/{id}?force=true
          await del<void>(`${API}/${record.id}`, { force: true });
          toastSuccess('服务账号已强制删除，名下 API Key 已吊销');
        },
      },
    ],
    detailExtra: (record) => [
      { label: '主键 ID', value: record.id },
      { label: '可用于认证', value: record.usable ? '是' : '否' },
      { label: '描述', value: record.description },
      { label: '上次密钥轮换', value: record.secretLastRotated ? formatTime(record.secretLastRotated) : null },
      { label: '轮换策略（天）', value: record.rotationPolicyDays },
      { label: '轮换预警（天）', value: record.rotationWarnDays },
      { label: '密钥对类型', value: record.keyPairType },
      { label: '公钥指纹', value: record.publicKeyFingerprint },
      { label: 'mTLS', value: record.mtlsEnabled ? '启用' : '未启用' },
      { label: 'mTLS CA 指纹', value: record.mtlsCaFingerprint },
      { label: 'IP 白名单', value: <TagList values={record.ipAllowList} max={6} /> },
      { label: 'Token 最大 TTL（秒，登记值）', value: record.maxTokenTtlSeconds },
      { label: '已过期', value: record.expired ? '是' : '否' },
      { label: '最近使用来源 IP', value: record.lastUsedIp },
      { label: '生效权限点', value: <TagList values={record.permissionCodes} max={8} /> },
      { label: '所属组织 ID', value: record.ownerOrgId },
      { label: '责任人 ID', value: record.ownerUserId },
      { label: '创建人', value: record.createdBy },
      { label: '创建时间', value: record.createdAt ? formatTime(record.createdAt) : null },
      { label: '更新时间', value: record.updatedAt ? formatTime(record.updatedAt) : null },
    ],
  };

  return (
    <>
      <CrudPage<ServiceAccountRow> {...config} />
      <ServiceAccountFormModal
        state={editing}
        roleOptions={roleOptions}
        onCancel={() => setEditing(null)}
        onSaved={(view) => {
          setEditing(null);
          reloadRef.current();
          if (view) {
            setSecret(view);
          }
        }}
      />
      <ServiceAccountRolesDrawer
        account={binding}
        roleOptions={roleOptions}
        readOnly={!hasPermission('service-account:write')}
        onClose={() => setBinding(null)}
        onChanged={() => reloadRef.current()}
      />
      <SecretModal view={secret} onClose={() => setSecret(null)} />
    </>
  );
}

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

function initialValues(state: EditingState | null): FormValues {
  if (!state) {
    return {};
  }
  if (state.mode === 'create') {
    return { kind: 'SERVICE', keyPairType: 'SYMMETRIC', generateSecret: true, mtlsEnabled: false, roleIds: [] };
  }
  const record = state.record;
  return {
    clientId: record?.clientId,
    name: record?.name,
    description: record?.description,
    kind: record?.kind,
    environment: record?.environment,
    ownerUserId: record?.ownerUserId,
    ownerOrgId: record?.ownerOrgId,
    rotationPolicyDays: record?.rotationPolicyDays,
    rotationWarnDays: record?.rotationWarnDays,
    keyPairType: record?.keyPairType,
    mtlsEnabled: record?.mtlsEnabled === true,
    mtlsCaFingerprint: record?.mtlsCaFingerprint,
    maxTokenTtlSeconds: record?.maxTokenTtlSeconds,
    ipAllowList: (record?.ipAllowList ?? []).join('\n'),
    scopes: (record?.scopes ?? []).join('\n'),
    expiresAt: record?.expiresAt ? dayjs(record.expiresAt) : undefined,
    roleIds: state.roleIds,
  };
}

function toBody(values: FormValues, state: EditingState): Record<string, unknown> {
  const body: Record<string, unknown> = {
    name: values.name,
    description: emptyToNull(values.description),
    kind: emptyToNull(values.kind),
    environment: emptyToNull(values.environment),
    ownerUserId: values.ownerUserId ?? null,
    ownerOrgId: values.ownerOrgId ?? null,
    rotationPolicyDays: values.rotationPolicyDays ?? null,
    rotationWarnDays: values.rotationWarnDays ?? null,
    keyPairType: emptyToNull(values.keyPairType),
    publicKeyPem: emptyToNull(values.publicKeyPem),
    mtlsEnabled: values.mtlsEnabled === true,
    mtlsCaFingerprint: emptyToNull(values.mtlsCaFingerprint),
    ipAllowList: toLines(values.ipAllowList),
    scopes: toLines(values.scopes),
    maxTokenTtlSeconds: values.maxTokenTtlSeconds ?? null,
    expiresAt: toIso(values.expiresAt),
    roleIds: Array.isArray(values.roleIds) ? values.roleIds : [],
  };
  // client_id 是对外契约：新增时可留空由平台生成，编辑时原样回传，后端只在与库中不一致时拒绝
  body.clientId = emptyToNull(values.clientId);
  if (state.mode === 'create') {
    body.generateSecret = values.generateSecret === true;
  }
  return body;
}

function ServiceAccountFormModal({
  state,
  roleOptions,
  onCancel,
  onSaved,
}: {
  state: EditingState | null;
  roleOptions: RoleOption[];
  onCancel: () => void;
  /** 保存成功后关闭表单并刷新列表；新增时把只出现一次的明文密钥交给页面展示 */
  onSaved: (view: SecretView | null) => void;
}) {
  const [form] = Form.useForm<FormValues>();
  const [saving, setSaving] = useState(false);
  const isEdit = state?.mode === 'edit';

  /**
   * 打开弹窗时把表单 store 对齐到本次应该有的值。
   *
   * <p>刻意不给 {@code <Form initialValues>}：FormStore 由 useForm() 持有、活在本组件里，Modal 的
   * destroyOnHidden 只销毁 {@code <Form>} 而不销毁它，rc-field-form 的 destroyForm 也只清 store、
   * 从不清 initialValues。而 rc-dialog 重开弹窗时 animatedVisible 是由 useEffect 在渲染**之后**才
   * 置位的（DialogWrap 在此之前直接 return null），所以 {@code <Form>} 比本 effect 晚一个 commit
   * 挂载：本 effect 先 resetFields() 把 store 填成**上一次**的 initialValues，随后挂载执行的
   * merge(新值, store) 又让旧 store 覆盖新值 —— 表现就是「编辑某行 → 关闭 → 点新增」时新增窗口里
   * 是上一行的数据，点保存会把上一行的配置写进一条新建的记录。</p>
   *
   * <p>让 FormStore 的 initialValues 恒为 {}、本次的值一律用 setFieldsValue 显式写入之后，结果与
   * 挂载时序无关。用 useLayoutEffect 而非 useEffect：后者在绘制后才跑，会闪一帧旧数据。
   * state 引用变化同样会触发这里，所以在关闭动画未结束、Form 尚未卸载时就切换到另一行也能对齐。</p>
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
    setSaving(true);
    try {
      const body = toBody(values, state);
      if (state.mode === 'create') {
        const created = await post<CreatedServiceAccount>(API, body);
        toastSuccess('服务账号已创建');
        const entry = secretEntry(created?.secret ?? {});
        onSaved(
          entry
            ? {
                title: '客户端密钥（只显示一次）',
                note: '明文只在本次响应中出现一次，服务端仅保存租户密钥加密后的密文。请立即复制并写入调用方的机密保管系统，关闭后需要走「显示密钥」并留下审计记录才能再次取回。',
                entries: [entry],
              }
            : null,
        );
      } else {
        await put<ServiceAccountRow>(`${API}/${state.record?.id}`, body);
        toastSuccess('已保存');
        onSaved(null);
      }
    } catch {
      // 拦截器已提示，保留表单内容让用户改完重试
    } finally {
      setSaving(false);
    }
  };

  const roleSelect = (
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
  );

  return (
    <Modal
      title={isEdit ? `编辑服务账号 · ${state?.record?.clientId ?? ''}` : '新增服务账号'}
      open={state !== null}
      onCancel={onCancel}
      onOk={() => void submit()}
      confirmLoading={saving}
      okText="保存"
      cancelText="取消"
      width={860}
      destroyOnHidden
      mask={{ closable: false }}
    >
      {/* 不给 initialValues：FormStore 自己会存一份，而 destroyForm 清 store 时不清它，
          留着就会在下次打开时被 merge 回来（详见上面 useLayoutEffect 的说明）。
          值统一由那个 effect 用 setFieldsValue 写入。关闭时那次 resetFields 负责清空 store。 */}
      <Form form={form} layout="vertical">
        <Row gutter={16}>
          <Col span={12}>
            <Form.Item
              name="clientId"
              label="Client ID"
              tooltip="等同 OIDC client_id，创建后不可修改；留空由平台生成"
              rules={[{ pattern: /^[A-Za-z0-9._-]*$/, message: '只允许字母、数字、点、下划线与短横线' }]}
            >
              <Input allowClear disabled={isEdit} className="nx-mono" placeholder="留空自动生成" />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="name" label="名称" rules={[{ required: true, message: '请填写名称' }]}>
              <Input allowClear placeholder="如：订单结算服务" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="kind" label="账号类型">
              <Select allowClear options={KIND_OPTIONS} />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="environment" label="环境" tooltip="如 PROD / STAGING / DEV，仅用于检索与巡检">
              <Input allowClear />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item
              name="maxTokenTtlSeconds"
              label="Token 最大 TTL（秒，登记值）"
              tooltip="平台不给服务账号签发令牌：它的 client_secret 不进 OAuth2 令牌端点，运行时只接受属主为本账号的 API Key 与名下 Agent 的 JWT 断言。因此该 TTL 只登记供治理与审计参考，不做运行时拦截；真正到期的是「账号过期时间」与 API Key 自己的有效期"
            >
              <InputNumber style={{ width: '100%' }} min={0} max={86400} />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="ownerUserId" label="责任人" tooltip="机器身份也必须可追溯到人；按登录名、姓名或邮箱搜索">
              <PersonSelect placeholder="搜索并选择责任人" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="ownerOrgId" label="所属组织">
              <OrgTreeSelect placeholder="选择组织，可留空" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="expiresAt" label="账号过期时间" tooltip="留空表示永不过期">
              <DatePicker style={{ width: '100%' }} showTime format="YYYY-MM-DD HH:mm:ss" />
            </Form.Item>
          </Col>
          <Col span={24}>
            <Form.Item name="description" label="描述">
              <Input.TextArea rows={2} maxLength={512} />
            </Form.Item>
          </Col>

          <Col span={24}>
            <Hint>密钥与轮换</Hint>
          </Col>
          {isEdit ? null : (
            <Col span={8}>
              <Form.Item
                name="generateSecret"
                label="同时生成客户端密钥"
                valuePropName="checked"
                tooltip="关闭则创建后需通过「轮换密钥」签发；开启时明文只在创建响应里出现一次"
              >
                <Switch />
              </Form.Item>
            </Col>
          )}
          <Col span={8}>
            <Form.Item name="rotationPolicyDays" label="强制轮换周期（天）" tooltip="0 表示不强制；留空使用平台默认策略">
              <InputNumber style={{ width: '100%' }} min={0} max={3650} />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="rotationWarnDays" label="轮换预警提前（天）">
              <InputNumber style={{ width: '100%' }} min={0} max={365} />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="keyPairType" label="密钥对类型">
              <Select allowClear options={KEY_PAIR_OPTIONS} />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="mtlsEnabled" label="启用 mTLS" valuePropName="checked">
              <Switch />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="mtlsCaFingerprint" label="mTLS CA 指纹">
              <Input allowClear className="nx-mono" />
            </Form.Item>
          </Col>
          <Col span={24}>
            <Form.Item
              name="publicKeyPem"
              label="验签公钥（PEM）"
              tooltip="RSA / SM2 密钥对类型需要登记公钥；编辑时留空表示不更换现有公钥"
            >
              <Input.TextArea rows={3} className="nx-mono" placeholder={isEdit ? '留空表示保持不变' : '-----BEGIN PUBLIC KEY-----'} />
            </Form.Item>
          </Col>

          <Col span={24}>
            <Hint>授权范围</Hint>
          </Col>
          <Col span={12}>
            <Form.Item name="scopes" label="允许的 OAuth2 scope" tooltip="每行一条，留空表示不限定">
              <Input.TextArea rows={3} className="nx-mono" placeholder={'openid\nprofile'} />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="ipAllowList" label="来源 IP 白名单（CIDR）" tooltip="每行一条，留空表示不限制来源">
              <Input.TextArea rows={3} className="nx-mono" placeholder={'10.0.0.0/8\n192.168.1.0/24'} />
            </Form.Item>
          </Col>
          <Col span={24}>
            <Form.Item
              name="roleIds"
              label="角色"
              tooltip="保存会按此列表全量替换该服务账号的角色绑定（后端 PUT 语义），且绑定到期时间会被重置为长期"
            >
              {roleSelect}
            </Form.Item>
          </Col>
        </Row>
      </Form>
    </Modal>
  );
}

/**
 * 服务账号角色绑定。
 *
 * POST /{id}/roles 是"逐个授予"（空列表会被后端拒绝），因此这里像用户组成员一样做增量添加；
 * 回收走 DELETE /{id}/roles/{roleId}。要一次性重置整套角色请用编辑表单里的角色字段。
 */
function ServiceAccountRolesDrawer({
  account,
  roleOptions,
  readOnly,
  onClose,
  onChanged,
}: {
  account: ServiceAccountRow | null;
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
    } catch {
      setRows([]);
      toastError('读取角色绑定失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (account) {
      setSelected([]);
      setExpireAt(null);
      setReason('');
      void load(account.id);
    }
    // 只在切换服务账号时重新拉取
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [account?.id]);

  const bind = async () => {
    if (!account || selected.length === 0) {
      return;
    }
    setSaving(true);
    try {
      await post<SubjectRoleRow[]>(`${API}/${account.id}/roles`, {
        roleIds: selected,
        expireAt: expireAt ? expireAt.format('YYYY-MM-DDTHH:mm:ss') : null,
        reason: reason.trim() === '' ? null : reason.trim(),
      });
      toastSuccess(`已授予 ${selected.length} 个角色`);
      setSelected([]);
      await load(account.id);
      onChanged();
    } catch {
      // 拦截器已提示
    } finally {
      setSaving(false);
    }
  };

  const unbind = async (roleId: number) => {
    if (!account) {
      return;
    }
    await del<number>(`${API}/${account.id}/roles/${roleId}`, { reason: '管理端解绑' });
    toastSuccess('已解绑');
    await load(account.id);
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
    { title: '绑定时间', dataIndex: 'createdAt', width: 170, render: (value) => (value ? formatTime(String(value)) : '-') },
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
      title={account ? `角色绑定 · ${account.name ?? account.clientId ?? account.id}` : '角色绑定'}
      size={820}
      open={account !== null}
      onClose={onClose}
      destroyOnHidden
    >
      {readOnly ? null : (
        <>
          <div style={{ marginBottom: 12 }}>
            <Hint>
              这里是增量授予：所选角色会追加到现有绑定上（后端拒绝空列表）。要一次性重置整套角色，请用列表页的「编辑」表单。
            </Hint>
          </div>
          <Toolbar>
            <Select
              mode="multiple"
              allowClear
              optionFilterProp="label"
              style={{ minWidth: 300, flex: 1 }}
              placeholder={roleOptions.length === 0 ? '无可读角色（缺少 role:read 权限）' : '选择要授予的角色'}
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
              style={{ width: 200 }}
              value={reason}
              onChange={(event) => setReason(event.target.value)}
            />
            <Button type="primary" loading={saving} disabled={selected.length === 0} onClick={() => void bind()}>
              授予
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

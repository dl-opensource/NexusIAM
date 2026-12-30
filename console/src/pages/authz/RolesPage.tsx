import { useEffect, useMemo, useState, type Key } from 'react';
import { Button, Drawer, Empty, Input, Space, Tag, Tree, type TreeDataNode } from 'antd';
import { del, get, patch, put, reasonOf, type PageResult } from '@/api/client';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { AppSelect, RoleCsvSelect, RoleIdOrCodeTags } from '@/components/EntitySelects';
import { isForbidden } from '@/components/optionSource';
import { OrgTreeSelect } from '@/components/OrgTreeSelect';
import { Hint, StatusTag, TagList, Toolbar } from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastSuccess } from '@/store/feedback';
import { formatTime } from '@/utils/format';

interface RoleRow {
  id: number;
  code?: string;
  name?: string;
  description?: string;
  type?: string;
  scopeType?: string;
  scopeId?: number;
  appId?: number;
  inheritRoleIds?: number[];
  mutuallyExclusive?: string[];
  maxMembers?: number;
  riskLevel?: string;
  reviewIntervalDays?: number;
  status?: string;
  builtin?: boolean;
  platform?: boolean;
  memberCount?: number;
  createdBy?: string;
  createdAt?: string;
  updatedAt?: string;
}

/** com.nexusiam.authz.vo.PermissionTreeVO */
interface PermissionTreeModule {
  module?: string;
  total?: number;
  resources?: {
    resource?: string;
    total?: number;
    permissions?: { id: number; code?: string; name?: string; builtin?: boolean }[];
  }[];
}

/** com.nexusiam.authz.service.RoleService.BindingDiff，元素是权限编码 */
interface BindingDiff {
  granted?: string[];
  revoked?: string[];
}

/** com.nexusiam.authz.vo.SubjectRoleVO 中角色详情抽屉用到的字段 */
interface RoleSubject {
  id: number;
  subjectType?: string;
  subjectId?: number;
  subjectName?: string;
  orgId?: number;
  source?: string;
  effectiveAt?: string;
  expireAt?: string;
  status?: string;
}

const TYPE_OPTIONS = [
  { label: '系统角色', value: 'SYSTEM' },
  { label: '自定义角色', value: 'CUSTOM' },
  { label: '应用角色', value: 'APP' },
];

const SCOPE_OPTIONS = [
  { label: '全租户生效', value: 'TENANT' },
  { label: '限定组织范围', value: 'ORG' },
  { label: '限定应用范围', value: 'APP' },
];

const RISK_OPTIONS = [
  { label: '低风险', value: 'LOW' },
  { label: '中风险', value: 'MEDIUM' },
  { label: '高风险', value: 'HIGH' },
  { label: '严重', value: 'CRITICAL' },
];

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
];

const SUBJECT_TYPE_TEXT: Record<string, string> = {
  USER: '用户',
  GROUP: '用户组',
  ORG: '组织',
  SERVICE_ACCOUNT: '服务账号',
  AGENT: 'Agent',
  ROLE: '角色',
};

const SOURCE_TEXT: Record<string, string> = {
  MANUAL: '手动授予',
  RULE: '规则命中',
  APPROVAL: '审批授予',
  SYNC: '同步写入',
};

/** 逗号串 → 数字数组；空串必须变成空数组，否则后端会把"清空"当成"不修改"。 */
function toIdList(value: unknown): number[] {
  if (typeof value !== 'string') {
    return [];
  }
  return value
    .split(/[,;\s]+/)
    .map((part) => part.trim())
    .filter((part) => part !== '')
    .map(Number)
    .filter((id) => Number.isFinite(id));
}

/** 数组或分隔串 → 字符串数组，后端 SubjectTypes.splitTokens 接受同样的分隔符。 */
function toTokenList(value: unknown): string[] {
  const parts = Array.isArray(value)
    ? value.map((item) => String(item))
    : typeof value === 'string'
      ? value.split(/[,;\s]+/)
      : [];
  return parts.map((part) => part.trim()).filter((part) => part !== '');
}

const fields: CrudField[] = [
  {
    name: 'code',
    label: '角色编码',
    required: true,
    readonlyOnEdit: true,
    placeholder: '如 FINANCE_APPROVER',
    tooltip: '授权策略与主体绑定都按编码引用角色，内置角色的编码不可修改',
  },
  { name: 'name', label: '角色名称', required: true },
  {
    name: 'type',
    label: '角色类型',
    type: 'select',
    options: TYPE_OPTIONS,
    initialValue: 'CUSTOM',
    tooltip: '内置角色的类型不可修改',
  },
  { name: 'scopeType', label: '作用域', type: 'select', options: SCOPE_OPTIONS, initialValue: 'TENANT' },
  {
    name: 'scopeId',
    label: '限定组织',
    component: <OrgTreeSelect />,
    tooltip: '仅作用域为「限定组织范围」时填写；其余作用域下这一项提交前会被丢掉',
  },
  {
    name: 'appId',
    label: '所属应用',
    component: <AppSelect platform />,
    tooltip:
      '角色类型为 APP 或作用域为 APP 时必填。角色只能绑定同一应用命名空间下的权限码，'
      + '跨应用绑定后端会指名拒绝；IAM 平台自身的角色选「IAM 平台自身（app_id = 0）」',
  },
  { name: 'riskLevel', label: '风险等级', type: 'select', options: RISK_OPTIONS, initialValue: 'LOW' },
  {
    name: 'status',
    label: '状态',
    type: 'select',
    options: STATUS_OPTIONS,
    initialValue: 'ACTIVE',
    tooltip: '系统内置角色不可停用，不需要时不分配即可；停用自定义角色会立即从权限计算中失效',
  },
  { name: 'maxMembers', label: '最大成员数', type: 'number', initialValue: 0, tooltip: '0 表示不限' },
  {
    name: 'reviewIntervalDays',
    label: '审查间隔（天）',
    type: 'number',
    initialValue: 0,
    tooltip: '0 表示不做定期访问审查',
  },
  {
    name: 'inheritRoleIds',
    label: '继承角色',
    span: 24,
    component: <RoleCsvSelect />,
    tooltip: '被继承角色的权限自动向上合并；不能继承自己或形成环，后端会指名拒绝',
  },
  {
    name: 'mutuallyExclusive',
    label: '互斥角色',
    span: 24,
    component: <RoleIdOrCodeTags />,
    tooltip:
      '职责分离约束：同一主体不能同时持有互斥角色。可以从清单里按 ID 或按编码选，'
      + '也可以直接输入——后端两种写法都收，且允许先写约束、后建角色',
  },
  { name: 'description', label: '描述', type: 'textarea', span: 24 },
];

/**
 * 角色管理。
 *
 * 权限绑定不并入编辑表单：一个角色可能关联上百个权限点，用逗号串维护既不易读也容易误删，
 * 因此单独做成「配权限」抽屉，用权限树勾选后全量替换。
 */
export default function RolesPage() {
  const [binding, setBinding] = useState<RoleRow | null>(null);

  const config: CrudConfig<RoleRow> = {
    title: '角色',
    description: '权限点的集合与授权的基本单位，支持继承、职责分离互斥与风险分级',
    api: '/api/v1/roles',
    permission: {
      create: 'role:create',
      update: 'role:update',
      delete: 'role:delete',
    },
    // 平台下发（tenant_id=0）的内置角色是代码里的目录项：每次启动 DataBootstrap 都会按
    // BuiltInCatalog 重新对齐它的权限绑定，修改也会被覆盖，所以后端对谁都不放行写。
    // 每个租户另有一份自己的副本，该副本才是可编辑的。
    rowEditable: (record) => !record.platform,
    rowDeletable: (record) => !record.platform && !record.builtin,
    columns: [
      { title: '角色编码', dataIndex: 'code', width: 180, mono: true },
      { title: '角色名称', dataIndex: 'name', width: 170 },
      { title: '类型', dataIndex: 'type', width: 100 },
      { title: '作用域', dataIndex: 'scopeType', width: 100 },
      { title: '风险等级', dataIndex: 'riskLevel', width: 100, status: true },
      { title: '生效成员', dataIndex: 'memberCount', width: 100 },
      {
        title: '来源',
        dataIndex: 'builtin',
        width: 100,
        render: (value) => <Tag style={{ marginInlineEnd: 0 }}>{value ? '内置' : '自定义'}</Tag>,
      },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [
      { name: 'type', label: '角色类型', type: 'select', options: TYPE_OPTIONS, width: 130 },
      { name: 'scopeType', label: '作用域', type: 'select', options: SCOPE_OPTIONS, width: 140 },
      { name: 'riskLevel', label: '风险等级', type: 'select', options: RISK_OPTIONS, width: 120 },
      { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, width: 110 },
    ],
    fields,
    toFormValue: (record) => {
      const values: Record<string, unknown> = { ...record };
      // 继承角色走 RoleCsvSelect（值是 CSV 串），互斥角色走 RoleIdOrCodeTags（值是字符串数组）
      values.inheritRoleIds = (record.inheritRoleIds ?? []).join(',');
      values.mutuallyExclusive = record.mutuallyExclusive ?? [];
      return values;
    },
    transform: (values) => {
      const body: Record<string, unknown> = { ...values };
      body.inheritRoleIds = toIdList(body.inheritRoleIds);
      body.mutuallyExclusive = toTokenList(body.mutuallyExclusive);
      const scopeType = String(body.scopeType ?? 'TENANT').toUpperCase();
      const type = String(body.type ?? 'CUSTOM').toUpperCase();
      // 后端 updateById 只写非空字段，这里省略掉不适用的键，避免提交一份自相矛盾的作用域
      if (scopeType !== 'ORG') {
        delete body.scopeId;
      }
      if (scopeType !== 'APP' && type !== 'APP') {
        delete body.appId;
      }
      return body;
    },
    actions: [
      {
        key: 'permissions',
        label: '配权限',
        permission: 'role:bind',
        visible: (record) => !record.platform,
        run: (record) => {
          setBinding(record);
        },
      },
      {
        key: 'disable',
        label: '停用',
        permission: 'role:update',
        danger: true,
        // 内置角色后端拒绝停用（停掉 TENANT_ADMIN 等于把管理员自己锁在门外），按钮不能明着给
        visible: (record) => !record.platform && !record.builtin && record.status === 'ACTIVE',
        confirm: {
          title: '停用该角色？',
          description: '停用后立即从权限计算中失效，已绑定的主体会失去该角色带来的权限。',
        },
        run: async (record) => {
          await patch<void>(`/api/v1/roles/${record.id}/status`, { status: 'DISABLED' });
          toastSuccess('角色已停用');
        },
      },
      {
        key: 'enable',
        label: '启用',
        permission: 'role:update',
        visible: (record) => !record.platform && record.status === 'DISABLED',
        confirm: { title: '重新启用该角色？' },
        run: async (record) => {
          await patch<void>(`/api/v1/roles/${record.id}/status`, { status: 'ACTIVE' });
          toastSuccess('角色已启用');
        },
      },
      {
        key: 'force-delete',
        label: '强制删除',
        permission: 'role:delete',
        danger: true,
        visible: (record) => !record.platform && !record.builtin && (record.memberCount ?? 0) > 0,
        confirm: {
          title: '强制删除该角色？',
          description: '会一并解除全部主体绑定并写入审计，操作不可恢复。',
        },
        run: async (record) => {
          await del<void>(`/api/v1/roles/${record.id}`, { force: true });
          toastSuccess('角色已强制删除');
        },
      },
    ],
    detailExtra: (record) => [
      { label: '角色 ID', value: record.id },
      { label: '描述', value: record.description },
      { label: '组织 ID', value: record.scopeId },
      {
        // app_id = 0 是 IAM 平台自身的命名空间（后端 AppScopes.PLATFORM_APP_ID），
        // 直接显示一个裸 0 会被读成「这一项没填」
        label: '所属应用',
        value: record.appId == null || record.appId === 0
          ? 'IAM 平台自身（app_id = 0）'
          : `应用 ID ${record.appId}`,
      },
      { label: '继承角色', value: <TagList values={(record.inheritRoleIds ?? []).map(String)} /> },
      { label: '互斥角色', value: <TagList values={record.mutuallyExclusive} /> },
      { label: '最大成员数', value: record.maxMembers },
      { label: '审查间隔（天）', value: record.reviewIntervalDays },
      { label: '平台下发', value: record.platform ? '是' : '否' },
      { label: '创建人', value: record.createdBy },
      { label: '创建时间', value: record.createdAt ? formatTime(record.createdAt) : null },
      { label: '绑定主体', value: <RoleSubjects roleId={record.id} /> },
    ],
  };

  return (
    <>
      <CrudPage<RoleRow> {...config} />
      <RolePermissionsDrawer role={binding} onClose={() => setBinding(null)} />
    </>
  );
}

/** 详情抽屉中的主体绑定列表：窄栏内用行式展示而不是表格，避免横向滚动条降低可读性。 */
function RoleSubjects({ roleId }: { roleId: number }) {
  const table = usePagedTable<RoleSubject>(
    (query) => get<PageResult<RoleSubject>>(`/api/v1/roles/${roleId}/subjects`, query),
    { pageSize: 8 },
  );

  if (table.records.length === 0) {
    return <Hint>{table.loading ? '加载中…' : '暂无绑定主体'}</Hint>;
  }
  return (
    <div>
      <Hint>共 {table.total} 个生效绑定，显示前 {table.records.length} 条</Hint>
      <div style={{ marginTop: 6, display: 'flex', flexDirection: 'column', gap: 8 }}>
        {table.records.map((item) => (
          <div key={item.id} style={{ borderBottom: 'var(--nx-line-width, 1px) solid var(--nx-line)', paddingBottom: 6 }}>
            <Space size={4} wrap>
              <Tag className="nx-mono" style={{ marginInlineEnd: 0 }}>
                {SUBJECT_TYPE_TEXT[item.subjectType ?? ''] ?? item.subjectType}
              </Tag>
              <span>{item.subjectName ?? `#${item.subjectId}`}</span>
              <StatusTag value={item.status} />
            </Space>
            <div style={{ marginTop: 2 }}>
              <Hint>
                {SOURCE_TEXT[item.source ?? ''] ?? item.source ?? '-'}
                {item.orgId ? ` · 组织范围 ${item.orgId}` : ' · 全租户'}
                {` · 到期 ${item.expireAt ? formatTime(item.expireAt) : '长期'}`}
              </Hint>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

/**
 * 角色配权限抽屉。
 *
 * 回显走 GET /roles/{id}/permissions，它返回的是「生效权限」（含继承角色合并进来的部分），
 * 因此保存会把这些继承项落成本角色的直接绑定 —— 这是后端唯一可用的回显口径，
 * 抽屉里明确提示，避免管理员误认为取消勾选即可移除继承来的权限。
 */
function RolePermissionsDrawer({ role, onClose }: { role: RoleRow | null; onClose: () => void }) {
  const [modules, setModules] = useState<PermissionTreeModule[]>([]);
  const [checked, setChecked] = useState<Key[]>([]);
  const [expandedKeys, setExpandedKeys] = useState<Key[]>([]);
  const [keyword, setKeyword] = useState('');
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  /**
   * 权限树 / 生效权限读取失败的原因。
   *
   * <p>该状态的作用是阻止一次数据丢失，而不只是附加错误提示：保存执行<b>全量替换</b>，
   * 而两个 GET 失败时 checked 会被清空。缺少该标记时，抽屉中是一棵空树、
   * 底部显示「已选 0 个权限点」、保存按钮可用，点击即删除该角色的全部权限。
   * 触发条件常见：只有 role:bind 而没有 permission:read 的管理员必然收到 403。</p>
   */
  const [loadError, setLoadError] = useState<string | null>(null);
  const [denied, setDenied] = useState(false);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    if (!role) {
      setChecked([]);
      setKeyword('');
      setLoadError(null);
      setDenied(false);
      return;
    }
    let active = true;
    setLoading(true);
    setLoadError(null);
    setDenied(false);
    // 权限树属于 permission 模块，只有 role:bind 而没有 permission:read 的管理员这里会 403
    // appId 必须显式传：后端把「没传」当成不收窄，而角色的 appId 为空就是平台档（0），
    // 省略这个参数会让抽屉摆出全租户的权限点，勾了也在保存时被 replaceBindings 指名拒绝
    Promise.all([
      get<PermissionTreeModule[]>('/api/v1/permissions/tree', { appId: role.appId ?? 0 }),
      get<{ id: number }[]>(`/api/v1/roles/${role.id}/permissions`),
    ])
      .then(([tree, effective]) => {
        if (!active) {
          return;
        }
        setModules(tree ?? []);
        setChecked((effective ?? []).map((permission) => `p:${permission.id}`));
      })
      .catch((cause: unknown) => {
        if (active) {
          setModules([]);
          setChecked([]);
          setDenied(isForbidden(cause));
          setLoadError(reasonOf(cause));
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });
    return () => {
      active = false;
    };
    // 只在切换角色时重新拉取；appId 也进依赖是因为它决定了拉哪一档权限树
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [role?.id, role?.appId, attempt]);

  const treeData = useMemo<TreeDataNode[]>(() => {
    const kw = keyword.trim().toLowerCase();
    const matched = (permission: { code?: string; name?: string }) =>
      kw === '' || `${permission.code ?? ''} ${permission.name ?? ''}`.toLowerCase().includes(kw);
    const result: TreeDataNode[] = [];
    for (const module of modules) {
      const resources: TreeDataNode[] = [];
      for (const resource of module.resources ?? []) {
        const permissions = (resource.permissions ?? []).filter(matched);
        if (permissions.length === 0) {
          continue;
        }
        resources.push({
          key: `r:${module.module ?? ''}/${resource.resource ?? ''}`,
          title: `${resource.resource ?? '未分类资源'} · ${permissions.length}`,
          children: permissions.map<TreeDataNode>((permission) => ({
            key: `p:${permission.id}`,
            title: (
              <Space size={6}>
                <span className="nx-mono">{permission.code}</span>
                <Hint>{permission.name}</Hint>
                {permission.builtin ? null : <Tag style={{ marginInlineEnd: 0 }}>自定义</Tag>}
              </Space>
            ),
          })),
        });
      }
      if (resources.length === 0) {
        continue;
      }
      const total = resources.reduce((sum, node) => sum + (node.children?.length ?? 0), 0);
      result.push({
        key: `m:${module.module ?? ''}`,
        title: `${module.module ?? '未命名模块'} · ${total}`,
        children: resources,
      });
    }
    return result;
  }, [modules, keyword]);

  // 加载与筛选后展开全部父节点，否则几百个权限点藏在折叠层级里根本找不到
  useEffect(() => {
    const keys: Key[] = [];
    treeData.forEach((module) => {
      keys.push(module.key);
      (module.children ?? []).forEach((resource) => keys.push(resource.key));
    });
    setExpandedKeys(keys);
  }, [treeData]);

  const save = async () => {
    if (!role) {
      return;
    }
    // 按钮已经 disabled，这里再拦截一次：全量替换 + 空 checked = 清空该角色权限。
    // 需要一道与渲染无关的校验，避免修改按钮的 disabled 条件后放开该路径
    if (loadError !== null) {
      return;
    }
    setSaving(true);
    try {
      const permissionIds = checked
        .map((key) => String(key))
        .filter((key) => key.startsWith('p:'))
        .map((key) => Number(key.slice(2)));
      const diff = await put<BindingDiff>(`/api/v1/roles/${role.id}/permissions`, { permissionIds });
      toastSuccess(`权限已保存：新增 ${diff?.granted?.length ?? 0} 项，移除 ${diff?.revoked?.length ?? 0} 项`);
      onClose();
    } catch {
      // 拦截器已提示失败原因
    } finally {
      setSaving(false);
    }
  };

  const selectedCount = checked.filter((key) => String(key).startsWith('p:')).length;

  return (
    <Drawer
      title={role ? `配权限 · ${role.name ?? role.code ?? role.id}` : '配权限'}
      size={720}
      open={role !== null}
      onClose={onClose}
      destroyOnHidden
      footer={
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <Hint>
            {loadError !== null
              ? '权限数据未读取成功，保存已停用：此时保存会把该角色的权限清空'
              : `已选 ${selectedCount} 个权限点，保存为全量替换`}
          </Hint>
          <div style={{ flex: 1 }} />
          <Space size={8}>
            <Button onClick={onClose}>取消</Button>
            <Button
              type="primary"
              loading={saving}
              disabled={loading || loadError !== null}
              onClick={() => void save()}
            >
              保存绑定
            </Button>
          </Space>
        </div>
      }
    >
      <Toolbar>
        <Input.Search
          allowClear
          placeholder="按权限编码或名称过滤"
          style={{ width: 260 }}
          value={keyword}
          onChange={(event) => setKeyword(event.target.value)}
        />
        <Button onClick={() => setExpandedKeys([])}>全部折叠</Button>
        <div style={{ flex: 1 }} />
        <Hint>{loading ? '加载中…' : loadError !== null ? '读取失败' : `${treeData.length} 个模块`}</Hint>
      </Toolbar>

      <div style={{ marginBottom: 10 }}>
        <Hint>
          勾选状态来自角色的「生效权限」，已包含继承角色合并进来的权限点；保存后这些继承项会成为本角色的直接绑定，
          此后即使继承关系解除也仍然保留。
        </Hint>
        <Hint>
          下面只列出本角色所属应用命名空间
          {role?.appId == null || role.appId === 0 ? '（IAM 平台自身，app_id = 0）' : `（app_id = ${role.appId}）`}
          的权限点：权限码按应用隔离，跨命名空间的绑定后端会指名拒绝，所以其他应用的权限点在这里勾了也存不下去。
          角色的应用归属建好即固定，要换命名空间只能另建一条角色。
        </Hint>
      </div>

      <div style={{ maxHeight: 'calc(100vh - 260px)', overflow: 'auto' }}>
        {loadError !== null ? (
          <Empty
            description={
              denied
                ? '当前账号没有权限点查询权限（permission:read），读不到权限树与本角色的生效权限。请先申请该权限再回来配权限。'
                : `权限数据读取失败：${loadError}`
            }
          >
            <Button size="small" onClick={() => setAttempt((value) => value + 1)}>
              重试
            </Button>
          </Empty>
        ) : loading ? (
          <Empty description="正在加载权限树…" />
        ) : (
          <Tree
            checkable
            selectable={false}
            treeData={treeData}
            checkedKeys={checked}
            expandedKeys={expandedKeys}
            onExpand={(keys) => setExpandedKeys(keys)}
            onCheck={(value) => setChecked(Array.isArray(value) ? value : value.checked)}
          />
        )}
      </div>
    </Drawer>
  );
}

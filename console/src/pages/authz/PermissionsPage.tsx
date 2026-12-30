import { useEffect, useMemo, useState } from 'react';
import { loadAppOptions, toAppOptions, type AppOption } from '@/api/app';
import { get } from '@/api/client';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { Hint } from '@/components/ui';

interface PermissionRow {
  id: number;
  code?: string;
  name?: string;
  description?: string;
  resourceType?: string;
  resourcePattern?: string;
  action?: string;
  category?: string;
  riskLevel?: string;
  status?: string;
  /** 所属应用命名空间；0 = IAM 平台自身，与后端 AppScopes.PLATFORM_APP_ID 对齐 */
  appId?: number;
  builtin?: boolean;
  platform?: boolean;
  createdAt?: string;
  updatedAt?: string;
}

/** com.nexusiam.authz.vo.PermissionTreeVO，只取模块名做筛选下拉 */
interface PermissionTreeModule {
  module?: string;
  total?: number;
}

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

const BUILTIN_OPTIONS = [
  { label: '仅内置', value: 'true' },
  { label: '仅自定义', value: 'false' },
];

/**
 * {@code app_id = 0} 是 IAM 平台自身的命名空间（后端 {@code AppScopes.PLATFORM_APP_ID}），
 * 是一个真实的值而不是「未选择」：该列 NOT NULL，控制台自身的鉴权恒定只展开这一档的权限码。
 */
const PLATFORM_APP_OPTION = { label: 'IAM 平台自身', value: 0 };

const APP_FIELD_TOOLTIP =
  '权限码按应用隔离。只有落在「IAM 平台自身」这一档的权限码参与控制台自身的鉴权；'
  + '落到某个应用的权限码只能被同一应用命名空间里的角色绑定，跨应用绑定后端会指名拒绝。'
  + '内置权限点恒为平台级。';

/**
 * 应用清单无法读取时占据「所属应用」位置的说明行。
 *
 * <p>只在页面顶部工具栏中说明不够：管理员是在新增弹窗中发现缺少该项的，此时视线在表单上。
 * 退化为只剩「IAM 平台自身」一个选项的下拉更差：一次选择即把一条应用权限点移回平台命名空间，
 * 该应用的角色随后无法绑定任何权限点（后端 {@code RoleService.replaceBindings} 会明确拒绝）。</p>
 *
 * <p>刻意不消费 {@code Form.Item} 传下来的 value / onChange：该行没有值，
 * 提交前由 {@code transform} 把它的 name 从 body 中删除。</p>
 */
function AppOwnershipUnavailable() {
  return (
    <Hint>
      无法读取应用清单，本次不提供「所属应用」选择。新增的权限点会落入「IAM 平台自身」这一档；
      编辑已有权限点时归属原样保留、不会被改动。可能的原因：当前账号没有 app:read 权限、
      本租户尚未创建任何应用，或应用清单请求失败。
    </Hint>
  );
}

/** 上述说明行占用的表单键名，不对应任何后端字段，提交前必须删除 */
const APP_NOTICE_FIELD = 'appIdUnavailableNotice';

function buildFields(apps: AppOption[]): CrudField[] {
  // 应用清单无法读取（没有 app:read、本租户尚无应用、或请求失败）时不提供下拉，
  // 但也不能留空：该位置改为一行说明，写明后果与可能的原因
  const appField: CrudField[] = apps.length === 0
    ? [{
        name: APP_NOTICE_FIELD,
        label: '所属应用',
        span: 24,
        tooltip: APP_FIELD_TOOLTIP,
        component: <AppOwnershipUnavailable />,
      }]
    : [{
        name: 'appId',
        label: '所属应用',
        type: 'select',
        options: [PLATFORM_APP_OPTION, ...toAppOptions(apps)],
        initialValue: 0,
        tooltip: APP_FIELD_TOOLTIP,
      }];
  return [
    {
      name: 'code',
      label: '权限编码',
      required: true,
      readonlyOnEdit: true,
      placeholder: '如 finance:invoice:approve',
      tooltip: '格式为「模块:动作」，也支持多级与通配（app:*）；只允许字母、数字、冒号、点、下划线、中划线与 *',
    },
    { name: 'name', label: '权限名称', required: true },
    ...appField,
    {
      name: 'category',
      label: '所属模块',
      placeholder: '如 finance',
      tooltip: '权限编码冒号前的部分，权限树按它分组；留空则归入未分类',
    },
    { name: 'resourceType', label: '资源类型', placeholder: '如 INVOICE，默认 GENERIC' },
    {
      name: 'resourcePattern',
      label: '资源匹配模式',
      placeholder: '如 invoice:*',
      tooltip: '支持通配，授权策略按它匹配具体资源',
    },
    { name: 'action', label: '动作', placeholder: 'read / write / delete / approve / *' },
    { name: 'riskLevel', label: '风险等级', type: 'select', options: RISK_OPTIONS, initialValue: 'LOW' },
    { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, initialValue: 'ACTIVE' },
    { name: 'description', label: '描述', type: 'textarea', span: 24 },
  ];
}

/**
 * 权限点目录。
 *
 * 绝大多数权限点由后端 BuiltInCatalog 播种（编码固定为「模块:动作」），管理员通常只读，
 * 自定义权限点用于业务系统自己的细粒度授权。模块筛选下拉从权限树的顶层节点动态取，
 * 避免把一份会随后端演进的模块清单硬编码在前端。
 *
 * <p>权限码按应用隔离：同一个编码可以在「IAM 平台自身」与某个业务应用下各有一条，
 * 互不冲突也互不可见，所以列表里必须显示归属，否则管理员看到的是两条一模一样的编码。</p>
 */
export default function PermissionsPage() {
  const [modules, setModules] = useState<PermissionTreeModule[]>([]);
  const [apps, setApps] = useState<AppOption[]>([]);

  useEffect(() => {
    let active = true;
    get<PermissionTreeModule[]>('/api/v1/permissions/tree')
      .then((tree) => {
        if (active) {
          setModules(tree ?? []);
        }
      })
      .catch(() => {
        // 权限树获取失败只是缺少模块下拉，列表本身照常可用
      });
    // 应用清单只服务于「所属应用」列与表单下拉，无法读取时整项降级（见 buildFields），
    // 不应让管理员仅因打开权限点页面就收到一条全局错误
    loadAppOptions()
      .then((list) => {
        if (active) {
          setApps(list);
        }
      })
      .catch(() => {
        if (active) {
          setApps([]);
        }
      });
    return () => {
      active = false;
    };
  }, []);

  const moduleOptions = useMemo(
    () =>
      modules
        .filter((module) => module.module)
        .map((module) => ({
          label: `${module.module}（${module.total ?? 0}）`,
          value: module.module as string,
        })),
    [modules],
  );

  const fields = useMemo(() => buildFields(apps), [apps]);

  /**
   * app_id → 展示名。查不到时只写 {@code #id}，不断言这一档不存在：
   * 清单可能因为缺少 app:read 而整个是空的，也可能被 200 条的分页截断。
   */
  const appText = (appId?: number | null) => {
    if (appId == null || appId === 0) {
      return '平台';
    }
    const hit = apps.find((app) => app.id === appId);
    return hit ? (hit.name ?? hit.code ?? `#${appId}`) : `#${appId}`;
  };

  const config: CrudConfig<PermissionRow> = {
    title: '权限点',
    description:
      '授权的最小单位，编码格式为「模块:动作」；内置权限点由系统播种，不可编辑与删除。'
      + '权限码按应用隔离，同一编码可以在平台与某个应用下各存一条。',
    api: '/api/v1/permissions',
    permission: {
      create: 'permission:create',
      update: 'permission:update',
      delete: 'permission:delete',
    },
    // 后端对内置权限点的 update/delete 一律拒绝；平台下发（tenant_id=0）的行对谁都不放行写。
    rowEditable: (record) => !record.builtin && !record.platform,
    rowDeletable: (record) => !record.builtin && !record.platform,
    createText: '新增自定义权限点',
    columns: [
      { title: '权限编码', dataIndex: 'code', width: 220, mono: true },
      { title: '所属应用', dataIndex: 'appId', width: 140, render: (value) => appText(value as number | null) },
      { title: '名称', dataIndex: 'name', width: 180 },
      { title: '模块', dataIndex: 'category', width: 120, mono: true },
      { title: '资源类型', dataIndex: 'resourceType', width: 130 },
      { title: '动作', dataIndex: 'action', width: 100, mono: true },
      { title: '风险等级', dataIndex: 'riskLevel', width: 100, status: true },
      {
        title: '内置',
        dataIndex: 'builtin',
        width: 80,
        render: (value) => (value ? '是' : '否'),
      },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [
      { name: 'category', label: '模块', type: 'select', options: moduleOptions, width: 180 },
      { name: 'resourceType', label: '资源类型', width: 150 },
      { name: 'action', label: '动作', width: 120 },
      { name: 'riskLevel', label: '风险等级', type: 'select', options: RISK_OPTIONS, width: 120 },
      { name: 'builtin', label: '来源', type: 'select', options: BUILTIN_OPTIONS, width: 120 },
      { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, width: 110 },
    ],
    fields,
    transform: (values) => {
      const body: Record<string, unknown> = { ...values };
      // 该说明行占用的键不对应任何后端字段，保留即成为 DTO 上不存在的属性
      delete body[APP_NOTICE_FIELD];
      // app_id 是 NOT NULL 列，0 即「IAM 平台自身」，而后端 updateById 只写非空字段：
      // 清空下拉后提交，该列会被整条跳过，界面显示为已改回平台级而库中仍是原应用。
      // 因此清空一律转为显式的 0。应用清单无法读取时表单中只有说明行、没有下拉（见 buildFields），
      // 此时 body 中没有 appId 表示「不修改归属」，绝不能补成 0。
      if (apps.length > 0 && body.appId == null) {
        body.appId = 0;
      }
      return body;
    },
    toolbarExtra: () => (
      <Hint>
        {modules.length > 0
          ? `${modules.length} 个模块 / ${modules.reduce((sum, module) => sum + (module.total ?? 0), 0)} 个权限点`
          : '权限树不可用'}
        {apps.length === 0 ? '；无法读取应用清单，表单中不提供「所属应用」下拉（原因与后果见表单内的说明行）' : ''}
      </Hint>
    ),
    detailExtra: (record) => [
      { label: '权限点 ID', value: record.id },
      { label: '所属应用', value: `${appText(record.appId)}（app_id = ${record.appId ?? 0}）` },
      { label: '资源匹配模式', value: record.resourcePattern ? <span className="nx-mono">{record.resourcePattern}</span> : null },
      { label: '平台下发', value: record.platform ? '是' : '否' },
      { label: '描述', value: record.description },
    ],
  };

  return <CrudPage<PermissionRow> {...config} />;
}

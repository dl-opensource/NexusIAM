import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { AppCsvSelect, RoleCodeCsvSelect, TenantSelect } from '@/components/EntitySelects';
import { Hint, TagList } from '@/components/ui';

interface FederationRow {
  id: number;
  homeTenantId?: number;
  guestTenantId?: number;
  /** 后端以逗号串存储，保存请求里是数组 */
  allowedAppIds?: string;
  allowedRoleCodes?: string;
  sessionTtlSeconds?: number;
  status?: string;
  createdAt?: string;
  updatedAt?: string;
}

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
];

function splitCsv(raw: unknown): string[] {
  if (raw == null) {
    return [];
  }
  return String(raw)
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part !== '');
}

const fields: CrudField[] = [
  {
    name: 'homeTenantId',
    label: '所属租户',
    required: true,
    readonlyOnEdit: true,
    component: <TenantSelect placeholder="选择用户所属租户" />,
    tooltip: '发起跨租户访问的一方；创建后不可变更',
  },
  {
    name: 'guestTenantId',
    label: '被访问租户',
    required: true,
    readonlyOnEdit: true,
    component: <TenantSelect federationOnly placeholder="选择被访问租户" />,
    tooltip: '候选里只列出已开启「允许跨租户联邦」的租户——后端会拒绝没开启的；'
      + '也不能与所属租户相同。创建后不可变更',
  },
  {
    name: 'allowedAppIds',
    label: '允许的应用',
    span: 24,
    component: <AppCsvSelect placeholder="选择应用，可多选；留空表示全部应用" />,
    tooltip: '留空表示不限制应用',
  },
  {
    name: 'allowedRoleCodes',
    label: '允许携带的角色',
    span: 24,
    component: <RoleCodeCsvSelect placeholder="选择角色编码，可多选；留空表示不限制角色" />,
    tooltip: '按角色编码过滤联邦身份能携带的角色；留空表示不限制',
  },
  {
    name: 'sessionTtlSeconds',
    label: '联邦会话 TTL（秒）',
    type: 'number',
    initialValue: 3600,
    tooltip: '编辑时留空表示沿用原值',
  },
  { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, initialValue: 'ACTIVE' },
];

/**
 * 租户联邦：一条记录 = 一个「home 租户的用户可以带着受限身份访问 guest 租户」的授权。
 *
 * 后端 GET /api/v1/tenants/federations 直接返回 List（无分页、无关键字），
 * 所以关掉分页与搜索框，只保留两个租户 ID 过滤条件。
 */
export default function FederationsPage() {
  const config: CrudConfig<FederationRow> = {
    title: '租户联邦',
    description: '跨租户访问授权：限定可访问的应用、可携带的角色与联邦会话有效期',
    api: '/api/v1/tenants/federations',
    permission: { write: 'federation:write', delete: 'federation:delete' },
    paged: false,
    searchable: false,
    columns: [
      { title: 'ID', dataIndex: 'id', width: 80 },
      { title: '所属租户', dataIndex: 'homeTenantId', width: 110 },
      { title: '被访问租户', dataIndex: 'guestTenantId', width: 110 },
      {
        title: '允许的应用',
        dataIndex: 'allowedAppIds',
        width: 180,
        render: (value) => {
          const ids = splitCsv(value);
          return ids.length === 0 ? <Hint>全部应用</Hint> : <TagList values={ids} max={4} />;
        },
      },
      {
        title: '允许的角色',
        dataIndex: 'allowedRoleCodes',
        width: 200,
        render: (value) => {
          const codes = splitCsv(value);
          return codes.length === 0 ? <Hint>不限角色</Hint> : <TagList values={codes} max={4} />;
        },
      },
      { title: '会话 TTL（秒）', dataIndex: 'sessionTtlSeconds', width: 120 },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [
      {
        name: 'homeTenantId',
        label: '所属租户',
        width: 180,
        // 清空必须是 undefined：prune 只把空串归一成 undefined，null 会被 axios 序列化成
        // ?homeTenantId= ，Spring 那边是一个类型不匹配的 400
        component: ({ value, onChange, width }) => (
          <TenantSelect
            value={typeof value === 'number' ? value : undefined}
            onChange={onChange}
            style={{ width }}
            placeholder="所属租户"
          />
        ),
      },
      {
        name: 'guestTenantId',
        label: '被访问租户',
        width: 180,
        component: ({ value, onChange, width }) => (
          <TenantSelect
            value={typeof value === 'number' ? value : undefined}
            onChange={onChange}
            style={{ width }}
            placeholder="被访问租户"
          />
        ),
      },
    ],
    fields,
    // 列表里是逗号串，保存请求要的是数组。留空提交 [] 而不是 null：
    // 后端 updateFederation 把 null 当作"该字段不修改"，只有空数组才会把范围真正清成不限制
    transform: (values) => {
      const body: Record<string, unknown> = { ...values };
      const appIds = splitCsv(body.allowedAppIds)
        .map(Number)
        .filter((id) => Number.isFinite(id));
      body.allowedAppIds = appIds;
      body.allowedRoleCodes = splitCsv(body.allowedRoleCodes);
      return body;
    },
    detailExtra: (record) => [
      { label: '授权方向', value: `${record.homeTenantId ?? '-'} → ${record.guestTenantId ?? '-'}` },
      { label: '创建时间', value: record.createdAt },
    ],
  };

  return <CrudPage<FederationRow> {...config} />;
}

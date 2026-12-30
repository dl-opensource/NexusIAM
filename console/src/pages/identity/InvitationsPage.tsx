import { ToneTag } from '@/components/ui';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { RoleIdOrCodeTags } from '@/components/EntitySelects';
import { OrgTreeSelect } from '@/components/OrgTreeSelect';
import { patch } from '@/api/client';
import { toastError, toastSuccess } from '@/store/feedback';

interface InvitationRow {
  id: number;
  code?: string;
  name?: string;
  quota?: number;
  usedCount?: number;
  remaining?: number | null;
  defaultOrgId?: number | null;
  defaultRoles?: string[];
  userType?: string | null;
  expireAt?: string | null;
  status?: string;
  remark?: string;
  usable?: boolean;
  unusableReason?: string | null;
  createdBy?: string;
  createdAt?: string;
  updatedAt?: string;
}

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
];

const USER_TYPE_OPTIONS = [
  { label: '员工', value: 'EMPLOYEE' },
  { label: '外包 / 合同工', value: 'CONTRACTOR' },
  { label: '服务账号', value: 'SERVICE' },
  { label: '访客', value: 'GUEST' },
];

const fields: CrudField[] = [
  {
    name: 'name',
    label: '用途名称',
    required: true,
    placeholder: '如 2026 校招批次',
  },
  {
    name: 'code',
    label: '邀请码',
    mode: 'create',
    placeholder: '留空自动生成 12 位随机码',
    tooltip: '字母、数字、下划线与中划线，4-64 位。创建后不可修改：码已经发出去了，改了等于让拿到旧码的人全部失效',
  },
  {
    name: 'quota',
    label: '可注册人数',
    type: 'number',
    initialValue: 1,
    tooltip: '0 表示不限次数。已用次数只由注册流程增减，编辑时改上限不会重置它',
  },
  {
    name: 'expireAt',
    label: '失效时间',
    type: 'datetime',
    tooltip: '留空表示不过期。到点后这张码立刻不能再注册，已经注册成功的账号不受影响',
  },
  {
    name: 'status',
    label: '状态',
    type: 'select',
    options: STATUS_OPTIONS,
    initialValue: 'ACTIVE',
  },
  {
    name: 'defaultOrgId',
    label: '默认组织',
    component: <OrgTreeSelect placeholder="选择组织，可留空" />,
    tooltip: '凭此码注册的用户挂在这个组织下；留空表示不指定主组织。组织被删除后本次注册不写主组织，不会让注册失败',
  },
  {
    name: 'userType',
    label: '用户类型',
    type: 'select',
    options: USER_TYPE_OPTIONS,
    tooltip: '留空表示不指定，由注册流程按常规处理。用户类型会进授权策略的判断条件，所以只能由邀请码带来，注册者自己填不了',
  },
  {
    name: 'defaultRoles',
    label: '默认角色',
    span: 24,
    component: <RoleIdOrCodeTags placeholder="选择或输入角色，可多个" />,
    tooltip: '凭此码注册成功后授予。保存时逐个校验存在性；互斥角色冲突只跳过该角色，不会让注册失败',
  },
  { name: 'remark', label: '备注', type: 'textarea', span: 24 },
];

async function copyCode(code: string) {
  try {
    await navigator.clipboard.writeText(code);
    toastSuccess('邀请码已复制到剪贴板');
  } catch {
    toastError('复制失败，请手动选中文本复制');
  }
}

/**
 * 注册邀请码：把「谁能自助注册」从租户级开关细化到一批人。
 *
 * <p>与注册页开关是「与」的关系 —— 注册页关着的时候，拿着有效邀请码也注册不了。
 * 是否强制要求邀请码不在这一页配，而在「品牌定制 → 登录页 → 注册字段」里把
 * {@code invitationCode} 加进去并勾上必填，本页只负责发码。</p>
 *
 * <p>列表分「状态」与「能否使用」两列：停用是管理员的动作，过期与配额用完是时间与人数的结果，
 * 三者都让码失效，但处置动作完全不同（重新启用 / 延长有效期 / 加配额）。
 * 只显示一个 ACTIVE 标签会让一张早已用满的码看起来还能用。</p>
 */
export default function InvitationsPage() {
  const config: CrudConfig<InvitationRow> = {
    title: '注册邀请码',
    description: '按批次限定自助注册人数，并指定落地组织、用户类型与默认角色',
    api: '/api/v1/invitations',
    permission: { write: 'invitation:write', delete: 'invitation:delete' },
    columns: [
      { title: '邀请码', dataIndex: 'code', width: 180, mono: true },
      { title: '用途名称', dataIndex: 'name', width: 180 },
      {
        title: '用量',
        dataIndex: 'usedCount',
        width: 120,
        render: (_value, record) => {
          const used = record.usedCount ?? 0;
          // 不限次数时不能显示「0 / 0」：那看起来像一次都没用、且已经没配额了
          return record.quota === 0 ? `${used} / 不限` : `${used} / ${record.quota ?? 0}`;
        },
      },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
      {
        title: '能否使用',
        dataIndex: 'usable',
        width: 120,
        render: (_value, record) =>
          record.usable ? (
            <ToneTag tone="green">可用</ToneTag>
          ) : (
            <ToneTag tone="orange">{record.unusableReason ?? '不可用'}</ToneTag>
          ),
      },
      { title: '失效时间', dataIndex: 'expireAt', width: 170, time: true },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [
      { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, width: 130 },
      {
        name: 'usable',
        label: '能否使用',
        type: 'select',
        options: [{ label: '只看可用', value: 'true' }],
        width: 130,
      },
    ],
    fields,
    actions: [
      {
        key: 'copy',
        label: '复制',
        run: (record) => copyCode(record.code ?? ''),
      },
      {
        key: 'toggle',
        label: '停用',
        permission: 'invitation:write',
        visible: (record) => record.status === 'ACTIVE',
        confirm: { title: '停用这张邀请码？', description: '停用后拿着它的人立刻无法注册，已注册的账号不受影响' },
        run: async (record) => {
          await patch(`/api/v1/invitations/${record.id}/status`, { status: 'DISABLED' });
          toastSuccess('邀请码已停用');
        },
      },
      {
        key: 'enable',
        label: '启用',
        permission: 'invitation:write',
        visible: (record) => record.status === 'DISABLED',
        run: async (record) => {
          await patch(`/api/v1/invitations/${record.id}/status`, { status: 'ACTIVE' });
          toastSuccess('邀请码已启用');
        },
      },
    ],
    detailExtra: (record) => [
      { label: '邀请码 ID', value: record.id },
      { label: '剩余可用次数', value: record.quota === 0 ? '不限' : (record.remaining ?? 0) },
      { label: '默认角色', value: (record.defaultRoles ?? []).join('、') },
      { label: '创建人', value: record.createdBy },
      { label: '创建时间', value: record.createdAt },
    ],
  };

  return <CrudPage<InvitationRow> {...config} />;
}
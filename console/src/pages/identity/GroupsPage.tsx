import { useState } from 'react';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { GroupMembersDrawer, type GroupSummary } from '@/pages/identity/GroupMembersDrawer';
import { post } from '@/api/client';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';

interface GroupRow {
  id: number;
  code?: string;
  name?: string;
  type?: string;
  ruleExpression?: string;
}

const TYPE_OPTIONS = [
  { label: '静态组（手动维护成员）', value: 'STATIC' },
  { label: '动态组（按规则自动重算）', value: 'DYNAMIC' },
];

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
];

const fields: CrudField[] = [
  {
    name: 'code',
    label: '组编码',
    required: true,
    readonlyOnEdit: true,
    placeholder: '字母、数字、下划线与中划线',
    tooltip: '授权策略与身份源映射都按编码引用用户组，创建后不可修改',
  },
  { name: 'name', label: '组名称', required: true },
  { name: 'type', label: '组类型', type: 'select', options: TYPE_OPTIONS, initialValue: 'STATIC' },
  { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, initialValue: 'ACTIVE' },
  { name: 'description', label: '描述', type: 'textarea', span: 24 },
  {
    name: 'ruleExpression',
    label: '规则表达式',
    type: 'textarea',
    span: 24,
    placeholder: 'status == "ACTIVE" && department contains "研发"',
    tooltip: '动态组的成员判定条件，与结构化规则二选一',
  },
  {
    name: 'ruleJson',
    label: '结构化规则',
    type: 'json',
    jsonShape: 'object',
    span: 24,
    placeholder: '{"logic":"AND","nodes":[{"field":"status","operator":"EQ","value":"ACTIVE"}]}',
    tooltip: '支持 AND / OR 嵌套；运算符 EQ、NE、GT、GE、LT、LE、IN、NOT_IN、CONTAINS、STARTS_WITH、ENDS_WITH、MATCHES、EXISTS',
  },
  {
    name: 'refreshIntervalMinutes',
    label: '重算间隔（分钟）',
    type: 'number',
    tooltip: '仅动态组生效，留空则只在规则变更或手动触发时重算',
  },
];

/**
 * 用户组：静态组手动维护成员，动态组按规则自动重算。
 *
 * 提交前把静态组的规则字段清掉，否则"改成静态组"之后规则仍然留在库里，
 * 下次有人把它改回动态组时会静默套用一份早已过期的规则。
 */
export default function GroupsPage() {
  const { hasPermission } = useSession();
  const [members, setMembers] = useState<GroupSummary | null>(null);

  const config: CrudConfig<GroupRow> = {
    title: '用户组',
    description: '批量授权的载体，支持手动维护与按规则自动重算两种模式',
    api: '/api/v1/user-groups',
    permission: { write: 'group:write', delete: 'group:delete' },
    columns: [
      { title: '组编码', dataIndex: 'code', width: 160, mono: true },
      { title: '组名称', dataIndex: 'name', width: 180 },
      { title: '类型', dataIndex: 'type', width: 100 },
      { title: '成员数', dataIndex: 'memberCount', width: 90 },
      { title: '重算间隔', dataIndex: 'refreshIntervalMinutes', width: 100 },
      { title: '最近重算', dataIndex: 'lastSyncAt', width: 170, time: true },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [{ name: 'type', label: '组类型', type: 'select', options: TYPE_OPTIONS, width: 150 }],
    fields,
    transform: (values) => {
      const body: Record<string, unknown> = { ...values };
      const dynamic = String(body.type ?? 'STATIC').toUpperCase() === 'DYNAMIC';
      if (!dynamic) {
        delete body.ruleExpression;
        delete body.ruleJson;
        delete body.refreshIntervalMinutes;
      } else {
        if (typeof body.ruleExpression === 'string' && body.ruleExpression.trim() === '') {
          body.ruleExpression = null;
        }
      }
      return body;
    },
    actions: [
      {
        key: 'members',
        label: '成员',
        run: (record) => {
          setMembers({ id: record.id, name: record.name, type: record.type });
        },
      },
      {
        key: 'recompute',
        label: '重算',
        permission: 'group:write',
        visible: (record) => record.type === 'DYNAMIC',
        confirm: { title: '立即重算该动态组的成员？' },
        run: async (record) => {
          const count = await post<number>(`/api/v1/user-groups/${record.id}/recompute`);
          toastSuccess(`重算完成，当前成员 ${count ?? 0} 人`);
        },
      },
    ],
    detailExtra: (record) => [
      { label: '组 ID', value: record.id },
      { label: '规则表达式', value: record.ruleExpression },
    ],
  };

  return (
    <>
      <CrudPage<GroupRow> {...config} />
      <GroupMembersDrawer
        group={members}
        readOnly={!hasPermission('group:write')}
        onClose={() => setMembers(null)}
      />
    </>
  );
}

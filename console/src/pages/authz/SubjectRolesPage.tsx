import { useEffect, useLayoutEffect, useMemo, useState } from 'react';
import { Button, Col, DatePicker, Form, Input, Modal, Row, Select, Space, Switch, type TableColumnsType } from 'antd';
import type { Dayjs } from 'dayjs';
import { del, get, post, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { OrgTreeSelect } from '@/components/OrgTreeSelect';
import { PageContainer } from '@/components/PageContainer';
import { SubjectIdField } from '@/components/SubjectIdField';
import { ConfirmAction, Hint, MetricGrid, SectionPanel, StatusTag, Toolbar } from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';

/** com.nexusiam.authz.vo.SubjectRoleVO */
interface SubjectRoleRow {
  id: number;
  subjectType?: string;
  subjectId?: number;
  subjectName?: string;
  roleId?: number;
  roleCode?: string;
  roleName?: string;
  orgId?: number;
  source?: string;
  grantTicketId?: number;
  effectiveAt?: string;
  expireAt?: string;
  expired?: boolean;
  daysToExpire?: number;
  status?: string;
  platform?: boolean;
  createdBy?: string;
  createdAt?: string;
  revokedAt?: string;
  revokedBy?: string;
  revokeReason?: string;
}

interface RoleOption {
  id: number;
  code?: string;
  name?: string;
  status?: string;
  riskLevel?: string;
}

interface BindingQuery {
  subjectType?: string;
  subjectId?: number;
  roleId?: number;
  status?: string;
  includeExpired?: boolean;
}

interface ExpiringQuery {
  days: number;
}

interface GrantForm {
  subjectType?: string;
  subjectId?: number;
  roleId?: number;
  orgId?: number | null;
  source?: string;
  effectiveAt?: Dayjs | null;
  expireAt?: Dayjs | null;
  reason?: string;
  skipSodCheck?: boolean;
}

/** SubjectTypes.SUBJECT_ROLE_TYPES：应用授权不支持这两类，主体角色支持 */
const SUBJECT_TYPE_OPTIONS = [
  { label: '用户', value: 'USER' },
  { label: '用户组', value: 'GROUP' },
  { label: '组织', value: 'ORG' },
  { label: '服务账号', value: 'SERVICE_ACCOUNT' },
  { label: 'Agent', value: 'AGENT' },
];

const SUBJECT_TYPE_TEXT: Record<string, string> = {
  USER: '用户',
  GROUP: '用户组',
  ORG: '组织',
  SERVICE_ACCOUNT: '服务账号',
  AGENT: 'Agent',
};

const STATUS_OPTIONS = [
  { label: '生效中', value: 'ACTIVE' },
  { label: '已回收', value: 'REVOKED' },
];

const SOURCE_OPTIONS = [
  { label: '手动授予', value: 'MANUAL' },
  { label: '规则命中', value: 'RULE' },
  { label: '审批授予', value: 'APPROVAL' },
  { label: '同步写入', value: 'SYNC' },
];

const SOURCE_TEXT: Record<string, string> = {
  MANUAL: '手动授予',
  RULE: '规则命中',
  APPROVAL: '审批授予',
  SYNC: '同步写入',
};

const DAYS_OPTIONS = [
  { label: '3 天内', value: 3 },
  { label: '7 天内', value: 7 },
  { label: '14 天内', value: 14 },
  { label: '30 天内', value: 30 },
];

const EXPIRED_OPTIONS = [
  { label: '含已过期', value: true },
  { label: '仅未过期', value: false },
];

/**
 * 主体角色绑定。
 *
 * 后端 SubjectRoleController 没有全量列表接口（只能按主体或按角色查），因此本页不使用 CrudPage：
 * 顶部是到期预警（治理上最该先看的一屏），下面按主体检索绑定，授予与回收各自独立提交。
 * 回收按「主体 + 角色 + 组织范围」定位而不是按绑定 ID，这是后端 DELETE 的入参口径。
 *
 * 只给一个用户发角色时，用户目录行的「分配角色」抽屉更近（主体已确定，不必在这里再选一次）；
 * 这一页覆盖全部五类主体，也是唯一能跳过职责分离校验的入口。
 */
export default function SubjectRolesPage() {
  const { hasPermission, isPlatformAdmin } = useSession();
  const canGrant = hasPermission('role:grant');
  const canRevoke = hasPermission('role:revoke');

  const [roles, setRoles] = useState<RoleOption[]>([]);
  const [draft, setDraft] = useState<BindingQuery>({});
  const [granting, setGranting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [form] = Form.useForm<GrantForm>();
  /** 授予弹窗里当前选的主体类型：USER 走远程搜人，其余类型仍是数字 ID */
  const grantSubjectType = Form.useWatch('subjectType', form);

  /**
   * 打开弹窗时把表单 store 对齐到本次应该有的值。
   *
   * <p>刻意不给 {@code <Form initialValues>}：FormStore 由 useForm() 持有、活在本组件里，Modal 的
   * destroyOnHidden 只销毁 {@code <Form>} 而不销毁它，rc-field-form 的 destroyForm 也只清 store、
   * 从不清 initialValues。而 rc-dialog 重开弹窗时 animatedVisible 是由 useEffect 在渲染**之后**才
   * 置位的（DialogWrap 在此之前直接 return null），所以 {@code <Form>} 比本 effect 晚一个 commit
   * 挂载：本 effect 先 resetFields() 把 store 填成**上一次**的 initialValues，随后挂载执行的
   * merge(新值, store) 又让旧 store 覆盖新值。这里的预填值取自当前检索条件 draft，于是
   * 「按用户 A 筛 → 授予一次 → 取消 → 改筛用户 B → 再点授予」时窗口里预填的还是 A 的主体 ID，
   * 点授予就把角色授给了 A。</p>
   *
   * <p>让 FormStore 的 initialValues 恒为 {}、本次的值一律用 setFieldsValue 显式写入之后，结果与
   * 挂载时序无关，预填的主体也就真的跟得上筛选框。用 useLayoutEffect 而非 useEffect：
   * 后者在绘制后才跑，会闪一帧旧数据。</p>
   *
   * <p>draft 故意不入依赖：用户在筛选框里打字时它一直在变，放进来会让本 effect 反复重跑，
   * 清除正在填写的角色、到期时间与授权理由。granting 翻成 true 那一帧的闭包里已经是当前筛选条件。</p>
   */
  useLayoutEffect(() => {
    if (granting) {
      form.resetFields();
      form.setFieldsValue({
        subjectType: draft.subjectType ?? 'USER',
        subjectId: draft.subjectId,
        source: 'MANUAL',
      });
    }
  }, [granting, form]);

  const bindings = usePagedTable<SubjectRoleRow, BindingQuery>(
    (query) => get<PageResult<SubjectRoleRow>>('/api/v1/subject-roles/by-subject', query),
    { pageSize: 20 },
  );

  const expiring = usePagedTable<SubjectRoleRow, ExpiringQuery>(
    (query) => get<PageResult<SubjectRoleRow>>('/api/v1/subject-roles/expired-soon', query),
    { query: { days: 7 }, pageSize: 10 },
  );

  useEffect(() => {
    let active = true;
    get<PageResult<RoleOption>>('/api/v1/roles', { pageNum: 1, pageSize: 200 })
      .then((page) => {
        if (active) {
          setRoles(page?.records ?? []);
        }
      })
      .catch(() => {
        // 拿不到角色列表时下拉为空，仍可按角色 ID 检索
      });
    return () => {
      active = false;
    };
  }, []);

  const roleOptions = useMemo(
    () =>
      roles
        .filter((role) => role.status === 'ACTIVE')
        .map((role) => ({ label: `${role.name ?? role.code ?? role.id}（${role.code ?? role.id}）`, value: role.id })),
    [roles],
  );

  const revoke = async (record: SubjectRoleRow) => {
    const count = await del<number>('/api/v1/subject-roles', {
      subjectType: record.subjectType,
      subjectId: record.subjectId,
      roleId: record.roleId,
      orgId: record.orgId,
      reason: '管理员在控制台回收',
    });
    toastSuccess(`已回收 ${count ?? 0} 条绑定`);
    await Promise.all([bindings.reload(), expiring.reload()]);
  };

  const submitGrant = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setSaving(true);
    try {
      await post<number>('/api/v1/subject-roles', {
        subjectType: values.subjectType,
        subjectId: values.subjectId,
        roleId: values.roleId,
        orgId: values.orgId ?? null,
        source: values.source ?? 'MANUAL',
        effectiveAt: values.effectiveAt ? values.effectiveAt.format('YYYY-MM-DDTHH:mm:ss') : null,
        expireAt: values.expireAt ? values.expireAt.format('YYYY-MM-DDTHH:mm:ss') : null,
        reason: values.reason ?? null,
        skipSodCheck: values.skipSodCheck === true,
      });
      toastSuccess('角色已授予');
      setGranting(false);
      setDraft({ subjectType: values.subjectType, subjectId: values.subjectId });
      bindings.setQuery({ subjectType: values.subjectType, subjectId: values.subjectId });
      await expiring.reload();
    } catch {
      // 拦截器已提示失败原因（含职责分离冲突）
    } finally {
      setSaving(false);
    }
  };

  const urgentCount = expiring.records.filter((record) => (record.daysToExpire ?? Number.MAX_SAFE_INTEGER) <= 3).length;
  const subjectCount = new Set(
    expiring.records.map((record) => `${record.subjectType ?? ''}:${record.subjectId ?? ''}`),
  ).size;

  const columns = buildColumns(canRevoke, revoke);

  const expiringColumns: TableColumnsType<SubjectRoleRow> = [
    {
      title: '主体',
      dataIndex: 'subjectName',
      width: 200,
      render: (value: unknown, record) => (
        <Space size={4}>
          <span>{value ? String(value) : `#${record.subjectId ?? '-'}`}</span>
          <Hint>{SUBJECT_TYPE_TEXT[record.subjectType ?? ''] ?? record.subjectType}</Hint>
        </Space>
      ),
    },
    {
      title: '角色',
      dataIndex: 'roleCode',
      width: 200,
      render: (value: unknown, record) => (
        <Space size={4}>
          <span className="nx-mono">{value ? String(value) : `#${record.roleId ?? '-'}`}</span>
          {record.roleName ? <Hint>{record.roleName}</Hint> : null}
        </Space>
      ),
    },
    {
      title: '到期时间',
      dataIndex: 'expireAt',
      width: 170,
      render: (value: unknown) => (value ? formatTime(String(value)) : <span className="nx-faint">长期</span>),
    },
    {
      title: '剩余天数',
      dataIndex: 'daysToExpire',
      width: 100,
      render: (value: unknown) => (value == null ? <span className="nx-faint">-</span> : `${String(value)} 天`),
    },
    {
      title: '来源',
      dataIndex: 'source',
      width: 110,
      render: (value: unknown) => SOURCE_TEXT[String(value ?? '')] ?? String(value ?? '-'),
    },
  ];

  if (canRevoke) {
    expiringColumns.push({
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 90,
      render: (_: unknown, record) => (
        <ConfirmAction
          title="回收该主体的这个角色？"
          description="回收后立即失效并写入审计。"
          onConfirm={() => revoke(record)}
        >
          回收
        </ConfirmAction>
      ),
    });
  }

  return (
    <PageContainer
      title="主体角色"
      description="用户、用户组、组织、服务账号与 Agent 的角色授予与回收，支持有效期与职责分离校验"
    >
      <SectionPanel
        title="到期预警"
        description="临时授权到期即失效，提前处置可以避免业务中断或权限长期滞留"
        extra={
          <Select
            size="small"
            style={{ width: 120 }}
            options={DAYS_OPTIONS}
            value={expiring.query.days}
            onChange={(value: number | undefined) => expiring.setQuery({ days: value ?? 7 })}
          />
        }
      >
        <MetricGrid
          items={[
            {
              label: '即将到期绑定',
              value: expiring.total,
              tone: expiring.total > 0 ? 'warning' : undefined,
              hint: `未来 ${expiring.query.days} 天内到期的生效绑定`,
            },
            {
              label: '3 天内到期',
              value: urgentCount,
              tone: urgentCount > 0 ? 'danger' : undefined,
              hint: '按当前页统计',
            },
            { label: '涉及主体数', value: subjectCount, hint: '按当前页统计' },
          ]}
        />
        <div style={{ marginTop: 12 }}>
          <DataTable<SubjectRoleRow> source={expiring} columns={expiringColumns} />
        </div>
      </SectionPanel>

      <SectionPanel title="角色绑定检索" description="">
        <Toolbar>
          <Select
            allowClear
            placeholder="主体类型"
            style={{ width: 140 }}
            options={SUBJECT_TYPE_OPTIONS}
            value={draft.subjectType}
            // 换类型必须连带清掉已选主体：用户 ID 被当成用户组 ID 去查，查出来的是另一个组的绑定，
            // 而界面上看不出这个错配
            onChange={(value: string | undefined) =>
              setDraft({ ...draft, subjectType: value, subjectId: undefined })
            }
          />
          <SubjectIdField
            subjectType={draft.subjectType}
            value={draft.subjectId}
            onChange={(value) => setDraft({ ...draft, subjectId: value })}
            style={{ width: 220 }}
          />
          <Select
            allowClear
            showSearch
            optionFilterProp="label"
            placeholder="角色"
            style={{ width: 220 }}
            options={roleOptions}
            value={draft.roleId}
            onChange={(value: number | undefined) => setDraft({ ...draft, roleId: value })}
          />
          <Select
            allowClear
            placeholder="绑定状态"
            style={{ width: 120 }}
            options={STATUS_OPTIONS}
            value={draft.status}
            onChange={(value: string | undefined) => setDraft({ ...draft, status: value })}
          />
          <Select
            allowClear
            placeholder="过期范围"
            style={{ width: 130 }}
            options={EXPIRED_OPTIONS}
            value={draft.includeExpired}
            onChange={(value: boolean | undefined) => setDraft({ ...draft, includeExpired: value })}
          />
          <Button type="primary" onClick={() => bindings.setQuery(draft)}>
            查询
          </Button>
          <Button
            onClick={() => {
              setDraft({});
              bindings.resetQuery({});
            }}
          >
            重置
          </Button>
          <div style={{ flex: 1 }} />
          {canGrant ? (
            <Button type="primary" onClick={() => setGranting(true)}>
              授予角色
            </Button>
          ) : null}
        </Toolbar>

        <DataTable<SubjectRoleRow> source={bindings} columns={columns} />
      </SectionPanel>

      <Modal
        title="授予角色"
        open={granting}
        onCancel={() => setGranting(false)}
        onOk={() => void submitGrant()}
        confirmLoading={saving}
        okText="授予"
        cancelText="取消"
        width={680}
        destroyOnHidden
        mask={{ closable: false }}
      >
        <div style={{ marginBottom: 12 }}>
          <Hint>
            与互斥角色冲突的授予会被后端拒绝并写入审计；临时授权请设置到期时间，到期后自动失效。
          </Hint>
        </div>
        {/* 不给 initialValues：FormStore 自己会存一份，而 destroyForm 清 store 时不清它，
            留着就会在下次打开时被 merge 回来（详见上面 useLayoutEffect 的说明）。
            预填值统一由那个 effect 用 setFieldsValue 写入。关闭时那次 resetFields 负责清空 store。 */}
        <Form form={form} layout="vertical">
          <Row gutter={16}>
            <Col span={12}>
              <Form.Item
                name="subjectType"
                label="主体类型"
                rules={[{ required: true, message: '请选择主体类型' }]}
              >
                {/* 换类型连带清掉已选主体：授予是写操作，把用户 ID 当成用户组 ID 发出去就是给错的主体授权 */}
                <Select
                  options={SUBJECT_TYPE_OPTIONS}
                  onChange={() => form.setFieldValue('subjectId', undefined)}
                />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item
                name="subjectId"
                label="主体"
                rules={[{ required: true, message: '请选择或填写主体' }]}
                tooltip="五种主体类型都可以直接搜名字；没有对应查询权限时会退回填 ID 并说明缺哪个权限"
              >
                <SubjectIdField subjectType={grantSubjectType} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="roleId" label="角色" rules={[{ required: true, message: '请选择角色' }]} tooltip="只列出启用中的角色">
                <Select showSearch optionFilterProp="label" options={roleOptions} placeholder="选择要授予的角色" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="orgId" label="组织范围" tooltip="留空表示全租户生效">
                <OrgTreeSelect placeholder="全租户生效" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="source" label="授权来源">
                <Select options={SOURCE_OPTIONS} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="effectiveAt" label="生效时间" tooltip="留空表示立即生效">
                <DatePicker showTime format="YYYY-MM-DD HH:mm:ss" style={{ width: '100%' }} placeholder="立即生效" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="expireAt" label="到期时间" tooltip="留空表示长期有效；到期预警会按它统计">
                <DatePicker showTime format="YYYY-MM-DD HH:mm:ss" style={{ width: '100%' }} placeholder="长期有效" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="reason" label="授权原因" tooltip="写入审计明细">
                <Input allowClear placeholder="如 项目 X 上线支持，为期两周" />
              </Form.Item>
            </Col>
            {isPlatformAdmin ? (
              <Col span={24}>
                <Form.Item
                  name="skipSodCheck"
                  label="跳过职责分离校验"
                  valuePropName="checked"
                  tooltip="仅平台管理员可用，会绕过互斥角色约束；服务端同样校验身份，非平台管理员提交 true 也不会生效"
                >
                  <Switch />
                </Form.Item>
              </Col>
            ) : null}
          </Row>
        </Form>
      </Modal>
    </PageContainer>
  );
}

/** 主表的列定义；回收按钮只在持有 role:revoke 时出现。 */
function buildColumns(
  canRevoke: boolean,
  revoke: (record: SubjectRoleRow) => Promise<void>,
): TableColumnsType<SubjectRoleRow> {
  const columns: TableColumnsType<SubjectRoleRow> = [
    {
      title: '主体',
      dataIndex: 'subjectName',
      width: 200,
      render: (value: unknown, record) => (
        <Space size={4}>
          <span>{value ? String(value) : `#${record.subjectId ?? '-'}`}</span>
          <Hint>{SUBJECT_TYPE_TEXT[record.subjectType ?? ''] ?? record.subjectType}</Hint>
        </Space>
      ),
    },
    {
      title: '角色',
      dataIndex: 'roleCode',
      width: 210,
      render: (value: unknown, record) => (
        <Space size={4}>
          <span className="nx-mono">{value ? String(value) : `#${record.roleId ?? '-'}`}</span>
          {record.roleName ? <Hint>{record.roleName}</Hint> : null}
        </Space>
      ),
    },
    {
      title: '组织范围',
      dataIndex: 'orgId',
      width: 110,
      render: (value: unknown) => (value == null ? <span className="nx-faint">全租户</span> : `#${String(value)}`),
    },
    {
      title: '来源',
      dataIndex: 'source',
      width: 110,
      render: (value: unknown) => SOURCE_TEXT[String(value ?? '')] ?? String(value ?? '-'),
    },
    {
      title: '生效时间',
      dataIndex: 'effectiveAt',
      width: 170,
      render: (value: unknown) =>
        value ? formatTime(String(value)) : <span className="nx-faint">立即</span>,
    },
    {
      title: '到期时间',
      dataIndex: 'expireAt',
      width: 170,
      render: (value: unknown) => (value ? formatTime(String(value)) : <span className="nx-faint">长期</span>),
    },
    {
      title: '剩余天数',
      dataIndex: 'daysToExpire',
      width: 100,
      render: (value: unknown) => (value == null ? <span className="nx-faint">-</span> : `${String(value)} 天`),
    },
    { title: '状态', dataIndex: 'status', width: 100, render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} /> },
    { title: '授予人', dataIndex: 'createdBy', width: 130 },
    {
      title: '回收信息',
      dataIndex: 'revokedAt',
      width: 220,
      render: (value: unknown, record) =>
        value ? (
          <Hint>
            {formatTime(String(value))} · {record.revokedBy ?? '-'}
            {record.revokeReason ? ` · ${record.revokeReason}` : ''}
          </Hint>
        ) : (
          <span className="nx-faint">-</span>
        ),
    },
  ];

  if (canRevoke) {
    columns.push({
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 90,
      render: (_: unknown, record) =>
        record.status === 'ACTIVE' ? (
          <ConfirmAction
            title="回收该主体的这个角色？"
            description={record.orgId == null ? '该角色在此主体下的全部组织范围绑定都会被回收。' : '仅回收该组织范围内的绑定。'}
            onConfirm={() => revoke(record)}
          >
            回收
          </ConfirmAction>
        ) : (
          <Hint>已回收</Hint>
        ),
    });
  }
  return columns;
}

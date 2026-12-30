import { useEffect, useLayoutEffect, useMemo, useState } from 'react';
import {
  Button,
  Col,
  DatePicker,
  Drawer,
  Form,
  Input,
  Modal,
  Row,
  Select,
  Space,
  TreeSelect,
  type TableColumnsType,
} from 'antd';
import type { Dayjs } from 'dayjs';
import { del, emptyPage, get, post, type PageResult } from '@/api/client';
import { orgApi, toOrgTreeData, type OrgTreeSelectNode } from '@/api/org';
import { DataTable } from '@/components/DataTable';
import { Hint, StatusTag, Toolbar } from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';

/** 打开抽屉只需要认得出这个人，其余信息抽屉自己按 subjectId 查 */
export interface UserRoleSubject {
  id: number;
  username?: string;
  displayName?: string;
}

/** com.nexusiam.authz.vo.SubjectRoleVO */
interface SubjectRoleRow {
  id: number;
  roleId?: number;
  roleCode?: string;
  roleName?: string;
  orgId?: number;
  source?: string;
  effectiveAt?: string;
  expireAt?: string;
  expired?: boolean;
  status?: string;
  platform?: boolean;
}

interface RoleOption {
  id: number;
  code?: string;
  name?: string;
}

interface GrantForm {
  roleId?: number;
  orgId?: number | null;
  effectiveAt?: Dayjs | null;
  expireAt?: Dayjs | null;
  reason?: string;
}

const SOURCE_TEXT: Record<string, string> = {
  MANUAL: '手动授予',
  RULE: '规则命中',
  APPROVAL: '审批授予',
  SYNC: '同步写入',
};

/**
 * 用户角色分配。
 *
 * <p>「主体角色」页已能授予与回收，但它要求管理员手填主体的数字 ID：从用户列表进入时主体
 * 已确定，仍需到详情页抄写一次 ID，抄错一位即把角色授予了其他主体。这里将主体固定为当前行，
 * 管理员只需选择角色。</p>
 *
 * <p>授予来源固定写 {@code MANUAL} 而不做成下拉：规则命中、审批授予、同步写入这三种来源是各自子系统
 * 写入的溯源信息，允许管理员手选等于允许伪造授权来源，事后审计无法区分一条绑定是人工授予还是
 * 流程授予。「跳过职责分离校验」同样不在这里出现：它只对平台管理员有意义，需要时使用「主体角色」页。</p>
 *
 * <p>不采用 {@code GroupMembersDrawer} 的单个 {@code readOnly} 开关：授予需 {@code role:grant}、
 * 回收需 {@code role:revoke}，是两个独立权限点，一个布尔值无法表达「能授予但不能回收」。</p>
 */
export function UserRolesDrawer({ user, onClose }: { user: UserRoleSubject | null; onClose: () => void }) {
  const { hasPermission, isPlatformAdmin } = useSession();
  const canGrant = hasPermission('role:grant');
  const canRevoke = hasPermission('role:revoke');

  const [roles, setRoles] = useState<RoleOption[]>([]);
  const [orgTree, setOrgTree] = useState<OrgTreeSelectNode[]>([]);
  const [granting, setGranting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [revoking, setRevoking] = useState<SubjectRoleRow | null>(null);
  const [revokingBusy, setRevokingBusy] = useState(false);
  const [grantForm] = Form.useForm<GrantForm>();
  const [revokeForm] = Form.useForm<{ reason: string }>();

  // 主体条件写在 fetcher 里而不是用 setQuery 写进 hook 状态：setQuery 会让 hook 自己再拉一次，
  // 和下面那个 effect 里的 reload 撞成两个请求
  const table = usePagedTable<SubjectRoleRow>(
    async (query) => {
      if (!user) {
        return emptyPage<SubjectRoleRow>();
      }
      return get<PageResult<SubjectRoleRow>>('/api/v1/subject-roles/by-subject', {
        ...query,
        subjectType: 'USER',
        subjectId: user.id,
        includeExpired: true,
      });
    },
    { manual: true, pageSize: 10 },
  );

  /** 候选项跟着抽屉一起加载：用户目录页每次渲染均请求角色与组织树会产生额外开销 */
  useEffect(() => {
    if (!user) {
      return;
    }
    let active = true;
    void table.reload();
    get<PageResult<RoleOption>>('/api/v1/roles', { pageNum: 1, pageSize: 200, status: 'ACTIVE' })
      .then((page) => {
        if (active) {
          setRoles(page?.records ?? []);
        }
      })
      .catch(() => {
        // 拿不到角色列表时下拉为空，授予被 required 规则挡住，不会静默发出错的请求
      });
    orgApi
      .tree()
      .then((nodes) => {
        if (active) {
          setOrgTree(toOrgTreeData(nodes));
        }
      })
      .catch(() => {
        // 组织范围是可选项，拿不到组织树只是退化成「全租户生效」
      });
    return () => {
      active = false;
    };
    // 只在切换用户时重新拉取；table.reload 由 useCallback 稳定持有，放进依赖会反复重跑
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [user?.id]);

  /**
   * 打开弹窗时清空表单 store。
   *
   * <p>不给 {@code <Form initialValues>}：FormStore 由 useForm() 持有、存在于本组件中，Modal 的
   * destroyOnHidden 只销毁 {@code <Form>} 而不销毁它，因此上一次填写的角色与到期时间会在下次打开时被
   * merge 回来。这里没有任何需要预填的值（主体已由抽屉固定），
   * 因此一次 resetFields() 即可。用 useLayoutEffect 而非 useEffect：后者在绘制后才执行，会闪现一帧旧数据。</p>
   */
  useLayoutEffect(() => {
    if (granting) {
      grantForm.resetFields();
    } else if (revoking !== null) {
      revokeForm.resetFields();
    }
  }, [granting, revoking, grantForm, revokeForm]);

  const roleOptions = useMemo(
    () =>
      roles.map((role) => ({
        label: `${role.name ?? role.code ?? role.id}（${role.code ?? role.id}）`,
        value: role.id,
      })),
    [roles],
  );

  /** 组织 ID → 组织名，树没加载出来时列里退回显示 #id */
  const orgNames = useMemo(() => {
    const map = new Map<number, string>();
    const walk = (nodes: OrgTreeSelectNode[]) => {
      nodes.forEach((node) => {
        map.set(node.value, node.title);
        if (node.children) {
          walk(node.children);
        }
      });
    };
    walk(orgTree);
    return map;
  }, [orgTree]);

  const submitGrant = async () => {
    const values = await grantForm.validateFields().catch(() => null);
    if (!values || !user) {
      return;
    }
    setSaving(true);
    try {
      await post<number>('/api/v1/subject-roles', {
        subjectType: 'USER',
        subjectId: user.id,
        roleId: values.roleId,
        orgId: values.orgId ?? null,
        source: 'MANUAL',
        effectiveAt: values.effectiveAt ? values.effectiveAt.format('YYYY-MM-DDTHH:mm:ss') : null,
        expireAt: values.expireAt ? values.expireAt.format('YYYY-MM-DDTHH:mm:ss') : null,
        reason: values.reason ?? null,
      });
      toastSuccess('角色已授予');
      setGranting(false);
      await table.reload();
    } catch {
      // 拦截器已提示失败原因（含职责分离冲突、成员数上限、到期时间早于生效时间）
    } finally {
      setSaving(false);
    }
  };

  const submitRevoke = async () => {
    const values = await revokeForm.validateFields().catch(() => null);
    if (!values || !revoking || !user) {
      return;
    }
    setRevokingBusy(true);
    try {
      const count = await del<number>('/api/v1/subject-roles', {
        subjectType: 'USER',
        subjectId: user.id,
        roleId: revoking.roleId,
        orgId: revoking.orgId,
        reason: values.reason,
      });
      toastSuccess(`已回收 ${count ?? 0} 条绑定`);
      setRevoking(null);
      await table.reload();
    } catch {
      // 拦截器已提示失败原因
    } finally {
      setRevokingBusy(false);
    }
  };

  const columns: TableColumnsType<SubjectRoleRow> = [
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
      title: '组织范围',
      dataIndex: 'orgId',
      width: 160,
      render: (value: unknown) =>
        value == null ? <span className="nx-faint">全租户</span> : orgNames.get(Number(value)) ?? `#${String(value)}`,
    },
    {
      title: '来源',
      dataIndex: 'source',
      width: 100,
      render: (value: unknown) => SOURCE_TEXT[String(value ?? '')] ?? String(value ?? '-'),
    },
    {
      title: '生效时间',
      dataIndex: 'effectiveAt',
      width: 165,
      render: (value: unknown) => (value ? formatTime(String(value)) : <span className="nx-faint">立即</span>),
    },
    {
      title: '到期时间',
      dataIndex: 'expireAt',
      width: 165,
      render: (value: unknown, record) =>
        value ? (
          <Space size={4}>
            <span>{formatTime(String(value))}</span>
            {record.expired ? <Hint>已过期</Hint> : null}
          </Space>
        ) : (
          <span className="nx-faint">长期</span>
        ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 95,
      render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} />,
    },
  ];

  if (canRevoke) {
    columns.push({
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 90,
      render: (_: unknown, record) => {
        if (record.status !== 'ACTIVE') {
          return <Hint>已回收</Hint>;
        }
        // 平台下发的绑定只有平台管理员改得动：后端 mutationScope 对普通租户只放行本租户的行，
        // 仍提供按钮时点击只会得到「已回收 0 条绑定」这类无效成功提示
        if (record.platform && !isPlatformAdmin) {
          return <Hint>平台下发</Hint>;
        }
        return (
          <Button type="link" size="small" danger onClick={() => setRevoking(record)}>
            回收
          </Button>
        );
      },
    });
  }

  const revokeTarget = revoking
    ? `${revoking.roleCode ?? `#${revoking.roleId ?? '-'}`}${
        revoking.orgId == null
          ? '（全部组织范围）'
          : `（${orgNames.get(revoking.orgId) ?? `组织 #${revoking.orgId}`}）`
      }`
    : '';

  return (
    <Drawer
      title={user ? `角色分配 · ${user.displayName || user.username || user.id}` : '角色分配'}
      size={900}
      open={user !== null}
      onClose={onClose}
      destroyOnHidden
    >
      <div style={{ marginBottom: 12 }}>
        <Hint>
          这里列出的是该用户直接持有的角色，含已过期与已回收的历史绑定；经用户组或组织继承来的角色不在此列，
          要调整请到对应的用户组或组织上操作。
        </Hint>
      </div>

      {canGrant ? (
        <Toolbar>
          <div style={{ flex: 1 }} />
          <Button type="primary" onClick={() => setGranting(true)}>
            授予角色
          </Button>
        </Toolbar>
      ) : null}

      <DataTable<SubjectRoleRow> source={table} columns={columns} />

      <Modal
        title={user ? `授予角色 · ${user.displayName || user.username || user.id}` : '授予角色'}
        open={granting}
        onCancel={() => setGranting(false)}
        onOk={() => void submitGrant()}
        confirmLoading={saving}
        okText="授予"
        cancelText="取消"
        width={640}
        destroyOnHidden
        mask={{ closable: false }}
      >
        <div style={{ marginBottom: 12 }}>
          <Hint>
            与互斥角色冲突的授予会被后端拒绝并写入审计；同一「角色 + 组织范围」已有绑定时按续期处理，
            不会重复发一条。临时授权请设置到期时间，到期后自动失效。
          </Hint>
        </div>
        <Form form={grantForm} layout="vertical">
          <Row gutter={16}>
            <Col span={24}>
              <Form.Item
                name="roleId"
                label="角色"
                rules={[{ required: true, message: '请选择角色' }]}
                tooltip="只列出启用中的角色"
              >
                <Select
                  showSearch
                  optionFilterProp="label"
                  options={roleOptions}
                  placeholder={roleOptions.length === 0 ? '角色列表加载失败，请关闭后重试' : '选择要授予的角色'}
                />
              </Form.Item>
            </Col>
            <Col span={24}>
              <Form.Item name="orgId" label="组织范围" tooltip="留空表示全租户生效">
                <TreeSelect
                  allowClear
                  showSearch
                  treeNodeFilterProp="title"
                  treeDefaultExpandAll
                  style={{ width: '100%' }}
                  treeData={orgTree}
                  placeholder={orgTree.length === 0 ? '组织树加载失败，可留空表示全租户生效' : '全租户生效'}
                />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="effectiveAt" label="生效时间" tooltip="留空表示立即生效">
                <DatePicker showTime format="YYYY-MM-DD HH:mm:ss" style={{ width: '100%' }} placeholder="立即生效" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="expireAt" label="到期时间" tooltip="留空表示长期有效；必须晚于生效时间">
                <DatePicker showTime format="YYYY-MM-DD HH:mm:ss" style={{ width: '100%' }} placeholder="长期有效" />
              </Form.Item>
            </Col>
            <Col span={24}>
              <Form.Item name="reason" label="授权原因" tooltip="写入审计明细">
                <Input allowClear placeholder="如 项目 X 上线支持，为期两周" />
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Modal>

      <Modal
        title="回收角色"
        open={revoking !== null}
        onCancel={() => setRevoking(null)}
        onOk={() => void submitRevoke()}
        confirmLoading={revokingBusy}
        okText="回收"
        okButtonProps={{ danger: true }}
        cancelText="取消"
        width={520}
        destroyOnHidden
        mask={{ closable: false }}
      >
        <div style={{ marginBottom: 12 }}>
          <Hint>
            即将回收 <span className="nx-mono">{revokeTarget}</span>，回收后立即失效、缓存同步清理并写入审计。
          </Hint>
        </div>
        <Form form={revokeForm} layout="vertical">
          <Form.Item
            name="reason"
            label="回收原因"
            rules={[{ required: true, message: '请填写回收原因' }]}
            tooltip="回收不可逆，原因是事后唯一能说明这次收权为何发生的记录"
          >
            <Input.TextArea rows={3} maxLength={255} showCount placeholder="如 项目结束 / 转岗 / 离职清理" />
          </Form.Item>
        </Form>
      </Modal>
    </Drawer>
  );
}

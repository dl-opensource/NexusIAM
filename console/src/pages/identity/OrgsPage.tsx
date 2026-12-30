import { useCallback, useEffect, useLayoutEffect, useMemo, useState } from 'react';
import { Button, Col, Empty, Form, Input, InputNumber, Modal, Row, Select, Space, Tree } from 'antd';
import { ApartmentOutlined } from '@ant-design/icons';
import { emptyPage, get, reasonOf, type PageResult } from '@/api/client';
import { orgApi, toOrgTreeData, type OrgVO } from '@/api/org';
import { DataTable } from '@/components/DataTable';
import { OrgTreeSelect } from '@/components/OrgTreeSelect';
import { PageContainer } from '@/components/PageContainer';
import { PersonSelect } from '@/components/PersonSelect';
import { ConfirmAction, Hint, KeyValue, SectionPanel, StatusTag } from '@/components/ui';
import { useEditorForm } from '@/hooks/useEditorForm';
import { usePagedTable } from '@/hooks/usePagedTable';
import { useSession } from '@/store/session';
import { toastSuccess } from '@/store/feedback';
import { formatTime } from '@/utils/format';

const TYPE_OPTIONS = [
  { label: '公司', value: 'COMPANY' },
  { label: '事业部', value: 'DIVISION' },
  { label: '部门', value: 'DEPARTMENT' },
  { label: '团队', value: 'TEAM' },
];

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
];

interface OrgMember {
  id: number;
  username?: string;
  displayName?: string;
  email?: string;
  jobTitle?: string;
  status?: string;
}

interface OrgForm {
  parentId?: number | null;
  code?: string;
  name?: string;
  type?: string;
  sortNo?: number;
  leaderUserId?: number;
  phone?: string;
  email?: string;
  status?: string;
}

/** 本次打开组织弹窗时表单应该有的值：编辑取选中节点，新增取默认类型/状态/排序。 */
function orgFormValues(mode: 'create' | 'edit', selected: OrgVO | null): OrgForm {
  if (mode === 'edit' && selected) {
    return {
      code: selected.code,
      name: selected.name,
      type: selected.type ?? 'DEPARTMENT',
      sortNo: selected.sortNo ?? 0,
      leaderUserId: selected.leaderUserId,
      phone: selected.phone,
      email: selected.email,
      status: selected.status ?? 'ACTIVE',
    };
  }
  return { type: 'DEPARTMENT', status: 'ACTIVE', sortNo: 0 };
}

/** 在组织树里按 id 找节点；后端返回的是嵌套结构，没有扁平索引可用。 */
function findNode(nodes: OrgVO[] | undefined, id: number | null): OrgVO | null {
  for (const node of nodes ?? []) {
    if (node.id === id) {
      return node;
    }
    const hit = findNode(node.children, id);
    if (hit) {
      return hit;
    }
  }
  return null;
}

/**
 * 组织架构。
 *
 * 组织是树形的，不适用于通用列表页：左侧选节点、右侧查看信息与成员才符合管理员的认知模型。
 * 移动组织单独作为一个操作而不并入编辑表单，因为它会重写整棵子树的 path，
 * 影响面远大于改名，必须二次确认。
 */
export default function OrgsPage() {
  const { hasPermission } = useSession();
  const canWrite = hasPermission('org:write');
  const canDelete = hasPermission('org:delete');

  const [tree, setTree] = useState<OrgVO[]>([]);
  const [loading, setLoading] = useState(true);
  const [treeError, setTreeError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  /**
   * 左侧树的展开状态，初值空 = 默认全部折叠。
   *
   * <p>不用 {@code defaultExpandAll}：树是异步取回来的，那个属性在挂载那一刻求值，
   * 拿到的是空数组；一个租户的组织动辄上百个，一打开就全摊开，左栏只剩滚动条，
   * 看不出层级。完全不受控也不行 —— 刷新一次就把用户刚展开的层级全忘了，
   * 所以由本组件持有 keys：首次进来是折叠态，展开过之后刷新仍停在他看的那一层。</p>
   */
  const [expandedKeys, setExpandedKeys] = useState<number[]>([]);
  const [editing, setEditing] = useState<{ mode: 'create' | 'edit'; parentId: number | null } | null>(null);
  const [moving, setMoving] = useState(false);
  const [saving, setSaving] = useState(false);
  const [form, shouldSyncForm] = useEditorForm<OrgForm>();
  const [moveForm, shouldSyncMoveForm] = useEditorForm<OrgForm>();

  /**
   * 每次打开弹窗时把表单 store 对齐到本次应该有的值（新建/编辑与移动各一个 store）。
   *
   * <p>不能靠 {@code <Form initialValues>} 传记录值：rc-motion 的 asyncVisible 只有首次打开时是
   * undefined，之后每次重开都会把弹窗内容**推迟一个 commit** 再挂载，于是本 effect 跑在
   * {@code <Form>} 重挂载之前；而 {@code resetFields()} 按 FormStore 自身的 initialValues 回填，
   * {@code destroyForm} 清 store 却不清 initialValues，该值仍是上一个组织的。紧接着 {@code <Form>}
   * 挂载执行 {@code setInitialValues(新值, init=true)}，做的是 {@code merge(新值, store)}，
   * 旧 store 会覆盖新值，新增窗口中即出现上一个组织的数据。</p>
   *
   * <p>因此这里让 FormStore 的 initialValues 恒为空对象，值一律用 setFieldsValue 显式写入，
   * 结果与挂载时序无关。关闭时同样执行一次 resetFields，清除上次提交失败留下的校验红字。</p>
   *
   * <p>用 useLayoutEffect 而非 useEffect：后者在绘制后才执行，会闪现一帧旧数据。
   * selected 故意不入依赖：树重新加载会使其引用变化，进而清除用户正在输入的内容；
   * editing / moving 变化那一帧的闭包中已是该次选中的节点。</p>
   */
  useLayoutEffect(() => {
    if (!shouldSyncForm(editing !== null)) {
      return;
    }
    form.resetFields();
    if (editing) {
      form.setFieldsValue(orgFormValues(editing.mode, selected));
    }
  }, [editing, form, shouldSyncForm]);

  // 移动弹窗的值取自当前选中节点，更换子树后再次打开时必须同样重置
  useLayoutEffect(() => {
    if (!shouldSyncMoveForm(moving)) {
      return;
    }
    moveForm.resetFields();
    if (moving) {
      moveForm.setFieldsValue({ parentId: selected?.parentId ?? 0, sortNo: selected?.sortNo ?? 0 });
    }
  }, [moving, moveForm, shouldSyncMoveForm]);

  const load = useCallback(async () => {
    setLoading(true);
    setTreeError(null);
    try {
      const nodes = await orgApi.tree();
      setTree(nodes ?? []);
      setSelectedId((current) => current ?? nodes?.[0]?.id ?? null);
    } catch (error) {
      // 读不到就把原因留住：空数组会被下面的 Empty 说成「暂无组织」，
      // 而请求失败（没权限、后端异常）和这个租户真的没建过组织是两件完全不同的事
      setTree([]);
      setTreeError(reasonOf(error));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const selected = useMemo(() => findNode(tree, selectedId), [tree, selectedId]);
  // 左侧树不放编码：编码在右侧「部门详情」里有一整行，树上每行再缀一串 feishu_xxx 只会喧宾夺主
  const treeData = useMemo(() => toOrgTreeData(tree, { showCode: false }), [tree]);
  // 不能把组织挂到自己或自己的子孙下面。整棵树已经在本地，OrgTreeSelect 的 prune 是自顶向下剪的，
  // 给根节点一个 ID 就连带整棵子树一起剪掉，不必在这里再遍历一遍。
  const moveExcludeIds = useMemo(() => (selectedId == null ? [] : [selectedId]), [selectedId]);

  const members = usePagedTable<OrgMember>(
    async (query) => {
      if (selectedId == null) {
        return emptyPage<OrgMember>();
      }
      return get<PageResult<OrgMember>>(`/api/v1/orgs/${selectedId}/users`, query);
    },
    { manual: true },
  );

  // 切换组织时用 resetQuery 而不是 reload：reload 会带着上一个组织的页码去请求，
  // 在有 3 页的组织 A 之后打开只有 1 页的组织 B，取得的是 B 的第 3 页，即一张空表，
  // 表现为「B 没有成员」。实际请求由 usePagedTable 发出，依赖里只放 selectedId。
  useEffect(() => {
    if (selectedId != null) {
      members.resetQuery();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedId]);

  const submit = async () => {
    if (!editing) {
      return;
    }
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setSaving(true);
    try {
      if (editing.mode === 'create') {
        await orgApi.create({ ...values, parentId: values.parentId ?? editing.parentId ?? 0 });
        toastSuccess('组织已创建');
      } else if (selectedId != null) {
        await orgApi.update(selectedId, { ...values });
        toastSuccess('组织已保存');
      }
      setEditing(null);
      await load();
    } catch {
      // 拦截器已提示，保留表单内容让用户改完重试
    } finally {
      setSaving(false);
    }
  };

  const submitMove = async () => {
    if (selectedId == null) {
      return;
    }
    const values = await moveForm.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setSaving(true);
    try {
      await orgApi.move(selectedId, { newParentId: values.parentId ?? 0, sortNo: values.sortNo });
      toastSuccess('组织已移动');
      setMoving(false);
      await load();
    } catch {
      // 拦截器已提示
    } finally {
      setSaving(false);
    }
  };

  return (
    <PageContainer title="组织架构" description="租户 → 组织 → 部门/团队">
      {/* wrap={false}：右栏的表格固有宽度不小，Row 默认 flex-wrap: wrap 会在窗口变窄时
          把左右两栏堆成上下，而组织树与成员表分开看就失去了对照的意义 */}
      <Row gutter={16} wrap={false}>
        <Col flex="300px">
          <SectionPanel
            title="组织树"
            extra={
              <Space size={4}>
                <Button size="small" onClick={() => void load()} loading={loading}>
                  刷新
                </Button>
                {canWrite ? (
                  <Button size="small" type="primary" onClick={() => setEditing({ mode: 'create', parentId: selectedId })}>
                    新增子组织
                  </Button>
                ) : null}
              </Space>
            }
          >
            {treeError ? (
              <Empty
                image={<ApartmentOutlined style={{ fontSize: 28, color: 'var(--nx-faint)' }} />}
                description={`组织树读取失败：${treeError}`}
              >
                <Button size="small" onClick={() => void load()}>
                  重试
                </Button>
              </Empty>
            ) : treeData.length === 0 ? (
              <Empty
                image={<ApartmentOutlined style={{ fontSize: 28, color: 'var(--nx-faint)' }} />}
                // 首屏请求进行中时 tree 也是空数组，一律说「暂无组织」会误导
                description={loading ? '正在加载组织树…' : '暂无组织'}
              />
            ) : (
              <Tree
                blockNode
                treeData={treeData}
                expandedKeys={expandedKeys}
                onExpand={(keys) => setExpandedKeys(keys.map(Number))}
                selectedKeys={selectedId == null ? [] : [selectedId]}
                onSelect={(keys) => setSelectedId(keys.length > 0 ? Number(keys[0]) : null)}
              />
            )}
          </SectionPanel>
        </Col>

        <Col flex="auto" style={{ minWidth: 0 }}>
          {selected ? (
            <>
              <SectionPanel
                title={selected.name}
                description={<span className="nx-mono">{selected.code}</span>}
                extra={
                  canWrite ? (
                    <Space size={4}>
                      <Button size="small" onClick={() => setEditing({ mode: 'edit', parentId: selected.parentId ?? null })}>
                        编辑
                      </Button>
                      <Button size="small" onClick={() => setMoving(true)}>
                        移动
                      </Button>
                      {canDelete ? (
                        <ConfirmAction
                          type="default"
                          size="small"
                          title="删除该组织？"
                          description="存在子组织或在职成员时无法删除。"
                          onConfirm={async () => {
                            await orgApi.remove(selected.id);
                            toastSuccess('已删除');
                            setSelectedId(null);
                            await load();
                          }}
                        >
                          删除
                        </ConfirmAction>
                      ) : null}
                    </Space>
                  ) : null
                }
              >
                <KeyValue
                  columns={3}
                  items={[
                    { label: '类型', value: selected.type },
                    { label: '状态', value: <StatusTag value={selected.status} /> },
                    { label: '排序', value: selected.sortNo },
                    { label: '层级', value: selected.level },
                    { label: '路径', value: <span className="nx-mono">{selected.path}</span> },
                    { label: '负责人 ID', value: selected.leaderUserId },
                    { label: '联系电话', value: selected.phone },
                    { label: '联系邮箱', value: selected.email },
                    { label: '创建时间', value: selected.createdAt ? formatTime(selected.createdAt) : null },
                  ]}
                />
              </SectionPanel>

              <SectionPanel
                title="组织成员"
                // 照实写：GET /orgs/{id}/users 使用 UserService.page，orgId 默认连同子树一起筛
                // （UserQuery.includeSubOrgs 默认 true），且兼职归属也算数。
                // 文案不能写「不含子组织」，那与接口行为相反；与用户目录页的口径必须一致
                description="该组织及其全部子组织下的人员"
              >
                <DataTable<OrgMember>
                  source={members}
                  columns={[
                    { title: '登录名', dataIndex: 'username', width: 150 },
                    { title: '显示名', dataIndex: 'displayName', width: 140 },
                    { title: '邮箱', dataIndex: 'email', width: 220 },
                    { title: '职位', dataIndex: 'jobTitle', width: 140 },
                    { title: '状态', dataIndex: 'status', width: 100, render: (value) => <StatusTag value={String(value ?? '')} /> },
                  ]}
                />
              </SectionPanel>
            </>
          ) : (
            <SectionPanel>
              <Empty description="请在左侧选择一个组织" />
            </SectionPanel>
          )}
        </Col>
      </Row>

      <Modal
        title={editing?.mode === 'create' ? '新增组织' : '编辑组织'}
        open={editing !== null}
        onCancel={() => setEditing(null)}
        onOk={() => void submit()}
        confirmLoading={saving}
        okText="保存"
        cancelText="取消"
        width={640}
        destroyOnHidden
        mask={{ closable: false }}
      >
        {/* 不给 initialValues：值由上面的 useLayoutEffect 写入，留在 FormStore 里会被下次打开 merge 回来 */}
        <Form form={form} layout="vertical">
          <Row gutter={16}>
            <Col span={12}>
              <Form.Item name="code" label="组织编码" rules={[{ required: true, message: '请填写组织编码' }]}>
                <Input disabled={editing?.mode === 'edit'} placeholder="如 RD_DEPT" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="name" label="组织名称" rules={[{ required: true, message: '请填写组织名称' }]}>
                <Input placeholder="如 研发部" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="type" label="类型">
                <Select options={TYPE_OPTIONS} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="status" label="状态">
                <Select options={STATUS_OPTIONS} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="sortNo" label="排序号" tooltip="同级组织按此升序展示">
                <InputNumber style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item
                name="leaderUserId"
                label="负责人"
                tooltip="按登录名、姓名或邮箱搜索；清空即取消负责人"
              >
                <PersonSelect placeholder="搜索并选择负责人" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="phone" label="联系电话">
                <Input />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="email" label="联系邮箱">
                <Input />
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Modal>

      <Modal
        title="移动组织"
        open={moving}
        onCancel={() => setMoving(false)}
        onOk={() => void submitMove()}
        confirmLoading={saving}
        okText="确认移动"
        cancelText="取消"
        width={520}
        destroyOnHidden
        mask={{ closable: false }}
      >
        <div style={{ marginBottom: 12 }}>
          <Hint>
            移动会重写该组织及其所有子组织的路径，成员的主组织归属保持不变。
            它自己和它下面的组织已经从候选里剪掉了——原本就不允许移进自己的子树。
          </Hint>
        </div>
        <Form form={moveForm} layout="vertical">
          <Form.Item name="parentId" label="新的上级组织" tooltip="选「顶级组织（无上级）」即把它移成顶级组织">
            <OrgTreeSelect rootOption excludeIds={moveExcludeIds} placeholder="选择新的上级组织" />
          </Form.Item>
          <Form.Item name="sortNo" label="排序号">
            <InputNumber style={{ width: '100%' }} />
          </Form.Item>
        </Form>
      </Modal>
    </PageContainer>
  );
}

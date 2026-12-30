import { useEffect, useMemo, useState } from 'react';
import { Alert, Button, Drawer, Modal, Select, Tree } from 'antd';
import { get, put, reasonOf } from '@/api/client';
import { orgApi, toOrgTreeData, type OrgTreeSelectNode } from '@/api/org';
import { Hint } from '@/components/ui';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';

/**
 * 打开抽屉只需要认得出这个人；主组织取自列表行（primaryOrgId），
 * 完整的组织归属由抽屉自己按 userId 查 GET /users/{id}/orgs。
 */
export interface UserOrgSubject {
  id: number;
  username?: string;
  displayName?: string;
  primaryOrgId?: number;
}

/**
 * 用户多组织绑定。
 *
 * <p>后端 {@code PUT /users/{id}/orgs} 是「全量覆盖」：提交的 orgIds 会整体替换该用户现有的
 * 多组织关系，primaryOrgId 必须落在 orgIds 内，否则 {@code UserService.bindOrgs} 会静默改取第一个。
 * 因此这里不让管理员手填一个游离的主组织 ID —— 主组织下拉的候选恒等于已勾选的组织集合，
 * 勾选集合变化时若原主组织被移除则自动回落到第一个，界面上永远所见即所存。</p>
 *
 * <p>用可勾选的组织树而不是分页表格：{@code GET /users/{id}/orgs} 回传的是一串裸组织 ID
 * 而非分页 VO，而组织本身是层级结构。树用 {@code checkStrictly} 关掉父子联动 ——
 * 「隶属上级部门」不等于「同时隶属其每个下级」，联动勾选会把没打算绑定的组织一并提交。</p>
 *
 * <p>提交空集合等于把用户从所有组织里解绑，是不可逆的破坏性操作，单独走确认弹窗而不是直接保存。</p>
 */
export function UserOrgsDrawer({
  user,
  onClose,
  onSaved,
}: {
  user: UserOrgSubject | null;
  onClose: () => void;
  /** 保存成功后回调：用户列表的「主组织」列取自绑定结果，需回刷才不至于显示过期值 */
  onSaved?: () => void;
}) {
  const { hasPermission } = useSession();
  // PUT /users/{id}/orgs 在 ApiAccessRules 里按 user 模块前缀推导为 user:write，保存按钮据此控制
  const canWrite = hasPermission('user:write');

  const userId = user?.id;
  const primaryHint = user?.primaryOrgId;

  const [orgTree, setOrgTree] = useState<OrgTreeSelectNode[]>([]);
  const [orgIds, setOrgIds] = useState<number[]>([]);
  const [primaryOrgId, setPrimaryOrgId] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [confirmEmpty, setConfirmEmpty] = useState(false);

  useEffect(() => {
    // 切换或关闭抽屉时先清空上一位用户的编辑态：本组件常驻挂载，Drawer 的 destroyOnHidden 只销毁
    // 抽屉内容而销不掉这些 state，不复位会在重开时闪回上一个用户的勾选。
    setOrgIds([]);
    setPrimaryOrgId(null);
    setLoadError(null);
    setValidationError(null);
    setConfirmEmpty(false);
    setSaving(false);
    if (userId == null) {
      setLoading(false);
      return;
    }
    let active = true;
    setLoading(true);
    Promise.all([get<number[]>(`/api/v1/users/${userId}/orgs`), orgApi.tree()])
      .then(([ids, nodes]) => {
        if (!active) {
          return;
        }
        const bound = Array.from(new Set((ids ?? []).map(Number)));
        setOrgTree(toOrgTreeData(nodes));
        setOrgIds(bound);
        // 主组织必须落在绑定集合内；列表行带来的 primaryOrgId 若已不在集合中（历史脏数据），
        // 回落到第一个，与后端 bindOrgs 的推导保持一致
        setPrimaryOrgId(
          primaryHint != null && bound.includes(primaryHint) ? primaryHint : (bound[0] ?? null),
        );
      })
      .catch((error) => {
        if (!active) {
          return;
        }
        // 加载失败绝不能退化成「该用户没有组织」：那会诱导管理员保存一个空集合、把真实绑定全解掉。
        // 因此在页面上显示原因并禁用保存。
        setLoadError(reasonOf(error));
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });
    return () => {
      active = false;
    };
  }, [userId, primaryHint]);

  /** 组织 ID → 组织名，树没加载出来时下拉与提示退回显示 #id */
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

  /** 勾选变化：去重后写回，并保证主组织始终是集合内的一员（原主组织被取消勾选则回落到第一个） */
  const applyOrgIds = (nextIds: number[]) => {
    const unique = Array.from(new Set(nextIds));
    setOrgIds(unique);
    setPrimaryOrgId((prev) => (prev != null && unique.includes(prev) ? prev : (unique[0] ?? null)));
    setValidationError(null);
  };

  const doSave = async () => {
    if (userId == null || !canWrite) {
      return;
    }
    // 客户端兜底校验：主组织必须在提交的组织集合内，否则后端会静默改取第一个，与管理员的选择不符
    if (primaryOrgId != null && !orgIds.includes(primaryOrgId)) {
      setValidationError('主组织必须是已勾选的所属组织之一，请重新选择后再保存。');
      return;
    }
    setSaving(true);
    try {
      await put<void>(`/api/v1/users/${userId}/orgs`, {
        orgIds,
        primaryOrgId: orgIds.length > 0 ? primaryOrgId : null,
      });
      toastSuccess('组织绑定已更新');
      setConfirmEmpty(false);
      onSaved?.();
      onClose();
    } catch {
      // 拦截器已弹出失败原因（含组织不存在、跨租户等），保留当前勾选让管理员改完重试
    } finally {
      setSaving(false);
    }
  };

  const handleSave = () => {
    if (primaryOrgId != null && !orgIds.includes(primaryOrgId)) {
      setValidationError('主组织必须是已勾选的所属组织之一，请重新选择后再保存。');
      return;
    }
    if (orgIds.length === 0) {
      // 空集合 = 解除全部组织绑定，破坏性操作，先确认
      setConfirmEmpty(true);
      return;
    }
    void doSave();
  };

  // 入口按 user:read 开放（只读审计员需要查看用户的多组织归属，该信息在其他入口不可见），
  // 因此没有写权限时整棵编辑器要一起变哑：勾选、主组织下拉与保存同时失效，
  // 而不是保留一个点击后必然返回 403 的保存按钮。
  const readOnly = loading || loadError !== null || !canWrite;

  return (
    <Drawer
      title={user ? `组织绑定 · ${user.displayName || user.username || user.id}` : '组织绑定'}
      size={720}
      open={user !== null}
      onClose={onClose}
      destroyOnHidden
      footer={
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
          <Button onClick={onClose}>{canWrite ? '取消' : '关闭'}</Button>
          {canWrite ? (
            <Button type="primary" loading={saving} disabled={readOnly} onClick={handleSave}>
              保存
            </Button>
          ) : null}
        </div>
      }
    >
      {/*<div style={{ marginBottom: 12 }}>*/}
      {/*  <Hint>*/}
      {/*    {canWrite*/}
      {/*      ? '这里全量维护该用户的多组织归属：保存时勾选的集合会整体覆盖原有绑定，并从中指定一个主组织。组织之间不联动——勾选上级组织不会自动带上其下级。'*/}
      {/*      : '这里只读展示该用户的多组织归属。保存会整体覆盖原有绑定，因此需要 user:write 权限。'}*/}
      {/*  </Hint>*/}
      {/*</div>*/}

      {loadError ? (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 12 }}
          title="组织关系加载失败"
          description={`${loadError}　为避免误删现有绑定，已禁用保存，请关闭后重试。`}
        />
      ) : null}

      {validationError ? (
        <Alert type="warning" showIcon style={{ marginBottom: 12 }} title={validationError} />
      ) : null}

      <div style={{ marginBottom: 6 }}>
        <Hint>{canWrite ? '所属组织（勾选即绑定）' : '所属组织'}</Hint>
      </div>
      {orgTree.length === 0 ? (
        // defaultExpandAll 只在挂载时求值：组织树是异步获取的，若让 Tree 在 treeData=[]
        // 时先挂载，数据到达后已无可展开的节点，整棵树会保持折叠态，管理员需逐个展开。
        // 因此等数据到位再挂载。空数组本身也是真实情形（本租户尚未创建组织），一并如实说明。
        <Hint>{loading ? '正在加载组织树…' : '本租户当前没有可选的组织节点。'}</Hint>
      ) : (
        <Tree
          checkable
          checkStrictly
          selectable={false}
          disabled={readOnly}
          defaultExpandAll
          height={340}
          treeData={orgTree}
          checkedKeys={{ checked: orgIds, halfChecked: [] }}
          onCheck={(checked) => {
            const keys = Array.isArray(checked) ? checked : checked.checked;
            applyOrgIds(keys.map((key) => Number(key)));
          }}
        />
      )}
      <div style={{ margin: '8px 0 16px' }}>
        <Hint>
          {loading
            ? '正在加载组织关系…'
            : orgIds.length === 0
              ? '该用户尚未绑定任何组织。'
              : `已选 ${orgIds.length} 个组织。`}
        </Hint>
      </div>

      <div style={{ marginBottom: 6 }}>
        <Hint>主组织</Hint>
      </div>
      <Select
        style={{ width: '100%' }}
        disabled={readOnly || orgIds.length === 0}
        placeholder={orgIds.length === 0 ? '请先勾选所属组织' : '选择主组织'}
        value={primaryOrgId ?? undefined}
        onChange={(value) => setPrimaryOrgId(Number(value))}
        options={orgIds.map((id) => ({ value: id, label: orgNames.get(id) ?? `组织 #${id}` }))}
      />
      <div style={{ marginTop: 6 }}>
        <Hint>主组织必须是已勾选的所属组织之一；未指定时系统默认取所选组织中的第一个。</Hint>
      </div>

      <Modal
        title="解除该用户的全部组织绑定？"
        open={confirmEmpty}
        onCancel={() => setConfirmEmpty(false)}
        onOk={() => void doSave()}
        okText="确认解除"
        okButtonProps={{ danger: true, loading: saving }}
        cancelText="取消"
        width={480}
        mask={{ closable: false }}
      >
        <Hint style={{ display: 'block' }}>
          保存后该用户将不属于任何组织，主组织也会被一并清空。此操作会覆盖现有绑定且不可撤销。
        </Hint>
      </Modal>
    </Drawer>
  );
}

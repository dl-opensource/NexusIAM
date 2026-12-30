import { useMemo, type CSSProperties } from 'react';
import { TreeSelect } from 'antd';
import { loadOrgTreeQuietly, toOrgTreeData, type OrgTreeSelectNode } from '@/api/org';
import { NumberFallback, TagsFallback, deniedHint, notFoundOf, useOptionSource } from '@/components/optionSource';

/**
 * 组织树选择器。
 *
 * <p>组织是有层级的，扁平下拉会把「事业部 A 下的综合部」和「事业部 B 下的综合部」
 * 显示成两个一模一样的选项——重名部门在企业里是常态而不是意外。所以这里用 TreeSelect，
 * 节点标题带上编码（{@link toOrgTreeData} 已经做了）。</p>
 *
 * <p>降级口径与其它实体选择器一致：只有 403（当前账号没有 {@code org:read}）退回手填 ID
 * 并在控件下面说清原因；网络与 5xx 保留控件、把原因写进空态；组织树确实是空的属于第三种状态，
 * 保留控件并明确说明本租户尚无组织。</p>
 */

/** 剪掉整棵子树。excludeIds 来自 {@code orgApi.subtree}，已含全部后代，自顶向下剪一次就够 */
function prune(nodes: OrgTreeSelectNode[], blocked: Set<number>): OrgTreeSelectNode[] {
  const kept: OrgTreeSelectNode[] = [];
  nodes.forEach((node) => {
    if (blocked.has(node.value)) {
      return;
    }
    kept.push(node.children ? { ...node, children: prune(node.children, blocked) } : node);
  });
  return kept;
}

function contains(nodes: OrgTreeSelectNode[], id: number): boolean {
  return nodes.some((node) => node.value === id || (node.children ? contains(node.children, id) : false));
}

/** {@code /orgs/tree} 一次返回整棵树、不分页，因此值不在树内即表示组织已删除或属于其他租户；补占位项以避免显示为来源不明的裸数字 */
function withUnknownNodes(nodes: OrgTreeSelectNode[], values: number[]): OrgTreeSelectNode[] {
  const missing = values.filter((id) => id != null && !contains(nodes, id));
  if (missing.length === 0) {
    return nodes;
  }
  return [
    ...missing.map((id) => ({ title: `组织 #${id}（不在当前组织树里）`, value: id, key: id })),
    ...nodes,
  ];
}

interface Common {
  placeholder?: string;
  disabled?: boolean;
  style?: CSSProperties;
  /** 需从树中排除的组织 ID，如「移动组织时不能挂到自身或其子孙之下」 */
  excludeIds?: number[];
}

const ROOT_NODE: OrgTreeSelectNode = { title: '顶级组织（无上级）', value: 0, key: 0 };

export function OrgTreeSelect({
  value,
  onChange,
  placeholder,
  disabled,
  style,
  excludeIds,
  rootOption = false,
}: Common & {
  value?: number | null;
  onChange?: (next: number | undefined) => void;
  /**
   * 在候选最前面加一档「顶级组织（无上级）」，值为 0。
   *
   * <p>0 是后端认可的「没有上级」这一档真实取值（{@code orgApi.move} 的 {@code newParentId}、
   * 创建组织的 {@code parentId}），必须可选；用「清空下拉」表达该值会被理解为「未填写」。</p>
   *
   * <p>只对单选有意义：多选组织的场景没有「无上级」这一档，因此该 prop 不在
   * 共享的 {@link Common} 上，避免在 {@link OrgMultiTreeSelect} 上设置后不产生任何效果。</p>
   */
  rootOption?: boolean;
}) {
  const source = useOptionSource(loadOrgTreeQuietly);
  const { items } = source;
  const treeData = useMemo(() => {
    const full = toOrgTreeData(items);
    const blocked = excludeIds ?? [];
    const pruned = blocked.length === 0 ? full : prune(full, new Set(blocked));
    const withRoot = rootOption ? [ROOT_NODE, ...pruned] : pruned;
    return withUnknownNodes(withRoot, value == null ? [] : [value]);
  }, [items, excludeIds, value, rootOption]);

  if (source.denied) {
    return (
      <NumberFallback
        value={value}
        onChange={onChange}
        disabled={disabled}
        style={style}
        min={rootOption ? 0 : 1}
        placeholder={placeholder ?? (rootOption ? '组织 ID，0 = 顶级组织' : '组织 ID')}
        hint={deniedHint('组织', 'org:read')}
      />
    );
  }

  return (
    <TreeSelect
      showSearch
      allowClear
      treeData={treeData}
      treeNodeFilterProp="title"
      disabled={disabled}
      style={style ?? { width: '100%' }}
      placeholder={placeholder ?? '选择组织'}
      value={value ?? undefined}
      onChange={(next: number | undefined) => onChange?.(next == null ? undefined : Number(next))}
      notFoundContent={notFoundOf(source, '本租户还没有组织', '无匹配项')}
    />
  );
}

/** 多个组织（权限复核范围这一类）。值是数字数组 */
export function OrgMultiTreeSelect({
  value,
  onChange,
  placeholder,
  disabled,
  style,
  excludeIds,
}: Common & { value?: number[]; onChange?: (next: number[]) => void }) {
  const source = useOptionSource(loadOrgTreeQuietly);
  const { items } = source;
  const selected = value ?? [];
  const treeData = useMemo(() => {
    const full = toOrgTreeData(items);
    const blocked = excludeIds ?? [];
    const pruned = blocked.length === 0 ? full : prune(full, new Set(blocked));
    return withUnknownNodes(pruned, value ?? []);
  }, [items, excludeIds, value]);

  if (source.denied) {
    return (
      <TagsFallback
        value={selected}
        onChange={onChange}
        disabled={disabled}
        style={style}
        placeholder={placeholder ?? '输入组织 ID 后回车，可填多个'}
        hint={deniedHint('组织', 'org:read')}
      />
    );
  }

  return (
    <TreeSelect
      multiple
      showSearch
      allowClear
      treeData={treeData}
      treeNodeFilterProp="title"
      disabled={disabled}
      style={style ?? { width: '100%' }}
      placeholder={placeholder ?? '选择组织，可多选'}
      value={selected}
      onChange={(next: number[]) => onChange?.(next.map(Number).filter((id) => Number.isFinite(id)))}
      notFoundContent={notFoundOf(source, '本租户还没有组织', '无匹配项')}
    />
  );
}

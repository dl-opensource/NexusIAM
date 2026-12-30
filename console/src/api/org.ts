import { get, post, put, del, type PageResult } from './client';
import type { PageQuery } from './client';

/** com.nexusiam.identity.dto.OrgVO */
export interface OrgVO {
  id: number;
  tenantId?: number;
  parentId?: number;
  code?: string;
  name?: string;
  type?: string;
  path?: string;
  level?: number;
  sortNo?: number;
  leaderUserId?: number;
  phone?: string;
  email?: string;
  status?: string;
  externalId?: string;
  idSourceId?: number;
  createdAt?: string;
  children?: OrgVO[];
}

export interface OrgTreeSelectNode {
  title: string;
  value: number;
  key: number;
  children?: OrgTreeSelectNode[];
}

/**
 * 组织树渲染口径。
 */
export interface OrgTreeBuildOptions {
  /**
   * 节点标题是否带上组织编码。默认 {@code true}。
   *
   * <p>下拉类控件（选主组织、移动组织的上级）要带：不同事业部下都有「综合部」，
   * 只显示名称会让人选错节点。左侧常驻的组织导航树反过来要关掉：编码在每行后面拖一长串，
   * 树的层级本身反而看不清了。要看编码点开节点，右侧详情里就有一整行。</p>
   */
  showCode?: boolean;
}

/** 节点标题：带不带编码两档，{@code name} 缺失时退回 id，否则树上会出现一行空白。 */
function treeTitleOf(node: OrgVO, showCode: boolean): string {
  const name = node.name ?? String(node.id);
  return showCode && node.code ? `${name}（${node.code}）` : name;
}

/**
 * 组织树 → TreeSelect / Tree 需要的结构。
 *
 * 标题默认带上编码，因为不同部门重名很常见（每个事业部下都有一个"综合部"），
 * 只显示名称会让管理员选错节点；不需要编码的地方（左侧导航树）传
 * {@code { showCode: false }}。
 */
export function toOrgTreeData(
  nodes?: OrgVO[] | null,
  options?: OrgTreeBuildOptions,
): OrgTreeSelectNode[] {
  const showCode = options?.showCode !== false;
  return (nodes ?? []).map((node) => ({
    title: treeTitleOf(node, showCode),
    value: node.id,
    key: node.id,
    children: node.children && node.children.length > 0 ? toOrgTreeData(node.children, options) : undefined,
  }));
}

/**
 * 按关键字裁剪组织树：命中名称或编码的节点连同其祖先一起保留，其余剪掉。
 *
 * <p>与后端 {@code OrgService.tree(keyword)} 同一套规则。只留命中节点是不行的 ——
 * 树是按 children 递归渲染的，父节点被剪掉，命中的那个子节点就再也挂不上去。
 * 命中的节点不再往下保留子孙：搜「研发部」要的是那个部门本身，
 * 把它下面两百个人一起摊开只会把命中项顶出可视区。</p>
 *
 * <p>在本地裁剪而不是每敲一个字打一次接口：整棵树本来就已经为组织下拉加载在内存里了。</p>
 */
export function filterOrgTree(nodes: OrgVO[] | undefined | null, keyword: string): OrgVO[] {
  const wanted = keyword.trim().toLowerCase();
  if (wanted === '') {
    return nodes ?? [];
  }
  const kept: OrgVO[] = [];
  for (const node of nodes ?? []) {
    const hit = (node.name ?? '').toLowerCase().includes(wanted)
      || (node.code ?? '').toLowerCase().includes(wanted);
    if (hit) {
      kept.push({ ...node, children: [] });
      continue;
    }
    const children = filterOrgTree(node.children, wanted);
    if (children.length > 0) {
      kept.push({ ...node, children });
    }
  }
  return kept;
}

/**
 * 静默取整棵组织树，供 {@code useOptionSource} 使用。
 *
 * <p>{@code silent} 是必需的：组织树是「表单里的组织下拉」与「列表左栏的筛选树」的公共依赖，
 * 取不到时由控件自己在界面上说清原因（403 退回手填、5xx 摊出原因与重试），
 * 再弹一个全局 toast 就是把同一件事说两遍。</p>
 *
 * <p>模块级常量而不是内联箭头函数：{@code useOptionSource} 以取数函数为 effect 依赖，
 * 每次渲染新建就会无限重发。</p>
 */
export const loadOrgTreeQuietly = () =>
  get<OrgVO[]>('/api/v1/orgs/tree', undefined, { silent: true }).then((nodes) => nodes ?? []);

export const orgApi = {
  tree: (rootId?: number) => get<OrgVO[]>('/api/v1/orgs/tree', { rootId }),
  get: (id: number) => get<OrgVO>(`/api/v1/orgs/${id}`),
  children: (id: number) => get<OrgVO[]>(`/api/v1/orgs/${id}/children`),
  subtree: (id: number) => get<number[]>(`/api/v1/orgs/${id}/subtree`),
  users: (id: number, query: PageQuery) => get<PageResult<Record<string, unknown>>>(`/api/v1/orgs/${id}/users`, query),
  create: (body: Record<string, unknown>) => post<number>('/api/v1/orgs', body),
  update: (id: number, body: Record<string, unknown>) => put<void>(`/api/v1/orgs/${id}`, body),
  move: (id: number, body: { newParentId?: number | null; sortNo?: number }) =>
    post<void>(`/api/v1/orgs/${id}/move`, body),
  remove: (id: number) => del<void>(`/api/v1/orgs/${id}`),
};

import type { ReactNode } from 'react';
import type { MenuProps } from 'antd';
import type { AppRoute } from '@/routes/types';

type MenuItem = NonNullable<MenuProps['items']>[number];

const DEFAULT_GROUP_ORDER = 100;
const DEFAULT_ORDER = 100;

/** 把中文原文换成词条表里的写法；缺省原样返回，所以不传也不会少一个字 */
export type Translate = (text: string) => string;

const passthrough: Translate = (text) => text;

/** 一个页面在导航里的形态：菜单项、顶栏横向项、标签页标题、面包屑末级都从这里取。 */
export interface NavLeaf {
  path: string;
  title: string;
  /** 所属分组名；顶层项没有 */
  group?: string;
  icon?: ReactNode;
  permission?: string;
  /** 组内位置；顶层项用它决定与分组的混排顺序 */
  order: number;
}

/** 一个分组及其页面。 */
export interface NavGroup {
  title: string;
  icon?: ReactNode;
  items: NavLeaf[];
  /** 分组在导航中的位置，取成员的最小 groupOrder */
  order: number;
}

/**
 * 权限过滤之后的导航模型。
 *
 * <p>五种外壳布局共享该模型：它们只是把同一棵树渲染在不同位置（侧栏嵌套 / 图标窄列 / 顶栏横向），
 * 而不是各自再过滤一遍。分叉点必须只有一个，否则会出现顶栏可见而侧栏缺失的不一致。</p>
 */
export interface NavModel {
  /** 没有分组归属的顶层项，例如概览 */
  topLevel: NavLeaf[];
  groups: NavGroup[];
  /** 所有可见页面，按分组顺序展开；标签页与面包屑用它反查 */
  leaves: NavLeaf[];
}

/**
 * 由路由表推导导航模型，并按当前用户的权限码过滤。
 *
 * <p>菜单不从路由表另存一份导航配置，是为了避免「页面能访问但菜单里没有」这类漂移；
 * 无权限的条目直接不渲染，比渲染后再禁用更干净。</p>
 */
export function buildNavModel(routes: AppRoute[], hasPermission: (code: string) => boolean): NavModel {
  const visible = routes.filter(
    (route) => !route.hideInMenu && (!route.permission || hasPermission(route.permission)),
  );

  const topLevel: NavLeaf[] = [];
  const buckets = new Map<string, AppRoute[]>();
  for (const route of visible) {
    if (!route.group) {
      topLevel.push(toLeaf(route));
      continue;
    }
    const members = buckets.get(route.group);
    if (members) {
      members.push(route);
    } else {
      buckets.set(route.group, [route]);
    }
  }

  topLevel.sort((a, b) => a.order - b.order);

  const groups: NavGroup[] = [];
  for (const [title, members] of buckets) {
    groups.push({
      title,
      icon: members.find((route) => route.groupIcon)?.groupIcon,
      items: [...members]
        .sort((a, b) => (a.order ?? DEFAULT_ORDER) - (b.order ?? DEFAULT_ORDER))
        .map(toLeaf),
      order: Math.min(...members.map((route) => route.groupOrder ?? DEFAULT_GROUP_ORDER)),
    });
  }
  groups.sort((a, b) => a.order - b.order);

  return { topLevel, groups, leaves: [...topLevel, ...groups.flatMap((group) => group.items)] };
}

/**
 * 侧栏的「分组 → 页面」嵌套菜单。
 *
 * 顶层项与分组按各自的 order 混排，取值口径与该模型的既有约定一致。
 */
export function buildNestedItems(model: NavModel, t: Translate = passthrough): MenuItem[] {
  const nodes: { order: number; item: MenuItem }[] = [
    ...model.topLevel.map((leaf) => ({ order: leaf.order, item: toMenuItem(leaf, t) })),
    ...model.groups.map((group) => ({
      order: group.order,
      item: {
        key: `group:${group.title}`,
        label: t(group.title),
        icon: group.icon,
        children: group.items.map((leaf) => toMenuItem(leaf, t)),
      },
    })),
  ];
  return nodes.sort((a, b) => a.order - b.order).map((node) => node.item);
}

/**
 * 双列菜单最左侧的窄列：顶层项在前，之后每个分组一项。
 *
 * 窄列里刻意不写 label 以外的文字，展开时靠 tooltip；折叠到 56px 时同一份数据仍然可用。
 */
export function buildRailItems(model: NavModel, t: Translate = passthrough): MenuItem[] {
  return [
    ...model.topLevel.map((leaf) => ({ key: leaf.path, icon: leaf.icon, label: t(leaf.title) })),
    ...model.groups.map((group) => ({ key: `group:${group.title}`, icon: group.icon, label: t(group.title) })),
  ];
}

/**
 * 混合布局顶栏的一级横向菜单：分组带 children，鼠标悬停展开该组的页面。
 *
 * <p>分组项必须包含子项，否则点击分组只能「切换上下文」而没有直接去处——横向菜单里
 * 一个点不动的条目比少一个条目更难懂。</p>
 */
export function buildGroupItems(model: NavModel, t: Translate = passthrough): MenuItem[] {
  return [
    ...model.topLevel.map((leaf) => ({ key: leaf.path, icon: leaf.icon, label: t(leaf.title) })),
    ...model.groups.map((group) => ({
      key: `group:${group.title}`,
      icon: group.icon,
      label: t(group.title),
      children: group.items.map((leaf) => toMenuItem(leaf, t)),
    })),
  ];
}

/** 双列 / 混合布局侧栏里的页面列表（扁平，不再嵌一层分组）。 */
export function buildLeafItems(items: NavLeaf[], t: Translate = passthrough): MenuItem[] {
  return items.map((leaf) => toMenuItem(leaf, t));
}

/**
 * 当前路径落在哪个分组：双列与混合布局要据此决定第二列 / 侧栏画什么。
 *
 * <p>顶层项返回 undefined——它没有「同组兄弟」，此时第二列就只列它自己。</p>
 */
export function activeGroupOf(model: NavModel, path: string): NavGroup | undefined {
  return model.groups.find((group) => group.items.some((item) => isOnPath(item.path, path)));
}

/** 这一组里应当高亮的那一项：详情页要退回它的列表页，所以取最长前缀。 */
export function activeLeafOf(items: NavLeaf[], path: string): NavLeaf | undefined {
  const matched = items
    .filter((item) => isOnPath(item.path, path))
    .sort((a, b) => b.path.length - a.path.length);
  return matched[0];
}

/**
 * 查一条真实路径对应的路由：精确 → 模式 → 最长前缀。
 *
 * <p>导出而不只服务内部，是因为标签页要用它判定「持久化里存的那条路径现在还在不在路由表上」；
 * 只留标题不校验的话，一个被下线的页面会变成一个点开就 404 的标签。</p>
 */
export function findRouteFor(routes: AppRoute[], path: string): AppRoute | undefined {
  const byExact = routes.find((route) => route.path === path);
  const byPattern = routes.find((route) => route.path.includes(':') && matchesPattern(route.path, path));
  const byPrefix = routes
    .filter((route) => !route.path.includes(':') && path.startsWith(`${route.path}/`))
    .sort((a, b) => b.path.length - a.path.length)[0];
  return byExact ?? byPattern ?? byPrefix;
}

/**
 * 反查任意路径的标题与图标，供标签页与面包屑使用。
 *
 * <p>先取精确路径，再按路由模式匹配（{@code /sso/apps/:id/provisioning} 这类带参路径
 * 只有这一步能命中，标题因此不会退化为一段数字），最后按最长前缀匹配（详情页把 id
 * 直接拼在列表路径后面）。均未命中时以路径末段兜底，404 页也需有可显示的标题。</p>
 */
export function resolveNavLeaf(routes: AppRoute[], path: string): NavLeaf {
  const route = findRouteFor(routes, path);

  if (!route) {
    return { path, title: lastSegment(path), order: DEFAULT_ORDER };
  }
  // 只有前缀匹配会留下尾段（列表路径后面的 id 之类），带参路径的该段已由模式匹配消费
  const tail = path.startsWith(`${route.path}/`) ? lastSegment(path.slice(route.path.length)) : '';
  return {
    // 返回的 path 是查询用的真实路径而不是路由模式：标签页要能同时开两个不同的详情页
    path,
    title: route.hideInMenu && tail ? `${route.title} · ${tail}` : route.title,
    group: route.group,
    icon: route.icon,
    permission: route.permission,
    order: route.order ?? DEFAULT_ORDER,
  };
}

/**
 * 面包屑用的层级：分组名 + 页面名，顶层项只有页面名。
 *
 * <p>模型里只存了菜单可见的页面，所以详情页与 /profile 这类不在导航里的路径要再拿
 * {@code routes} 走一次反查，不然面包屑末级会显示成地址栏里的 'profile'。</p>
 */
export function breadcrumbOf(
  model: NavModel,
  routes: AppRoute[],
  path: string,
): { group?: string; title: string; icon?: ReactNode } {
  const exact = model.leaves.find((item) => item.path === path);
  if (exact) {
    return { group: exact.group, title: exact.title, icon: exact.icon };
  }
  const group = activeGroupOf(model, path);
  const active = activeLeafOf(group ? group.items : model.topLevel, path);
  if (active) {
    return { group: group?.title, title: active.title, icon: active.icon };
  }
  const leaf = resolveNavLeaf(routes, path);
  return { group: group?.title, title: leaf.title, icon: leaf.icon };
}

function toLeaf(route: AppRoute): NavLeaf {
  return {
    path: route.path,
    title: route.title,
    group: route.group,
    icon: route.icon,
    permission: route.permission,
    order: route.order ?? DEFAULT_ORDER,
  };
}

function toMenuItem(leaf: NavLeaf, t: Translate): MenuItem {
  return { key: leaf.path, label: t(leaf.title), icon: leaf.icon };
}

function matchesPattern(pattern: string, path: string): boolean {
  const expected = pattern.split('/').filter(Boolean);
  const actual = path.split('/').filter(Boolean);
  if (expected.length !== actual.length) {
    return false;
  }
  return expected.every((segment, index) => segment.startsWith(':') || segment === actual[index]);
}

function isOnPath(itemPath: string, path: string): boolean {
  return path === itemPath || path.startsWith(`${itemPath}/`);
}

function lastSegment(path: string): string {
  return path.split('/').filter(Boolean).pop() ?? path;
}

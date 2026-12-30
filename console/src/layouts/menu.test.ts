// 运行：pnpm test（Node >= 22.18，原生剥离 TS 类型；纯计算，不需要 DOM、构建或后端）
import test from 'node:test';
import assert from 'node:assert/strict';
import { buildNavModel, activeGroupOf, findRouteFor } from './menu.ts';
import type { AppRoute } from '../routes/types.ts';

/**
 * 导航模型是五种外壳布局共享的<b>唯一</b>权限过滤点。
 *
 * <p>侧栏嵌套、图标窄列、顶栏横向都只是把同一棵树画在不同位置。分叉点必须只有一个，
 * 否则会出现「顶栏可进入、侧栏中缺失」这类漂移。这里固定过滤与排序的口径，
 * 以及「leaves 是标签页与面包屑的反查来源」这条约定——它漏一项，
 * 表现是某个页面的标签页标题或面包屑末级突然变成路径原文。</p>
 */

function route(path: string, extra: Partial<AppRoute> = {}): AppRoute {
  return { path, title: path, element: null, ...extra };
}

const ROUTES: AppRoute[] = [
  route('/dashboard', { title: '概览', order: 1 }),
  route('/identity/users', { title: '用户', group: '身份管理', groupOrder: 10, order: 2, permission: 'user:read' }),
  route('/identity/orgs', { title: '组织', group: '身份管理', groupOrder: 10, order: 1, permission: 'org:read' }),
  route('/identity/hidden', { title: '隐藏详情', group: '身份管理', hideInMenu: true }),
  route('/audit/logs', { title: '审计', group: '审计与告警', groupOrder: 20, order: 1, permission: 'audit:read' }),
  route('/public/no-perm', { title: '无权限声明', group: '审计与告警', groupOrder: 20, order: 2 }),
];

test('无权限的条目直接不渲染，而不是渲染后禁用', () => {
  const model = buildNavModel(ROUTES, (code) => code === 'user:read');
  const paths = model.leaves.map((leaf) => leaf.path);
  assert.ok(paths.includes('/identity/users'));
  assert.ok(!paths.includes('/identity/orgs'), '没有 org:read 就不该出现组织菜单');
  assert.ok(!paths.includes('/audit/logs'));
});

test('没有声明 permission 的路由对所有人可见', () => {
  const model = buildNavModel(ROUTES, () => false);
  const paths = model.leaves.map((leaf) => leaf.path);
  assert.ok(paths.includes('/dashboard'));
  assert.ok(paths.includes('/public/no-perm'));
});

test('hideInMenu 的路由不进导航，即便有权限', () => {
  const model = buildNavModel(ROUTES, () => true);
  assert.ok(!model.leaves.some((leaf) => leaf.path === '/identity/hidden'));
});

test('整组成员都无权限时该分组消失，不留空壳', () => {
  const partial = buildNavModel(ROUTES, (code) => code === 'user:read');
  const audit = partial.groups.find((group) => group.title === '审计与告警');
  assert.ok(audit, '该组还剩一条无权限声明的路由，分组本身应当保留');
  assert.deepEqual(audit.items.map((i) => i.path), ['/public/no-perm'],
    '被拒的那条必须从组里消失，而不是留着禁用');
  const none = buildNavModel(ROUTES.filter((r) => r.permission), () => false);
  assert.equal(none.groups.length, 0, '整组成员都被拒时不留空壳分组');
});

test('分组按成员最小 groupOrder 排序，组内按 order 排序', () => {
  const model = buildNavModel(ROUTES, () => true);
  assert.deepEqual(model.groups.map((g) => g.title), ['身份管理', '审计与告警']);
  const identity = model.groups[0];
  assert.deepEqual(identity.items.map((i) => i.path), ['/identity/orgs', '/identity/users'],
    '组内 order 小的在前');
  assert.equal(identity.order, 10);
});

test('顶层项按 order 排序，且与分组分开存放', () => {
  const model = buildNavModel([
    route('/b', { order: 5 }), route('/a', { order: 1 }),
    route('/g/x', { group: 'G', groupOrder: 1 }),
  ], () => true);
  assert.deepEqual(model.topLevel.map((l) => l.path), ['/a', '/b']);
  assert.equal(model.groups.length, 1);
});

test('leaves 覆盖所有可见页面：标签页与面包屑靠它反查', () => {
  const model = buildNavModel(ROUTES, () => true);
  const visible = ROUTES.filter((r) => !r.hideInMenu).map((r) => r.path).sort();
  assert.deepEqual(model.leaves.map((l) => l.path).sort(), visible);
});

test('缺省 order 落到 100，不会把未声明的项排到最前', () => {
  const model = buildNavModel([
    route('/late'), route('/early', { order: 1 }),
  ], () => true);
  assert.deepEqual(model.topLevel.map((l) => l.path), ['/early', '/late']);
});

test('activeGroupOf 按路径反查所属分组', () => {
  const model = buildNavModel(ROUTES, () => true);
  assert.equal(activeGroupOf(model, '/identity/users')?.title, '身份管理');
  assert.equal(activeGroupOf(model, '/dashboard'), undefined);
});

test('findRouteFor 能找到 hideInMenu 的路由：可访问但不进菜单是两件事', () => {
  assert.equal(findRouteFor(ROUTES, '/identity/hidden')?.title, '隐藏详情');
  assert.equal(findRouteFor(ROUTES, '/nope'), undefined);
});
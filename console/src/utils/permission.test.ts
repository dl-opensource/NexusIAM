// 运行：pnpm test（Node >= 22.18，原生剥离 TS 类型；纯计算，不需要 DOM、构建或后端）
import test from 'node:test';
import assert from 'node:assert/strict';
import { matchesPermission } from './permission.ts';

/**
 * 前端权限码匹配必须与服务端 {@code PermissionCodeMatcher} 逐例同口径。
 *
 * <p>服务端是唯一裁定者，前端实现仅决定菜单与按钮的显隐。口径分叉的两种表现都难以定位：
 * 「菜单点击后被服务端 403」，或「服务端放行、菜单却隐藏」。因此这里将服务端
 * 的三条规则（精确相等、全通配 {@code *}、前缀通配 {@code xxx:*}）连同边界一起固定。</p>
 *
 * <p>最关键的一条是前缀按 {@code app:} 截断而不是按字符截断：写成
 * {@code target.startsWith(code.replace('*',''))} 会让 {@code app:*} 覆盖
 * {@code application:read}，那是一次真实的越权显示。</p>
 */

test('精确相等命中', () => {
  assert.equal(matchesPermission(['user:read'], 'user:read'), true);
});

test('全通配 * 覆盖一切', () => {
  assert.equal(matchesPermission(['*'], 'user:read'), true);
  assert.equal(matchesPermission(['*'], 'anything:at:all'), true);
});

test('前缀通配覆盖同命名空间下的动作', () => {
  assert.equal(matchesPermission(['user:*'], 'user:read'), true);
  assert.equal(matchesPermission(['user:*'], 'user:reset-password'), true);
});

test('前缀通配按冒号截断，不覆盖名字更长的其它模块', () => {
  assert.equal(matchesPermission(['app:*'], 'application:read'), false,
    'app:* 覆盖 application:read 就是越权显示：前缀必须按 app: 截断而不是按字符');
  assert.equal(matchesPermission(['user:*'], 'username:read'), false);
});

test('被校验方的通配不参与匹配：持有 user:* 不等于拥有字面量 user:*', () => {
  assert.equal(matchesPermission(['user:*'], 'user:*'), true,
    '这里为真是因为前缀规则恰好覆盖，而不是因为把 required 当成了模式');
  assert.equal(matchesPermission(['user:read'], 'user:*'), false,
    '绝不能反过来让 required 里的通配自证成立');
  assert.equal(matchesPermission(['user:read'], '*'), false);
});

test('空授予集一律不命中', () => {
  assert.equal(matchesPermission(undefined, 'user:read'), false);
  assert.equal(matchesPermission([], 'user:read'), false);
});

test('空的被校验码一律不命中', () => {
  assert.equal(matchesPermission(['*'], ''), false);
  assert.equal(matchesPermission(['*'], '   '), false);
});

test('被校验码两侧空白被裁掉后再比对（与服务端 trim 一致）', () => {
  assert.equal(matchesPermission(['user:read'], '  user:read  '), true);
});

test('授予集里的空串被跳过，不会意外命中', () => {
  assert.equal(matchesPermission(['', 'user:read'], 'user:read'), true);
  assert.equal(matchesPermission([''], 'user:read'), false);
});

test('多条授予码里只要一条命中即可', () => {
  assert.equal(matchesPermission(['role:read', 'user:*', 'app:read'], 'user:write'), true);
  assert.equal(matchesPermission(['role:read', 'app:read'], 'user:write'), false);
});

test('大小写敏感：权限码不做归一化', () => {
  assert.equal(matchesPermission(['User:Read'], 'user:read'), false);
});

test('裸 * 之外以 * 结尾但没有冒号的码不构成前缀通配', () => {
  assert.equal(matchesPermission(['user*'], 'user:read'), false,
    '规则只接受 xxx:* ；user* 既不是全通配也不是前缀通配，必须不命中');
});
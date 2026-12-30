// 运行：pnpm test（Node >= 22.18，原生剥离 TS 类型；只需要一个 window.location 桩）
import test from 'node:test';
import assert from 'node:assert/strict';

/**
 * 租户前缀的补与剥。
 *
 * <p>这两个函数服务的是<b>绕过 React Router 的整页跳转</b>（{@code window.location.*} 与
 * {@code <a href>}），basename 管不着它们。出错的表现分两类，难度差很远：
 * 多补/漏补一个后端前缀是响亮的 404；而漏补一条 SPA 路由的租户前缀是<b>静默</b>的——
 * 界面显示 A 租户的品牌、数据却是默认租户的。所以这里重点钉后者。</p>
 *
 * <p>模块内的 {@code cached} 一旦算出就不再失效，因此每个场景都用带唯一 query 的
 * 动态 import 取一份全新模块实例，而不是共享同一份缓存。</p>
 */

let seq = 0;

async function tenantModule(pathname: string, search = '') {
  (globalThis as unknown as { window: unknown }).window = { location: { pathname, search } };
  seq += 1;
  return import(`./tenant.ts?case=${seq}`);
}

test('路径式入口：basename 与请求头编码分别取原文与解码值', async () => {
  const m = await tenantModule('/t/acme-corp/identity/users');
  assert.equal(m.tenantBasename(), '/t/acme-corp');
  assert.equal(m.tenantCode(), 'acme-corp');
});

test('编码租户：base 保留原文（BrowserRouter 做字面前缀比对），头用解码值', async () => {
  const m = await tenantModule('/t/a%20b/login');
  assert.equal(m.tenantBasename(), '/t/a%20b',
    'base 解码后与地址栏原文不同会让整站路由集体失效');
  assert.equal(m.tenantCode(), 'a b');
});

test('?tenant= 入口：认租户但不加前缀（协议端点跳来的登录页）', async () => {
  const m = await tenantModule('/login', '?tenant=acme');
  assert.equal(m.tenantCode(), 'acme');
  assert.equal(m.tenantBasename(), '/',
    'frontendLoginUrl 是部署期固定绝对地址，拼成 /t/{code}/login 会让整站路由失效');
});

test('无租户入口：base 为 /，补前缀是恒等变换', async () => {
  const m = await tenantModule('/dashboard');
  assert.equal(m.tenantBasename(), '/');
  assert.equal(m.withTenantBase('/identity/users'), '/identity/users');
  assert.equal(m.stripTenantBase('/identity/users'), '/identity/users');
});

test('补前缀幂等：已带前缀的原样返回，不会拼成 /t/x/t/x/users', async () => {
  const m = await tenantModule('/t/acme/login');
  assert.equal(m.withTenantBase('/t/acme/identity/users'), '/t/acme/identity/users');
  assert.equal(m.withTenantBase('/t/acme'), '/t/acme');
  assert.equal(m.withTenantBase('/t/acme?x=1'), '/t/acme?x=1');
  assert.equal(m.withTenantBase('/t/acme#f'), '/t/acme#f');
});

test('补前缀只作用于站内绝对路径', async () => {
  const m = await tenantModule('/t/acme/login');
  assert.equal(m.withTenantBase('/identity/users'), '/t/acme/identity/users');
  assert.equal(m.withTenantBase('https://evil.example/x'), 'https://evil.example/x');
  assert.equal(m.withTenantBase('identity/users'), 'identity/users');
});

test('后端协议端点与静态资源不补前缀（补了会 404）', async () => {
  const m = await tenantModule('/t/acme/login');
  for (const path of ['/api/v1/users', '/oauth2/authorize', '/connect/authorize', '/userinfo',
    '/.well-known/openid-configuration', '/saml2/metadata', '/cas/login', '/scim/v2/Users',
    '/forward-auth/check', '/actuator/health', '/v3/api-docs', '/swagger-ui/index.html',
    '/assets/index.js', '/favicon.ico', '/robots.txt']) {
    assert.equal(m.withTenantBase(path), path, `不该给后端/静态地址补租户前缀: ${path}`);
  }
});

test('联邦登录端点不补前缀，但控制台的 /sso/* 前端路由必须补', async () => {
  const m = await tenantModule('/t/acme/login');
  // 网关是 location ~ ^/sso/upstream(/|$)，只有这一段归后端
  assert.equal(m.withTenantBase('/sso/upstream/acme-saml'), '/sso/upstream/acme-saml');
  assert.equal(m.withTenantBase('/sso/upstream/acme-saml/callback'), '/sso/upstream/acme-saml/callback');
  // 这些是控制台自己的 SPA 路由：漏补前缀会静默落到默认租户
  for (const path of ['/sso/apps', '/sso/tokens', '/sso/upstream-idps', '/sso/saml-sps',
    '/sso/signing-keys', '/sso/user-links', '/sso/cas-services', '/sso/proxy-routes',
    '/sso/protocol-bridges']) {
    assert.equal(m.withTenantBase(path), `/t/acme${path}`,
      `控制台 SPA 路由必须补租户前缀，否则整页跳转静默丢租户: ${path}`);
  }
});

test('/sso/upstream-idps 是 SPA 路由，不能被联邦前缀按字符匹配', async () => {
  const m = await tenantModule('/t/acme/login');
  assert.equal(m.withTenantBase('/sso/upstream-idps'), '/t/acme/sso/upstream-idps');
});

test('剥前缀只在完整一段时生效', async () => {
  const m = await tenantModule('/t/acme/login');
  assert.equal(m.stripTenantBase('/t/acme/identity/users'), '/identity/users');
  assert.equal(m.stripTenantBase('/t/acme'), '/');
  assert.equal(m.stripTenantBase('/t/acme-corp/users'), '/t/acme-corp/users',
    '前缀相同但不是同一个租户入口，不能剥');
  assert.equal(m.stripTenantBase('/identity/users'), '/identity/users');
});

test('补与剥互为逆运算：登录回跳不会多拼也不会漏拼', async () => {
  const m = await tenantModule('/t/acme/login');
  for (const route of ['/dashboard', '/identity/users', '/sso/apps', '/brand/settings']) {
    assert.equal(m.stripTenantBase(m.withTenantBase(route)), route);
  }
});
// 运行：pnpm test（Node >= 22.18，原生剥离 TS 类型；纯计算，不需要 DOM、构建或后端）
import test from 'node:test';
import assert from 'node:assert/strict';
import { entryRedirect, isSafeInternalPath, isSafeLinkTarget, safeRedirect, withRedirect } from './redirect.ts';

const TAB = '\t';
const LF = '\n';
const CR = '\r';
const NUL = '\0';
const SOH = '\x01';
const DEL = '\x7f';
const BS = '\\';
/** 与浏览器等价：任意基准都行，站内地址解析后必须还在这个源上。 */
const BROWSER_BASE = 'https://good.example';

const INTERNAL = [
  '/dashboard',
  '/',
  '/users?pageNum=1&pageSize=20',
  '/t/acme-corp/login',
  '/oauth2/authorize?response_type=code&client_id=sample&redirect_uri=https%3A%2F%2Fapp%2Fcb&state=a+b',
  '/a/b%20c',
  '/#frag',
  '/%2F%2Fevil.com',
];

const OFFSITE = [
  null,
  undefined,
  '',
  '   ',
  'dashboard',
  'https://evil.com',
  '//evil.com',
  '/' + BS + 'evil.com',
  '/' + BS + '/evil.com',
  '/' + BS + BS + 'evil.com',
  'javascript:alert(1)',
  'data:text/html,<script>alert(1)</script>',
  // 浏览器删掉任意位置的 TAB/LF/CR 之后就变成 //evil.com，旧守卫只看第二个字符所以放行了
  '/' + TAB + '/evil.com',
  '/' + LF + '/evil.com',
  '/' + CR + '/evil.com',
  TAB + '//evil.com',
  ' /' + TAB + '/evil.com',
  '/' + NUL + '/evil.com',
  '/' + SOH + '//evil.com',
  '/' + DEL + '/evil.com',
  '/' + '\v' + '/evil.com',
  '/' + '\f' + '/evil.com',
  // 点段折叠后 pathname 变成 //evil.com：origin 仍是本站，再跳一次就出站
  '/a/..//evil.com',
  '/a/../..//evil.com',
  '/a' + BS + '..' + BS + '..//evil.com',
];

test('isSafeInternalPath 放行站内路径', () => {
  for (const raw of INTERNAL) {
    assert.equal(isSafeInternalPath(raw), true, raw);
  }
});

test('isSafeInternalPath 挡掉站外地址与控制字符绕过', () => {
  for (const raw of OFFSITE) {
    assert.equal(isSafeInternalPath(raw), false, JSON.stringify(raw));
  }
});

test('放行的地址经浏览器解析后仍在同一个源，且归一化结果本身不会再出站', () => {
  for (const raw of [...INTERNAL, ...OFFSITE, '/' + TAB + 'dashboard', '/x?a=b c&d=+e#f', '/ /evil.com']) {
    if (!isSafeInternalPath(raw)) {
      continue;
    }
    const target = safeRedirect(raw);
    assert.equal(new URL(target, BROWSER_BASE).origin, BROWSER_BASE, JSON.stringify(raw));
    assert.ok(target.startsWith('/') && !/^[/\\]/.test(target.slice(1)), target);
    // 幂等：归一化后的值再走一遍守卫与归一化都不变形，往返登录/注册才不会漂移
    assert.equal(safeRedirect(target), target);
    assert.equal(isSafeInternalPath(target), true);
  }
});

test('safeRedirect 用归一化结果，不安全时回控制台首页', () => {
  assert.equal(safeRedirect('/dashboard'), '/dashboard');
  assert.equal(safeRedirect('/x?a=b c'), '/x?a=b%20c');
  assert.equal(safeRedirect('/' + TAB + 'dashboard'), '/dashboard');
  assert.equal(safeRedirect('/a/..//evil.com'), '/dashboard');
  for (const raw of OFFSITE) {
    if (raw === undefined) {
      continue;
    }
    assert.equal(safeRedirect(raw), '/dashboard', JSON.stringify(raw));
  }
});

test('withRedirect 只在目标安全时带上它，且带的是归一化值', () => {
  assert.equal(withRedirect('/register', '/users'), '/register?redirect=%2Fusers');
  assert.equal(withRedirect('/login?reason=expired', '/users'), '/login?reason=expired&redirect=%2Fusers');
  assert.equal(withRedirect('/register', '/' + TAB + 'dashboard'), '/register?redirect=%2Fdashboard');
  assert.equal(withRedirect('/register', '/' + TAB + '/evil.com'), '/register');
  assert.equal(withRedirect('/login', null), '/login');
  assert.equal(withRedirect('/login', '//evil.com'), '/login');
  const oauth = '/oauth2/authorize?response_type=code&client_id=sample';
  assert.equal(withRedirect('/register', oauth), '/register?redirect=' + encodeURIComponent(oauth));
});

const OAUTH_TARGET = '/oauth2/authorize?response_type=code&client_id=sample&scope=openid';
const wrap = (target: string): string => '/?redirect=' + encodeURIComponent(target);
const ONE_LAYER = wrap(OAUTH_TARGET);
const TWO_LAYERS = wrap(ONE_LAYER);
const THREE_LAYERS = wrap(TWO_LAYERS);

test('entryRedirect 解开首页套娃，授权请求不被静默丢掉', () => {
  assert.equal(entryRedirect(OAUTH_TARGET), OAUTH_TARGET);
  assert.equal(entryRedirect(ONE_LAYER), OAUTH_TARGET);
  // javadoc 里那条 /login?redirect=%2F%3Fredirect%3D%2Foauth2… 的形态
  assert.equal(entryRedirect(TWO_LAYERS), OAUTH_TARGET);
  assert.equal(entryRedirect(TAB + ONE_LAYER), OAUTH_TARGET);
  assert.equal(entryRedirect('/dashboard'), '/dashboard');
});

test('entryRedirect 保留三道循环上限与自指保护', () => {
  assert.equal(entryRedirect(THREE_LAYERS), null);
  assert.equal(entryRedirect(wrap(THREE_LAYERS)), null);
  assert.equal(entryRedirect('/'), null);
  assert.equal(entryRedirect('/?redirect=/'), null);
  assert.equal(entryRedirect('/?redirect=%2F'), null);
  assert.equal(entryRedirect(wrap('/?redirect=/')), null);
  assert.equal(entryRedirect(null), null);
  assert.equal(entryRedirect(undefined), null);
  assert.equal(entryRedirect(''), null);
});

test('entryRedirect 不执行内层的站外地址，也不动页面自己的业务参数', () => {
  assert.equal(entryRedirect(wrap('//evil.com')), null);
  assert.equal(entryRedirect(wrap('/' + TAB + '/evil.com')), null);
  assert.equal(entryRedirect(wrap('/a/..//evil.com')), null);
  assert.equal(entryRedirect('/users?redirect=/x'), '/users?redirect=/x');
});

test('登录页与注册页之间往返一趟后目标不变', () => {
  const carried = new URLSearchParams(withRedirect('/register', ONE_LAYER).split('?')[1]).get('redirect');
  assert.equal(entryRedirect(carried), OAUTH_TARGET);
});

test('query 中的空格不被丢弃：OAuth scope 与 state 往返后仍可用', () => {
  // scope 是空格分隔的。外层用 encodeURIComponent 时 + 被编成 %2B，解回来还是 +，原样保留即可
  const scoped = '/oauth2/authorize?response_type=code&client_id=sample&scope=openid+profile+email&state=a+b';
  assert.equal(entryRedirect(wrap(scoped)), scoped);
  // 外层没编码、直接用 + 表示空格时，URLSearchParams 会解出真正的空格字符。
  // 删空格会把 openid profile 变成 openidprofile，授权请求直接失效——必须编码成 %20 而不是删掉
  // 内层的 & 要写成 %26，否则它会被当成外层自己的参数分隔符（rootRedirectOf 只读 redirect 这一项）
  assert.equal(
    entryRedirect('/?redirect=/oauth2/authorize?client_id=sample%26scope=openid+profile'),
    '/oauth2/authorize?client_id=sample&scope=openid%20profile');
  assert.equal(safeRedirect('/x?a=b c'), '/x?a=b%20c');
  // 空格不是浏览器会删的字符，'/ /evil.com' 解析后仍是本站路径，不是开放重定向
  assert.equal(safeRedirect('/ /evil.com'), '/%20/evil.com');
  assert.equal(new URL(safeRedirect('/ /evil.com'), BROWSER_BASE).origin, BROWSER_BASE);
});

test('isSafeLinkTarget 只放行站内路径、http(s) 与 mailto', () => {
  for (const raw of ['/terms', '/t/acme/terms', 'https://example.com/terms', 'http://example.com', 'mailto:legal@example.com', 'HTTPS://EXAMPLE.COM', ' https://example.com ']) {
    assert.equal(isSafeLinkTarget(raw), true, JSON.stringify(raw));
  }
});

test('isSafeLinkTarget 挡掉执行位地址与控制字符绕过', () => {
  const rejected = [
    null,
    undefined,
    '',
    '   ',
    'javascript:alert(1)',
    'JaVaScRiPt:alert(1)',
    'java' + TAB + 'script:alert(1)',
    'javascript' + CR + ':alert(1)',
    SOH + 'javascript:alert(1)',
    'data:text/html;base64,PHNjcmlwdD4=',
    'vbscript:msgbox(1)',
    'ftp://example.com',
    '//evil.com',
    '/' + BS + 'evil.com',
    '/' + TAB + '/evil.com',
    '/' + LF + '/evil.com',
    '/' + CR + '/evil.com',
    '/' + NUL + '/evil.com',
    '/a/..//evil.com',
  ];
  for (const raw of rejected) {
    assert.equal(isSafeLinkTarget(raw), false, JSON.stringify(raw));
  }
});
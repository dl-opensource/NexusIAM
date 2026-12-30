/**
 * 控制台的租户入口：`/t/{租户编码}/…` 路径前缀，以及协议端点跳转时带的 `?tenant={编码}`。
 *
 * <p>后端 {@code TenantResolveFilter} 按路径前缀解析（{@code X-Tenant-Code} →
 * {@code X-Tenant-Id} → {@code /t/{code}} → {@code client_id} → 域名 → 默认租户）。控制台必须提供
 * 对应路由：{@code BrowserRouter} 缺少 basename 时 {@code /t/x/login} 落进
 * {@code path="*"}，而该兜底路由位于 {@code RequireAuth} 内，未登录用户会被重定向到 {@code /login}，
 * 地址栏中的租户前缀随之丢失。本模块将前缀作为全站路由的基础。</p>
 *
 * <p>{@code ?tenant=} 是第三个入口，覆盖前两个入口无法处理的情况：浏览器从应用侧 302 到
 * {@code /oauth2/authorize} 触发登录页时，跳转地址是后端配置的固定绝对值（无法拼入路径前缀），
 * 且浏览器不会为跨站跳转附带自定义请求头。值由后端 {@code TenantLoginRedirect} 从
 * 已解析的 {@code TenantContext} 取得，不是从请求参数直接回传。</p>
 *
 * <p><b>实现为普通模块而不是 hook：</b>{@code BrandProvider} 位于 {@code BrowserRouter}
 * <b>外部</b>（见 App.tsx），品牌请求在 Router 上下文存在之前发出，
 * 任何 {@code useXxx} 都无法取得该上下文；axios 拦截器也不是组件。因此这里必须能在 React 之外调用。</p>
 *
 * <p><b>仅在首次调用时读取一次地址栏：</b>租户在一次页面生命周期内不变。
 * 切换租户意味着更换入口地址，属于整页加载；SPA 内部导航始终在同一个 basename 下。
 * 缓存可避免每个请求重新解析，并保证所有调用方取得同一个值。</p>
 */

const TENANT_PATH = /^\/t\/([^/]+)/;

/**
 * 网关留给后端与静态资源的前缀，<b>与 {@code deploy/nginx/nexusiam.conf} 的 location 清单一一对应</b>。
 *
 * <p>这里是一份「不属于 SPA」的排除表，判断的默认方向是<b>加前缀</b>：
 * 网关的 {@code location /} 将所有未被上述 location 匹配的请求交给控制台，
 * 因此「不在排除表里」等价于「这是一条 SPA 路由」。该方向为刻意选择：
 * 漏掉一条 SPA 路由会导致租户上下文静默丢失（界面显示 A 租户的品牌、数据却是默认租户的），
 * 而漏掉一个后端前缀会返回明确的 404，前者远比后者难定位。</p>
 *
 * <p>修改网关的 location 必须同步修改这里。{@code /assets/}、{@code /favicon.ico}、
 * {@code /robots.txt} 来自控制台容器自身的 {@code console/nginx.conf}：
 * vite 的 base 仍是 {@code /}，静态资源不带租户前缀，添加前缀会返回 404。</p>
 */
const NON_SPA_PREFIXES = [
  '/api/',
  '/oauth2',
  '/connect',
  '/userinfo',
  '/.well-known/',
  '/saml2/',
  '/cas/',
  '/forward-auth/',
  '/scim/',
  '/actuator/',
  '/v3/api-docs',
  '/swagger-ui',
  '/assets/',
  '/favicon.ico',
  '/robots.txt',
] as const;

/**
 * 联邦登录端点。网关对应 {@code location ~ ^/sso/upstream(/|$)}，边界必须逐字对齐。
 *
 * <p>不能简化为 {@code '/sso/'} 放入上述排除表：控制台 SPA 自身使用 {@code /sso/apps}、
 * {@code /sso/tokens}、{@code /sso/upstream-idps} 等九条前端路由，整段排除会使它们的整页跳转
 * 丢失租户前缀，静默落到默认租户，属于比 404 更难定位的一类。
 * 也不能写成裸 {@code '/sso/upstream'} 前缀：那会按字符匹配到 {@code /sso/upstream-idps} 这条 SPA
 * 路由。因此这里显式判断段边界，而不是加入前缀表。</p>
 */
function isFederationEndpoint(path: string): boolean {
  return path === '/sso/upstream'
    || path.startsWith('/sso/upstream/')
    || path.startsWith('/sso/upstream?')
    || path.startsWith('/sso/upstream#');
}

/**
 * 租户解析的传输层约定，与后端 {@code TenantResolveFilter.HEADER_TENANT_CODE} 同一个字面量。
 *
 * <p>两个方向都使用它：请求方向表示要求的租户，响应方向是后端回显的实际生效租户。
 * 该头列在 CORS {@code exposedHeaders} 中，且后端必须向响应写入该头，
 * 否则跨域可读的声明不成立，前端无法判断请求的租户是否被正确解析。</p>
 */
export const TENANT_HEADER = 'X-Tenant-Code';

interface TenantLocation {
  /** 本次入口携带的租户编码（路径前缀或 {@code ?tenant=}）；两个入口都没有时为 null。 */
  code: string | null;
  /** 交给 {@code BrowserRouter} 的 basename；只有路径式入口才有前缀，否则是 {@code '/'}。 */
  base: string;
}

let cached: TenantLocation | null = null;

function current(): TenantLocation {
  if (cached) {
    return cached;
  }
  const match = TENANT_PATH.exec(window.location.pathname);
  if (match) {
    // base 使用未解码的原文：BrowserRouter 将其与 window.location.pathname 做字面前缀比对，
    // 解码后的值与原文不同时（编码含特殊字符）无法匹配，整站路由会失效。
    // 发给后端的请求头则必须是解码后的真实编码。
    cached = { code: decodeURIComponent(match[1]), base: `/t/${match[1]}` };
    return cached;
  }
  // 协议端点跳转的登录页带 ?tenant=<编码>：该值是后端按 client_id 反查应用归属得到的租户，
  // 由 TenantLoginRedirect 写入跳转地址。base 刻意保持 '/'：frontendLoginUrl 是部署期固定的
  // 绝对地址，网关的协议 location 为锚定匹配，拼成 /t/{code}/login 会使整站路由失效
  cached = { code: tenantQueryParam(), base: '/' };
  return cached;
}

/**
 * 地址栏上的 {@code ?tenant=}。URLSearchParams 已解码，因此这里只判空、不再 decode。
 *
 * <p>它是控制台解析租户的<b>第三个</b>入口。前两个（路径前缀与请求头）在
 * 「浏览器从应用侧 302 跳转」的情况下均不可用：跳转地址是后端配置的固定绝对值，
 * 且浏览器不会为跨站跳转附带自定义请求头。</p>
 */
function tenantQueryParam(): string | null {
  const value = new URLSearchParams(window.location.search).get('tenant');
  const trimmed = value?.trim();
  return trimmed ? trimmed : null;
}

/** 当前入口携带的租户编码，供 {@code X-Tenant-Code} 请求头与租户不一致告警使用。 */
export function tenantCode(): string | null {
  return current().code;
}

/** {@code BrowserRouter} 的 basename。设置后 55 条路由与所有 Link/Navigate 自动继承前缀。 */
export function tenantBasename(): string {
  return current().base;
}

/**
 * 为一条<b>浏览器整页跳转</b>使用的站内地址补上租户前缀。
 *
 * <p>{@code window.location.*} 与 {@code <a href>} 绕过 React Router，不受 basename 影响，
 * 必须显式补充。幂等：已带前缀的原样返回，因此调用方是否已规范化不构成一致性约束。</p>
 *
 * <p>非 SPA 地址（协议端点、API、静态资源）原样返回：{@code /oauth2/authorize} 一旦被拼成
 * {@code /t/x/oauth2/authorize}，网关的协议 location 无法匹配，请求会落入控制台并返回 404 页面。</p>
 */
export function withTenantBase(path: string): string {
  const { base } = current();
  if (base === '/' || !path.startsWith('/')) {
    return path;
  }
  if (path === base || path.startsWith(`${base}/`) || path.startsWith(`${base}?`) || path.startsWith(`${base}#`)) {
    return path;
  }
  if (NON_SPA_PREFIXES.some((prefix) => path.startsWith(prefix)) || isFederationEndpoint(path)) {
    return path;
  }
  return `${base}${path}`;
}

/**
 * 将浏览器地址栏中的 pathname 还原为<b>路由相对</b>形式（剥离租户前缀）。
 *
 * <p>用于消除一处静默的不一致：{@code window.location.pathname} <b>含</b>前缀，
 * 而 {@code useLocation().pathname} 在设置 basename 之后<b>不含</b>。两者都会填入 redirect 参数，
 * 不统一时同一次登录回跳可能重复拼接前缀（{@code /t/x/t/x/users}），也可能完全不拼接。</p>
 */
export function stripTenantBase(path: string): string {
  const { base } = current();
  if (base === '/' || !path.startsWith(base)) {
    return path;
  }
  const rest = path.slice(base.length);
  // 仅在构成完整路径段时剥离：/t/acme-corp/x 与 base=/t/acme 前缀相同但不是同一个租户入口
  if (rest === '') {
    return '/';
  }
  return rest.startsWith('/') ? rest : path;
}

/** 后端回显的租户解析结果。 */
export interface TenantResolution {
  /** 本次入口要求的租户编码（路径前缀或 {@code ?tenant=}）；两个入口都没有时为 null。 */
  requested: string | null;
  /** 后端回显的、真正生效的租户编码；请求被拒（租户不存在）时为 null。 */
  resolved: string | null;
  /** 是否已收到至少一次回显。未收到回显时不构成「不一致」，仅表示尚未取得后端结果。 */
  seen: boolean;
}

let snapshot: TenantResolution | null = null;
let resolvedCode: string | null = null;
let echoed = false;
const listeners = new Set<() => void>();

/**
 * 记录一次响应回显，由 axios 响应拦截器调用。
 *
 * 值未变化时不修改快照：{@code useSyncExternalStore} 要求快照在内容不变时
 * <b>保持同一个对象引用</b>，每次新建对象会导致订阅者无限重渲染。
 */
export function noteResolvedTenant(headerValue: string | null): void {
  const code = headerValue && headerValue.trim() ? headerValue.trim() : null;
  if (echoed && code === resolvedCode) {
    return;
  }
  echoed = true;
  resolvedCode = code;
  snapshot = { requested: current().code, resolved: code, seen: true };
  listeners.forEach((listener) => listener());
}

export function getTenantResolution(): TenantResolution {
  if (!snapshot) {
    snapshot = { requested: current().code, resolved: null, seen: false };
  }
  return snapshot;
}

export function subscribeTenantResolution(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/**
 * 「地址栏要求的租户未被后端解析成功」。
 *
 * <p>仅在两个条件都成立时判定：存在显式要求（路径前缀或 {@code ?tenant=}），且后端已返回回显。
 * 域名与默认租户回落不计入，属于设计意图；未收到任何响应也不计入，表示尚未取得后端结果。</p>
 *
 * <p>典型触发是编码拼写错误或租户不存在：后端直接返回 404 且<b>不</b>回显编码，
 * 因此品牌、词条、登录页配置全部无法取得，门户静默退回默认品牌。
 * 界面无可见异常，仅每个请求各弹出一条 404 提示，提示消失后信息即丢失。
 * 因此需要一条常驻提示，而不是依赖用户从瞬时 toast 中自行归纳结论。</p>
 *
 * <p>被停用的租户不在此列：过滤器在 403 之前已回显编码，
 * 并有独立的「租户当前不可用」提示，语义不同（存在但不可用与不存在）。</p>
 */
export function isTenantUnresolved(resolution: TenantResolution): boolean {
  return resolution.seen && resolution.requested !== null && resolution.resolved !== resolution.requested;
}

/**
 * 「当前入口的租户」与「已登录会话所属的租户」不是同一个。
 *
 * <p>登录后数据范围取决于<b>主体</b>，不取决于地址栏或域名：后端
 * {@code SecurityUtils.currentTenantId()} 优先取 {@code principal.getTenantId()}，
 * 仅在未认证时回落到 {@code TenantContext}（即请求头 / 路径 / 域名解析出的租户）。
 * 因此 A 租户的管理员从 B 租户的入口登录后，界面显示 B 的品牌（品牌、词条、登录页配置
 * 均按请求头解析），数据却全部属于 A，且<b>不报错、不留痕</b>。本函数将该错位显式化。</p>
 *
 * <p>入口取 {@code requested ?? resolved}，覆盖三种入口：路径前缀与 {@code ?tenant=}
 * 都会给出 {@code requested}；不带任何租户标识的默认入口没有该值，只能使用后端回显值。</p>
 *
 * <p>会话 Cookie 已按租户拆分（{@code {前缀}_T{租户id}}，后端 {@code TenantScopedCookieSerializer}），
 * 因此「从 {@code /t/A/login} 登录后再访问同一个 Host 的 {@code /login}」<b>不会</b>复用 A 的会话：
 * 该次跳转解析到默认租户，读取 {@code _T{默认租户id}}，结构上无法读取 A 的 Cookie。该情况因此不构成冲突来源。
 * 仍会触发的是<b>主体在登录时刻缓存的租户编码已过期</b>：编码在控制台可修改，而 Cookie 名使用
 * 不变的租户 id，修改编码不会使会话失效，因此会话继续有效而 {@code CurrentUserVO.tenantCode} 仍为旧值，
 * 与回显的新编码不一致。重新登录一次即可消除。</p>
 *
 * <p>两个 null 守卫用于防止误报：未收到任何回显（{@code seen} 为假）表示尚未取得后端结果；
 * {@code CurrentUserVO.tenantCode} 在类型上可选，旧会话或平台管理员可能没有该值。</p>
 */
export function hasTenantScopeConflict(resolution: TenantResolution, sessionTenantCode?: string | null): boolean {
  if (!resolution.seen || !sessionTenantCode) {
    return false;
  }
  const entry = resolution.requested ?? resolution.resolved;
  return entry !== null && entry !== sessionTenantCode;
}

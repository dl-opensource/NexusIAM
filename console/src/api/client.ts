import axios, { AxiosError, AxiosHeaders, type AxiosRequestConfig, type AxiosResponse } from 'axios';
import { toastError } from '@/store/feedback';
import { ACT_AS_HEADER, actAsHeaderFor } from '@/utils/actAs';
import { noteResolvedTenant, stripTenantBase, TENANT_HEADER, tenantCode, withTenantBase } from '@/utils/tenant';

/** 后端统一响应结构 com.nexusiam.common.api.R */
export interface ApiEnvelope<T> {
  code: number;
  message?: string;
  data?: T;
  traceId?: string;
  timestamp?: number;
}

/** 后端 com.nexusiam.common.api.ErrorCode 中与前端行为强相关的几个码 */
export const ErrorCode = {
  SUCCESS: 0,
  UNAUTHENTICATED: 2000,
  /**
   * 人机校验失败。票据是一次性的：无论答案正确与否都已被核销，
   * 因此门户收到该码必须更换新图，否则用户会持同一张作废的图反复重试。
   */
  CAPTCHA_FAILED: 2016,
  FORBIDDEN: 3000,
} as const;

export class ApiError extends Error {
  readonly code: number;
  readonly traceId?: string;
  readonly status?: number;

  constructor(code: number, msg: string, traceId?: string, status?: number) {
    super(msg);
    this.name = 'ApiError';
    this.code = code;
    this.traceId = traceId;
    this.status = status;
  }
}

/**
 * 将一次请求失败转换为可读、且能常驻在页面上的中文提示。
 *
 * {@link ApiError} 的 message 即后端 {@code R.message} 中已写好的中文；
 * 其余情况（网络中断、响应体解析失败）后端无法返回消息，只能给出通用说明。
 *
 * 各页面都需要它：空列表与空表单会被理解为「确实没有数据」，
 * 而实际往往是无权限或接口失败，必须显示原因。
 */
export function reasonOf(error: unknown): string {
  return error instanceof ApiError ? error.message : '请求失败';
}

declare module 'axios' {
  export interface AxiosRequestConfig {
    /** 置真时不自动弹出错误提示，由调用方自行处理。 */
    silent?: boolean;
  }
}

export const http = axios.create({
  baseURL: '/',
  timeout: 30_000,
  withCredentials: true,
  xsrfCookieName: 'XSRF-TOKEN',
  xsrfHeaderName: 'X-XSRF-TOKEN',
  withXSRFToken: true,
  headers: { Accept: 'application/json' },
});

/**
 * 路径式租户入口（{@code /t/{编码}/…}）下，给每个请求带上租户编码。
 *
 * <p>后端 {@code TenantResolveFilter} 的识别顺序是「{@code X-Tenant-Code} →
 * {@code X-Tenant-Id} → {@code /t/{code}} → 域名 → 默认租户」，请求头排第一，
 * 因此该钩子覆盖所有经 axios 发出的接口：登录、验证码登录、通行密钥、魔法链接、
 * 自助注册、找回口令、改密、图形验证码、品牌、词条、登录页配置，以及登录后的全部控制台接口。
 * 它们都需要数据隔离，逐个页面传租户容易遗漏，集中在唯一出口上才能覆盖全部。</p>
 *
 * <p>整页跳转到协议端点的请求（{@code /oauth2/authorize}、{@code /sso/upstream/…}）
 * 不经 axios，也不需要该头：它们在过滤器里是 tenantBypass，租户由 client_id、
 * entityID 或 Redis 中的 state 记录决定。上游联邦按钮另有自己的 {@code ?tenant=} 参数。</p>
 */
http.interceptors.request.use((config) => {
  const code = tenantCode();
  if (code) {
    config.headers.set(TENANT_HEADER, code);
  }
  // 平台管理员的切换状态：只影响数据作用域，与上面的入口租户互不覆盖。
  // 哪些请求带它由 utils/actAs 与后端 ActAsTenantFilter 共同定义，两处必须同步
  const acting = actAsHeaderFor(config.url);
  if (acting) {
    config.headers.set(ACT_AS_HEADER, acting);
  }
  return config;
});

function redirectToLogin() {
  // window.location.pathname 含租户前缀，而设置 basename 之后 useLocation().pathname 不含。
  // 两处都用于填写 redirect，不先统一为「路由相对」形式时，回跳会重复拼接前缀
  // （/t/x/t/x/users）；且位于 /t/x/login 时下面的 startsWith('/login') 无法判定，
  // 登录页会把自身当成跳转目标，带 reason=expired 原地重新加载。
  const path = stripTenantBase(window.location.pathname);
  const { search } = window.location;
  if (path.startsWith('/login')) {
    return;
  }
  const redirect = encodeURIComponent(path + search);
  // 目标地址是整页跳转，绕过 React Router，不受 basename 影响，必须显式补前缀
  window.location.replace(withTenantBase(`/login?redirect=${redirect}&reason=expired`));
}

/**
 * 记录后端回显的租户编码。
 *
 * <p>这是前端唯一能核对请求租户是否生效的渠道：门户的品牌、词条、
 * 登录页配置均取决于它，解析错误会使整套界面静默呈现为其他租户的内容。
 * 网络层失败时 {@code error.response} 是 undefined，表示后端未返回响应，
 * 不能视为「已响应但未解析成功」，因此直接跳过，沿用上一次的回显。</p>
 */
function noteEchoedTenant(response: AxiosResponse | undefined) {
  if (!response) {
    return;
  }
  // 运行期 response.headers 是 AxiosHeaders 实例，get() 大小写不敏感；
  // 但其静态类型是 RawAxiosResponseHeaders & AxiosHeaders，索引签名会与 get 方法求并集，
  // 直接调用无法通过编译，因此按运行期的真实形态收窄一次。
  // 不使用 headers['x-tenant-code'] 写法：axios 解析响应头时会把键名转小写，
  // 该行为属于实现细节，一旦变更此处会静默取不到值，把每个租户入口都误报为「租户未解析成功」。
  const echoed = (response.headers as AxiosHeaders).get(TENANT_HEADER);
  noteResolvedTenant(typeof echoed === 'string' ? echoed : null);
}

function isEnvelope(body: unknown): body is ApiEnvelope<unknown> {
  return typeof body === 'object' && body !== null && 'code' in body && 'timestamp' in body;
}

http.interceptors.response.use(
  (response: AxiosResponse) => {
    // 放在拆包与 isEnvelope 早退之前：非标准响应体（文件下载等）同样带得到回显头
    noteEchoedTenant(response);
    const body: unknown = response.data;
    if (!isEnvelope(body)) {
      return response;
    }
    if (body.code !== ErrorCode.SUCCESS) {
      const error = new ApiError(body.code, body.message || '请求失败', body.traceId, response.status);
      if (!response.config.silent) {
        toastError(error.message);
      }
      return Promise.reject(error);
    }
    response.data = body.data;
    return response;
  },
  (error: AxiosError<ApiEnvelope<unknown>>) => {
    // 错误响应同样要记：租户编码解析不出来时后端回 404 且刻意不回显，
    // 「没有回显」本身就是那个信号，只在成功分支记录的话这件事永远看不见
    noteEchoedTenant(error.response);
    const status = error.response?.status;
    const body = error.response?.data;
    const code = isEnvelope(body) ? body.code : -1;
    const text = isEnvelope(body) && body.message
      ? body.message
      : error.code === 'ECONNABORTED'
        ? '请求超时，请稍后重试'
        : error.message || '网络异常';

    if (status === 401 || code === ErrorCode.UNAUTHENTICATED) {
      // 会话失效不是错误提示，直接把用户送回登录页。
      // silent 请求（会话探测、品牌配置）交给路由守卫处理，否则首屏未登录时会触发一次整页刷新。
      if (!error.config?.silent) {
        redirectToLogin();
      }
      return Promise.reject(new ApiError(code, text, body?.traceId, status));
    }
    if (!error.config?.silent) {
      toastError(text);
    }
    return Promise.reject(new ApiError(code, text, body?.traceId, status));
  },
);

/**
 * 稳定序列化：对象键序不保证，{a:1,b:2} 与 {b:2,a:1} 必须算同一个 key，
 * 否则合并会在最常见的场景下静默失效。
 */
function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value) ?? 'undefined';
  }
  if (Array.isArray(value)) {
    return `[${value.map(stableStringify).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`)
    .join(',')}}`;
}

/**
 * 并发 GET 合并表：key → 进行中的 promise。
 *
 * React 18 StrictMode 在开发模式会把每个 effect 执行两遍（挂载→模拟卸载→重挂载），
 * 首屏因此对同一批接口发出两轮请求。合并后开发期只剩一轮；生产环境同样受益，
 * 快速切换路由造成的重挂载、用户双击刷新均不再产生重复拉取。
 *
 * 这是请求合并，不是缓存：promise 完成后即从表中删除，
 * 因此后续调用不会取得旧数据。
 */
const inflight = new Map<string, Promise<unknown>>();

/**
 * GET，返回已拆包的 data。
 *
 * params 用 object 而不是 Record<string, unknown>：后者要求索引签名，
 * 各页面的具名查询接口（SessionQuery、InboxQuery…）都无法满足该约束。
 */
export async function get<T>(url: string, params?: object, config?: AxiosRequestConfig): Promise<T> {
  // 带 signal 的请求不参与合并：共享同一个 promise 时，一方 abort 会连带打断另一方
  if (config?.signal) {
    const response = await http.get<T>(url, { ...config, params });
    return response.data;
  }
  // silent 决定拦截器是否弹出错误提示，语义不同的两个调用不能共用一次请求，
  // 否则应弹出的提示可能被另一个 silent 调用抑制
  const key = `${config?.silent === true ? 1 : 0}|${url}|${stableStringify(params)}`;
  const pending = inflight.get(key) as Promise<T> | undefined;
  if (pending) {
    return pending;
  }
  const request = http.get<T>(url, { ...config, params }).then((response) => response.data);
  inflight.set(key, request);
  // then(cleanup, cleanup) 而不是 finally：finally 派生出的 promise 在请求失败时
  // 没有处理方，会报 unhandled rejection。这里两个分支都执行 cleanup 且不再抛出，
  // 派生 promise 恒为 resolved，同时保证失败的请求不会被后续调用复用。
  const cleanup = () => {
    if (inflight.get(key) === request) {
      inflight.delete(key);
    }
  };
  request.then(cleanup, cleanup);
  return request;
}

export async function post<T>(url: string, body?: unknown, config?: AxiosRequestConfig): Promise<T> {
  const response = await http.post<T>(url, body, config);
  return response.data;
}

export async function put<T>(url: string, body?: unknown, config?: AxiosRequestConfig): Promise<T> {
  const response = await http.put<T>(url, body, config);
  return response.data;
}

export async function patch<T>(url: string, body?: unknown, config?: AxiosRequestConfig): Promise<T> {
  const response = await http.patch<T>(url, body, config);
  return response.data;
}

export async function del<T>(url: string, params?: object, config?: AxiosRequestConfig): Promise<T> {
  const response = await http.delete<T>(url, { ...config, params });
  return response.data;
}

/** 后端分页结构 com.nexusiam.common.api.PageResult */
export interface PageResult<T> {
  records: T[];
  total: number;
  pageNum: number;
  pageSize: number;
  pages: number;
}

/** 后端分页查询参数 com.nexusiam.common.api.PageQuery */
export interface PageQuery {
  pageNum?: number;
  pageSize?: number;
  keyword?: string;
  sortBy?: string;
  asc?: boolean;
}

export const emptyPage = <T>(): PageResult<T> => ({ records: [], total: 0, pageNum: 1, pageSize: 20, pages: 0 });

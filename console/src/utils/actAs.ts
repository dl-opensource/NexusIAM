/**
 * 平台管理员的「以某个租户的身份操作」状态。
 *
 * <p>请求头 {@code X-Act-As-Tenant} 只影响<b>数据作用域</b>，不动身份与会话：后端把它写进
 * {@code TenantContext.actingTenantId}，会话 Cookie 名、令牌声明与登出仍然按账号真正的归属租户走。
 * 两边必须共用同一份路径规则，见 {@link actAsHeaderFor}。</p>
 *
 * <p><b>为什么是 sessionStorage 而不是 localStorage：</b>切换是这个标签页里管理员此刻的选择。
 * 存进 localStorage 会让同一浏览器的另一个标签页在没有任何提示的情况下也按目标租户读写 ——
 * 那边的人看到的可能是自己租户的菜单，写操作却落到别人租户里。跨标签页共享这个状态，
 * 是这个功能能造成的最严重的一类越权写法。</p>
 *
 * <p><b>这个文件不依赖 api 层：</b>{@code api/client} 反过来要 import 本文件来注入请求头，
 * 在这里再调接口就成了模块环。需要拍接口的（租户清单、切换端点）放在组件与 store 里。</p>
 */

/** 与后端 {@code ActAsTenantFilter.HEADER_ACT_AS_TENANT} 同一个字面量。 */
export const ACT_AS_HEADER = 'X-Act-As-Tenant';

const STORAGE_KEY = 'nexusiam.actAsTenant';

/** 开关认证生命周期与租户管理自身的路径，与后端 {@code scopedToSwitch} 逐条对应。 */
const AUTH_PREFIX = '/api/v1/auth/';
const ME_PATH = '/api/v1/auth/me';
const TENANT_PREFIX = '/api/v1/tenants';
const API_PREFIX = '/api/v1/';

export interface ActAsTenant {
  tenantId: number;
  tenantCode: string;
  /** 只用于界面显示；后端 /me 只回传 id 与编码 */
  tenantName?: string;
}

/** 当前标签页的切换状态；未切换、或读不出来（隐私模式禁用存储）时为 null。 */
export function getActAs(): ActAsTenant | null {
  try {
    const raw = window.sessionStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return null;
    }
    const parsed = JSON.parse(raw) as Partial<ActAsTenant>;
    if (typeof parsed.tenantId !== 'number' || typeof parsed.tenantCode !== 'string') {
      return null;
    }
    return { tenantId: parsed.tenantId, tenantCode: parsed.tenantCode, tenantName: parsed.tenantName };
  } catch {
    // 存储被禁用或内容被手改成非 JSON：当作「没有切换」，绝不能因此让控制台崩掉。
    // 代价是横幅消失而请求也不带切换头 —— 前后端此时是一致的，不会出现写错租户
    return null;
  }
}

export function setActAs(tenant: ActAsTenant): void {
  window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(tenant));
}

export function clearActAs(): void {
  window.sessionStorage.removeItem(STORAGE_KEY);
}

/**
 * 这个 URL 该不该带切换头，带什么值。
 *
 * <p>规则与后端 {@code ActAsTenantFilter.scopedToSwitch} 同源：只对 {@code /api/v1/**} 生效，
 * 排除认证生命周期（登录、改密、MFA、登出会以主体自己的租户为准）与租户管理（切过去之后就
 * 看不到租户列表、也就切不回来了）。<b>{@code /me} 是唯一例外</b> —— 刷新页面后只有它能把
 * 「当前正以哪个租户操作」回读出来，不让它过就是「横幅消失、写操作仍然落在 B」。</p>
 */
export function actAsHeaderFor(url: string | undefined): string | null {
  const target = getActAs();
  if (!target || !url) {
    return null;
  }
  const path = url.split('?')[0];
  if (path === ME_PATH) {
    return String(target.tenantId);
  }
  if (!path.startsWith(API_PREFIX) || path.startsWith(AUTH_PREFIX)) {
    return null;
  }
  if (path === TENANT_PREFIX || path.startsWith(`${TENANT_PREFIX}/`)) {
    return null;
  }
  return String(target.tenantId);
}

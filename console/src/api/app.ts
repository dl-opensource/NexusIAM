import { get, type PageResult } from '@/api/client';

/**
 * com.nexusiam.app.vo.AppVO 的选择器子集。
 *
 * 只取渲染下拉与「ID → 名字」所需的字段：这几个页面都不编辑应用，
 * 把整份 AppVO 抄过来只会多一份随后端漂移的声明。
 */
export interface AppOption {
  id: number;
  code?: string;
  name?: string;
  protocol?: string;
}

/**
 * 拉一份应用清单，只服务于下拉与展示。
 *
 * <p>{@code silent}：该清单无法读取时调用方一律降级（改成手填 ID，或直接显示裸 ID），
 * 不应让管理员仅因打开一个页面就收到一条全局错误提示。降级路径必须自己说明
 * 「读不到清单」，不能把空列表说成「本租户没有应用」。</p>
 *
 * <p>{@code pageSize: 200} 与既有的 ProtocolBridgesPage / AppGrantsPage 保持一致。
 * 超出这一页的应用在清单里查不到，所以任何「ID → 名字」的展示都要有裸 ID 的回落分支。</p>
 */
export async function loadAppOptions(): Promise<AppOption[]> {
  const page = await get<PageResult<AppOption>>('/api/v1/apps', { pageNum: 1, pageSize: 200 }, { silent: true });
  return page?.records ?? [];
}

export function appLabelOf(app: AppOption): string {
  return `${app.name ?? '-'}（${app.code ?? app.id}）`;
}

export function toAppOptions(apps: AppOption[]): { label: string; value: number }[] {
  return apps.map((app) => ({ label: appLabelOf(app), value: app.id }));
}

/**
 * ID → 展示名。查不到时回落成裸 ID，并且只有在清单确实非空时才补一句「不在已加载的清单里」：
 * 清单为空说明是读不到（没有 app:read 权限，或本租户还没有应用），
 * 这时候断言「这一档不存在」就是替后端说了它没说的话。
 */
export function describeAppId(apps: AppOption[], id: number | null | undefined): string | undefined {
  if (id == null) {
    return undefined;
  }
  const hit = apps.find((app) => app.id === id);
  if (hit) {
    return `${appLabelOf(hit)}（ID ${id}）`;
  }
  return apps.length === 0 ? `ID ${id}` : `ID ${id}（不在已加载的应用清单里）`;
}

/** 与后端 com.nexusiam.app.vo.AppPortalItemVO 一一对应：门户条目不含 clientId 与协议参数。 */
export interface AppPortalItem {
  id: number;
  code?: string;
  name?: string;
  description?: string;
  logo?: string;
  category?: string;
  protocol?: string;
  sortNo?: number;
  homeUrl?: string;
  /** IDP_INITIATED = 由 IAM 直接发起 SAML 断言；HOME_URL = 打开应用主页，由应用自己发起登录 */
  launchKind?: string;
  /** 为空表示这个应用既不支持 IdP 发起、也没填主页，只能展示不能跳转 */
  launchUrl?: string;
}

/**
 * 我的应用门户。
 *
 * <p>走 {@code /api/v1/apps/mine} 而不是 {@code /api/v1/apps}：后者需要 {@code app:read}，
 * 是管理权限，普通员工拿不到，而且它下发的是含 clientId 的完整应用配置。
 * mine 这条自助端点按归属租户取数、只列启用且门户可见的应用，并逐个复用协议入口的授权判定，
 * 因此面板上出现的每一项都可实际进入。</p>
 *
 * <p>不传 {@code silent}：这是页签的主数据，读失败必须让用户看见原因，
 * 而不是把「读不到」显示成「你没有任何应用」。</p>
 */
export async function loadMyApps(): Promise<AppPortalItem[]> {
  return (await get<AppPortalItem[]>('/api/v1/apps/mine')) ?? [];
}

/** 与后端 com.nexusiam.app.vo.AppOnboardingVO 一一对应。刻意没有 clientSecret：服务端只存哈希。 */
export interface AppOnboarding {
  appId: number;
  code?: string;
  name?: string;
  protocol?: string;
  clientId?: string;
  /** 是否签发过密钥。true 但明文已丢失时只能轮换 */
  secretIssued?: boolean;
  /** 公共客户端（认证方式只含 none）：没有密钥，安全性全靠 PKCE */
  publicClient?: boolean;
  issuer?: string;
  endpoints?: Array<{ label?: string; url?: string | null; note?: string }> | null;
  redirectUris?: string[] | null;
  postLogoutRedirectUris?: string[] | null;
  scopes?: string[] | null;
  grantTypes?: string[] | null;
  clientAuthenticationMethods?: string[] | null;
  requireProofKey?: boolean | null;
  requireAuthorizationConsent?: boolean | null;
  steps?: Array<{ title?: string; detail?: string }> | null;
  troubleshooting?: string[] | null;
  snippets?: Array<{ key?: string; label?: string; code?: string }> | null;
  /** 接入前还缺的前置条件，例如 SAML 应用还没绑定 SP 记录 */
  blockers?: string[] | null;
}

/**
 * 应用侧接入指引。
 *
 * <p>权限与应用的详情同为 {@code app:read}（后端按前缀推导），所以能在详情抽屉里看到的
 * 就能看到这个。地址由后端从授权服务器设置与 SAML 端点这两个权威 bean 取，
 * 前端不再自行拼接：issuer 变更后前端拼接的值不会随之更新。</p>
 *
 * <p>{@code silent}：抽屉自己摊出失败原因并给重试（与用量抽屉、模板目录同一形态），
 * 再叠一个 toast 就是同一件事提示两遍。</p>
 */
export async function loadAppOnboarding(id: number): Promise<AppOnboarding> {
  return (await get<AppOnboarding>(`/api/v1/apps/${id}/onboarding`, undefined, { silent: true })) ?? { appId: id };
}

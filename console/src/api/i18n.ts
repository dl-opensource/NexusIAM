import { get } from './client';

/**
 * 匿名多语言接口，对应后端 com.nexusiam.i18n.PublicI18nController。
 *
 * 门户在登录前即需显示文案，因此使用 /api/v1/public/**（SecurityConfig.PUBLIC_PATHS 放行）。
 * 租户由 TenantResolveFilter 按「请求头 X-Tenant-Code / X-Tenant-Id → 路径前缀 /t/{编码} → Host → 默认租户」
 * 的顺序解析，其中请求头由 api/client.ts 的拦截器按地址栏自动补充，因此这里同样无需显式传 tenantId；
 * 「租户词条覆盖平台词条」和「locale 回退（精确 → 语言主默认 → zh-CN → en-US）」
 * 均由后端 I18nService.resolveI18n 完成，前端取得的均为最终生效的词条表，
 * 不在浏览器中重复实现回退逻辑，以避免两侧规则漂移。
 */

/** 门户用到的命名空间；控制台自己的词条在 console 命名空间，门户不取。 */
export const PORTAL_NAMESPACES = ['common', 'login', 'register'] as const;

/**
 * 控制台用到的命名空间。
 *
 * <p>{@code console} 词条表不需要后端改动：命名空间在接口侧为自由字符串
 * （{@code com.nexusiam.i18n.I18nService#resolveI18n} 只对空值补 {@code common}），
 * 「多语言词条」页的命名空间栏也是自由输入。未配置词条时接口返回空表，
 * {@code t()} 回落到内置中文，因此该档不存在「必须先播种才能使用」的前置条件。</p>
 */
export const CONSOLE_NAMESPACES = ['common', 'console'] as const;

/** 前端取词时的命名空间取值；上面两张表都只是它的子集。 */
export type I18nNamespace = string;

export type PortalNamespace = (typeof PORTAL_NAMESPACES)[number];

export const i18nApi = {
  messages: (locale: string, namespace: I18nNamespace) =>
    get<Record<string, string>>(
      '/api/v1/public/i18n/messages',
      { locale, namespace },
      { silent: true },
    ),
  locales: () => get<string[]>('/api/v1/public/i18n/locales', undefined, { silent: true }),
};

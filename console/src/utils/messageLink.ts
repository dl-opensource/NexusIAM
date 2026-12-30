import { appRoutes } from '@/routes';

/** 消息中心页签，站内信中所有「看全文」动作均指向该地址。 */
export const MESSAGE_CENTER = '/profile?tab=messages';

/** 由 App.tsx 直接注册、不在路由表里的控制台页面。 */
const EXTRA_CONSOLE_PATHS = ['/profile'];

/**
 * 将站内信的 linkUrl 归位到控制台真实存在的地址。
 *
 * 后端治理模块拼接的是「列表路径 + 记录 ID」（如 /governance/approval-tasks/123），
 * 而路由表中没有任何 :id 段，原样渲染成 a[href] 会在整页刷新后落到未找到页面。
 * 这里逐段回退取最长的已注册前缀，使用 SPA 导航；仅 http(s) 地址作为外链在新窗口打开。
 * 其余协议（mailto:、javascript:）与相对地址一律不生成链接：落点无法预期的链接比没有链接风险更高。
 *
 * 命中路由但当前账号没有该路由声明的权限时返回 null：路由本身不做拦截（只有菜单过滤），
 * 生成链接会落地到一张读不到任何数据的空页面，用户无法区分「没权限」与「没数据」。
 * 因此不生成该「前往处理」链接，标题与正文已足以理解该条消息。
 */
export function resolveMessageLink(
  linkUrl: string,
  hasPermission: (code: string) => boolean,
): { href: string; external: boolean } | null {
  const trimmed = linkUrl.trim();
  if (!trimmed) {
    return null;
  }
  if (/^https?:\/\//i.test(trimmed)) {
    return { href: trimmed, external: true };
  }
  if (!trimmed.startsWith('/')) {
    return null;
  }
  const cut = trimmed.indexOf('?');
  const path = cut >= 0 ? trimmed.slice(0, cut) : trimmed;
  const search = cut >= 0 ? trimmed.slice(cut) : '';
  const segments = path.split('/').filter(Boolean);
  while (segments.length > 0) {
    const candidate = `/${segments.join('/')}`;
    if (EXTRA_CONSOLE_PATHS.includes(candidate)) {
      return { href: `${candidate}${search}`, external: false };
    }
    const route = appRoutes.find((item) => item.path === candidate);
    if (route) {
      return route.permission && !hasPermission(route.permission)
        ? null
        : { href: `${candidate}${search}`, external: false };
    }
    segments.pop();
  }
  // 路由表中未命中时交给 SPA 的兜底路由，使用户留在控制台内，而不是新开一个空白页签
  return { href: trimmed, external: false };
}

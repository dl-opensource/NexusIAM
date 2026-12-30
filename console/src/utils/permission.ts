/**
 * 权限码匹配：精确匹配 + 通配。
 *
 * <p>服务端 {@code PermissionCodeMatcher} 是唯一裁定者，前端实现仅用于决定
 * 菜单与按钮的显隐，口径必须与其一致，否则会出现「菜单点击后被服务端拒绝」
 * 或「服务端放行、菜单却隐藏」两种错位。</p>
 *
 * <p>通配语义：{@code *} 放行一切；{@code app:*} 覆盖 {@code app:read}，
 * 但不覆盖 {@code application:read}（前缀按 {@code app:} 截断，不是按字符截断）。</p>
 */
export function matchesPermission(granted: readonly string[] | undefined, required: string): boolean {
  if (!granted || granted.length === 0 || !required) {
    return false;
  }
  const target = required.trim();
  if (!target) {
    return false;
  }
  for (const code of granted) {
    if (!code) {
      continue;
    }
    if (code === target || code === '*') {
      return true;
    }
    if (code.endsWith(':*') && target.startsWith(code.slice(0, -1))) {
      return true;
    }
  }
  return false;
}

package com.nexusiam.authz.support;

import java.util.Collection;

/**
 * 权限编码的通配匹配。
 *
 * <p>权限点编码里允许出现 {@code *}（{@code PermissionSaveRequest#CODE_PATTERN}），
 * 文档也承诺「权限编码支持通配」：{@code *} 代表全部、{@code app:*} 代表该应用下的全部权限点。
 * 匹配规则只有三种：精确相等、全通配 {@code *}、前缀通配 {@code xxx:*}。</p>
 *
 * <p>放在这里而不是各自实现一遍：控制台接口的鉴权走的是会话里那份权限码快照
 * （{@code UserPrincipal#hasPermission}），策略引擎走的是 {@code AuthzQueryService} 的实时查询，
 * 两条路的判定口径必须一致——否则同一份授权在控制台上能用、在策略里却被判越权，
 * 或者反过来。</p>
 *
 * <p><b>不要拿它去匹配被校验方（required）里的通配。</b>被校验方永远是具体权限点，
 * 拿它当模式会让「申请了 {@code user:*} 就拥有 {@code user:*}」这类自证成立。</p>
 */
public final class PermissionCodeMatcher {

    /** 全通配：持有它的主体拥有全部权限点。 */
    public static final String WILDCARD_ALL = "*";

    private PermissionCodeMatcher() {
    }

    /**
     * 已授予的编码集合是否覆盖被请求的编码。
     *
     * @param granted 已授予的权限编码（可含通配）
     * @param required 被请求的具体权限编码
     */
    public static boolean matches(Collection<String> granted, String required) {
        if (granted == null || granted.isEmpty() || required == null || required.isBlank()) {
            return false;
        }
        String target = required.trim();
        if (granted.contains(target)) {
            return true;
        }
        for (String code : granted) {
            if (code == null || code.isBlank()) {
                continue;
            }
            if (WILDCARD_ALL.equals(code)) {
                return true;
            }
            // 前缀通配：app:* 覆盖 app:read，不覆盖 application:read
            if (code.endsWith(":*") && target.startsWith(code.substring(0, code.length() - 1))) {
                return true;
            }
        }
        return false;
    }
}

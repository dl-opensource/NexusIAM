package com.nexusiam.auth.security;

import com.nexusiam.app.oidc.OidcClaimCatalog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 同意页 scope 文案表的单元测试。
 *
 * <p>本类覆盖「少报」这一个方向：同意页上的文案是用户对自己交出内容的全部认知，
 * 漏掉一项令牌确实携带的数据，将声明用户授权了超出其实际认知的范围。
 * 反方向（多报）只是冗余，少报则是不实陈述。</p>
 */
class ConsentScopeCatalogTest {

    @Test
    @DisplayName("permissions 有专属文案，没有落到「应用自定义权限」那个兜底分支")
    void permissionsScopeIsDescribedRatherThanFallingBack() {
        ConsentScopeCatalog.Scope described = ConsentScopeCatalog.describe(OidcClaimCatalog.SCOPE_PERMISSIONS);
        ConsentScopeCatalog.Scope fallback = ConsentScopeCatalog.describe("crm.orders.read");

        assertEquals(OidcClaimCatalog.SCOPE_PERMISSIONS, described.value());
        // 兜底分支说的是「可访问的数据以该应用自己的说明为准」。对一个我们明确知道会放行什么、
        // 而且放行的是整份权限清单的 scope，那句话就是少报 —— 用户会以为交出去的东西由应用说了算
        assertNotEquals(fallback.title(), described.title());
        assertNotEquals(fallback.detail(), described.detail());
        // 兜底分支本身还得在：自定义 scope 的语义只有接入方知道，替它编一句更危险
        assertEquals("应用自定义权限", fallback.title());
    }

    @Test
    @DisplayName("permissions 的文案讲清三件事：按应用隔离、不含控制台权限、每次签发都重读")
    void permissionsCopyStatesTheThreeFactsThatMakeItHonest() {
        String detail = ConsentScopeCatalog.describe(OidcClaimCatalog.SCOPE_PERMISSIONS).detail();

        // 少任何一句都是少报：
        // 少「按应用隔离」，用户会以为交出去的是自己在整个平台上的权限；
        // 少「不含控制台权限」，文案可被反向解读；
        // 少「每次签发都重读」，用户会以为这是一次性静态快照，
        // 而管理员回收权限后下一份令牌即变化，这正是它区别于登录态快照之处
        assertTrue(detail.contains("只包含该应用自己的权限码"), detail);
        assertTrue(detail.contains("不包含你在本平台管理控制台里的权限"), detail);
        assertTrue(detail.contains("每次签发或刷新令牌时都会重新读取"), detail);
        // 「若应用另外获准」这道条件句不能丢：permissions 是应用开关 + scope 双门禁，
        // 写成无条件即承诺了一个大多数应用并不下发的声明
        assertTrue(detail.contains("若应用另外获准"), detail);
    }

    @Test
    @DisplayName("恒定下发的那段不许把 permissions 说成不受勾选影响")
    void alwaysSharedMustNotClaimPermissionsIsUnconditional() {
        // permissions 是每应用一份的开关，绝大多数应用根本没开。
        // 把它写进「无论勾选哪些权限都能获得」那一段，就是多报了一个实际不会下发的声明，
        // 而多报同样会让用户对着同意页做出错误判断
        assertFalse(ConsentScopeCatalog.ALWAYS_SHARED.contains(OidcClaimCatalog.SCOPE_PERMISSIONS),
                ConsentScopeCatalog.ALWAYS_SHARED);
        // 反过来，这一段必须仍然点名那些真的恒定下发的内容，否则它就成了空话
        assertTrue(ConsentScopeCatalog.ALWAYS_SHARED.contains("所属租户"), ConsentScopeCatalog.ALWAYS_SHARED);
        assertTrue(ConsentScopeCatalog.ALWAYS_SHARED.contains("角色"), ConsentScopeCatalog.ALWAYS_SHARED);
    }
}

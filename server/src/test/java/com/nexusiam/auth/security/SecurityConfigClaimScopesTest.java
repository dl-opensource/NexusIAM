package com.nexusiam.auth.security;

import com.nexusiam.app.oidc.OidcClaimCatalog;
import com.nexusiam.app.oidc.OidcClaimCatalog.OidcClaimOption;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 断言 {@link SecurityConfig#releasesStandard} 背后那三张「哪一族标准声明由哪个 scope 释放」的表。
 *
 * <p>这张判定同时作用于 id_token、access_token 与 /userinfo：改错一个名字会使只请求 openid 的应用
 * 取得用户邮箱与手机号，属越权下发；而它运行在签发路径上，签发不失败、控制台不报错、
 * 接入方无感知，只是令牌里多了不应下发的内容。人工审查不可靠，因此把表固定在这里。</p>
 *
 * <p>判据一律取自 {@link UserPrincipal#toClaims()} 的真实产出，不手工抄写声明名：
 * 手抄清单会与 toClaims() 漂移，而漂移后测试仍通过，即失去其防护目标。</p>
 *
 * <p>本类只覆盖分类表本身，不覆盖「签发时是否调用它」：把标准声明整段限定在
 * {@code if (idToken)} 里、访问令牌一个都取不到时，本类仍全部通过。
 * 调用点由 {@code SecurityConfigTokenCustomizerTest} 覆盖，它直接驱动定制器 lambda、
 * 令牌类型是入参，因此「哪种令牌带哪些声明」是断言出来的。两个类需一起看。</p>
 */
class SecurityConfigClaimScopesTest {

    /**
     * toClaims() 会产出的标准声明 → 释放它所需的那个 scope（OIDC Core §5.4）。
     *
     * <p>不在这张表也不在 {@link #IAM_CLAIMS} 里的声明，等于无条件放行，
     * 所以 {@link #everyClaimTheSessionPrincipalProducesIsClassified} 会拦住新增的漏网名字。</p>
     */
    private static final Map<String, String> STANDARD_CLAIMS = standardClaims();

    /** IAM 自有声明：接入方要的正是它们，而 scope 词表里没有对应项，因此不受三个标准 scope 约束。 */
    private static final Set<String> IAM_CLAIMS = Set.of(
            "sub", "uuid", "tenant_id", "tenant_code", "principal_type",
            "roles", "groups", "org_ids", "act", "delegation_id");

    /** 应用不配 scopes 时后端给的默认值，openid 之外三个都带上。 */
    private static final Set<String> DEFAULT_SCOPES = Set.of("openid", "profile", "email", "phone");

    @Test
    void everyClaimTheSessionPrincipalProducesIsClassified() {
        for (String name : fullPrincipal().toClaims().keySet()) {
            assertTrue(STANDARD_CLAIMS.containsKey(name) || IAM_CLAIMS.contains(name),
                    "toClaims() 产出了一个没人分类的声明 " + name
                            + "：它既不在标准声明表里、也不在 IAM 自有声明清单里。归错类的后果不对称 —— "
                            + "当成 IAM 自有声明就是无条件放行，当成标准声明就得选一个 scope，请显式决定");
        }
    }

    @Test
    void everyStandardClaimInTheTableIsActuallyProduced() {
        Set<String> produced = fullPrincipal().toClaims().keySet();
        for (String name : STANDARD_CLAIMS.keySet()) {
            assertTrue(produced.contains(name),
                    "标准声明表里的 " + name + " 已经不在 toClaims() 的产出里了，这一条成了死条目；"
                            + "确认它真的不再下发之后，把这里和 SecurityConfig 里对应的常量一并删掉");
        }
    }

    @Test
    void aStandardClaimIsReleasedByItsOwnScopeAndByNoOther() {
        STANDARD_CLAIMS.forEach((name, scope) -> {
            assertTrue(SecurityConfig.releasesStandard(name, Set.of(scope)),
                    name + " 不再由 " + scope + " 释放了：按标准请求了这个 scope 的接入方会拿不到它，"
                            + "而现象只是「id_token 里少一个字段」，接入方通常会以为是自己的解析写错了");
            assertFalse(SecurityConfig.releasesStandard(name, Set.of()),
                    name + " 在没有授予任何 scope 时被释放了，这是越权下发");
            for (String other : DEFAULT_SCOPES) {
                if (!other.equals(scope)) {
                    assertFalse(SecurityConfig.releasesStandard(name, Set.of(other)),
                            name + " 被 " + other + " 释放了：接入方只申请了 " + other
                                    + " 却拿到 " + scope + " 族的资料，同意页上也没告诉用户这一项");
                }
            }
        });
    }

    @Test
    void iamClaimsAreNeverScopeGated() {
        for (String name : IAM_CLAIMS) {
            assertFalse(SecurityConfig.releasesStandard(name, Set.of()),
                    name + " 被划进了按 scope 释放的一族：这些是接入方做授权判断必需的声明，"
                            + "而 scope 词表里没有对应项，一旦受 scope 约束就再也发不出去了");
            assertFalse(SecurityConfig.releasesStandard(name, DEFAULT_SCOPES),
                    name + " 现在要 scope 才释放，见上一条");
        }
    }

    /**
     * 两个 *_verified 声明走的是同一张表，但它们不由 toClaims() 产出，
     * 而是「可按应用追加的声明」（见 {@code OidcClaimCatalog}），因此上面那条遍历覆盖不到，单独断言。
     *
     * <p>把 email_verified 归到 profile 族是这里最易出现的错误，后果是只申请了 profile 的应用
     * 同时取得该邮箱的核验状态。核验状态是信任标记，不是资料。</p>
     */
    @Test
    void verifiedFlagsFollowTheirOwnChannel() {
        assertTrue(SecurityConfig.releasesStandard("email_verified", Set.of("email")));
        assertTrue(SecurityConfig.releasesStandard("phone_number_verified", Set.of("phone")));
        for (String scope : List.of("openid", "profile", "phone")) {
            assertFalse(SecurityConfig.releasesStandard("email_verified", Set.of(scope)),
                    "email_verified 被 " + scope + " 释放了，它只该跟着 email");
        }
        for (String scope : List.of("openid", "profile", "email")) {
            assertFalse(SecurityConfig.releasesStandard("phone_number_verified", Set.of(scope)),
                    "phone_number_verified 被 " + scope + " 释放了，它只该跟着 phone");
        }
    }

    /**
     * 只请求 openid 的应用一个标准声明都拿不到。这是刻意的行为，单独覆盖以免被当成缺陷改回去。
     */
    @Test
    void openidAloneReleasesNothingStandard() {
        for (String name : STANDARD_CLAIMS.keySet()) {
            assertFalse(SecurityConfig.releasesStandard(name, Set.of("openid")),
                    name + " 在只授予 openid 时被释放了");
        }
    }

    /**
     * 词表给默认声明标注的 scope，必须与上面这份签发判定一致。
     *
     * <p>控制台把 {@code OidcClaimCatalog} 的 scope 原样渲染成「仅在授予 scope X 时下发」。
     * 标错一个方向表现为界面写着条件而令牌里始终携带该声明（管理员判定已收紧，实际未收紧），
     * 标错另一个方向表现为界面声明恒定发送而令牌需要 scope 才携带（管理员判定接入方必然取得）。
     * 两种都运行在签发路径上，不会抛异常、不会记日志，只表现为接入方侧字段不一致。</p>
     */
    @Test
    void claimCatalogAnnotatesDefaultScopesTheWayTheIssuerAppliesThem() {
        Set<String> expectedNames = new LinkedHashSet<>(STANDARD_CLAIMS.keySet());
        expectedNames.addAll(IAM_CLAIMS);

        Set<String> annotated = new LinkedHashSet<>();
        for (OidcClaimOption option : OidcClaimCatalog.defaultOptions()) {
            annotated.add(option.claim());
        }
        // 先比清单：少一条时下面的逐条比较即成为空转，而空转的测试仍会通过
        assertEquals(expectedNames, annotated,
                "词表的默认声明清单与本测试的分类表不一致，请一并核对 SecurityConfig 与 OidcClaimCatalog");

        for (OidcClaimOption option : OidcClaimCatalog.defaultOptions()) {
            String required = STANDARD_CLAIMS.get(option.claim());
            assertEquals(required, option.scope(),
                    "词表给 " + option.claim() + " 标的 scope 与 releasesStandard 不一致："
                            + (required == null
                                    ? "签发时无条件放行，词表却写成需要 " + option.scope()
                                    : "签发时需要 " + required + " 才放行，词表却写成 "
                                            + (option.scope() == null ? "无条件" : option.scope())));
        }
    }

    private static Map<String, String> standardClaims() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("preferred_username", "profile");
        map.put("name", "profile");
        map.put("picture", "profile");
        map.put("locale", "profile");
        map.put("email", "email");
        map.put("phone_number", "phone");
        // 不用 Map.copyOf：它会打乱 LinkedHashMap 的顺序，失败消息里那份清单就每次都不一样
        return Collections.unmodifiableMap(map);
    }

    /** 每个可选字段都填上，否则 toClaims() 少产出一半声明，上面几条断言就成了空转。 */
    private static UserPrincipal fullPrincipal() {
        return UserPrincipal.builder()
                .id(11L)
                // toClaims() 只在 uuid 非空时才产出那个声明：夹具不带它，
                // 「漏网名字会被拦住」这条承诺对 uuid 就成了空转
                .uuid("3f9a1c7b6d5e4f20817a6b5c4d3e2f10")
                .tenantId(7L)
                .tenantCode("acme")
                .username("zhangsan")
                .displayName("张三")
                .email("zhangsan@acme.test")
                .mobile("13800000000")
                .avatar("https://cdn.acme.test/a.png")
                .locale("zh-CN")
                .principalType(UserPrincipal.TYPE_USER)
                .primaryOrgId(3L)
                .primaryOrgName("研发中心")
                .orgIds(List.of(3L))
                .groupCodes(List.of("g1"))
                .roleCodes(List.of("r1"))
                .mfaCompleted(true)
                .lastLoginAt(LocalDateTime.of(2026, 9, 16, 10, 30))
                .onBehalfOfUserId(99L)
                .delegationId("dlg-1")
                .build();
    }
}

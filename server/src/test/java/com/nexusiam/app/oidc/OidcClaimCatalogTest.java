package com.nexusiam.app.oidc;

import com.nexusiam.app.oidc.OidcClaimCatalog.OidcClaimOption;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.entity.UserAttrSchemaEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.service.UserAttributeService;
import com.nexusiam.meta.BaseUserFields;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 令牌声明词表的纯单元测试：不加载 Spring 上下文、不连数据库，租户属性定义一律 mock。
 *
 * <p>本类覆盖四类静默错误：词表里的名字与协议声明同名（使租户属性覆盖 {@code sub}）、
 * 下拉框可选但签发时取不到值（配置无实际效果）、
 * {@link BaseUserFields#exclusions()} 判定不可外泄的列经某个声明的来源进入令牌，
 * 以及值由签发器实时查询的那批声明（{@code permissions}）既要在词表中可选、
 * 又要保证词表与租户属性都对它不产出值：两个来源同时产出时，覆盖结果取决于调用顺序。</p>
 */
class OidcClaimCatalogTest {

    private static final long TENANT = 7L;

    /** 令牌声明名允许的字符；自定义属性的 field_key 另有更严的小写约束 */
    private static final Pattern CLAIM_NAME = Pattern.compile("^[A-Za-z_][A-Za-z0-9_]*$");

    /**
     * {@link BaseUserFields#exclusions()} 里唯一被 OIDC 标准声明用掉的两列。
     * 排除清单本身写明「只作为 OIDC 标准声明按需下发」：
     * 排除的是把它当普通资料字段挑选，不是排除 OIDC Core 定义的这个用途。
     */
    private static final Set<String> VERIFIED_FLAG_SOURCES =
            Set.of("nxi_user.email_verified", "nxi_user.mobile_verified");

    private UserAttributeService attributeService;
    private OidcClaimCatalog catalog;

    @BeforeEach
    void setUp() {
        attributeService = mock(UserAttributeService.class);
        when(attributeService.activeSchemas(TENANT)).thenReturn(List.of(
                schema("cost_center", "成本中心", 0),
                schema("id_card_no", "身份证号", 1),
                schema("tenant_id", "撞恒定声明", 0),
                schema("sub", "撞协议声明", 0),
                schema("Nickname", "非法键", 0)));
        catalog = new OidcClaimCatalog(attributeService);
    }

    private static UserAttrSchemaEntity schema(String key, String label, int masked) {
        UserAttrSchemaEntity entity = new UserAttrSchemaEntity();
        entity.setTenantId(TENANT);
        entity.setFieldKey(key);
        entity.setFieldLabel(label);
        entity.setMasked(masked);
        entity.setStatus("ACTIVE");
        return entity;
    }

    private static String snake(String field) {
        StringBuilder builder = new StringBuilder();
        for (char c : field.toCharArray()) {
            if (Character.isUpperCase(c)) {
                builder.append('_').append(Character.toLowerCase(c));
            } else {
                builder.append(c);
            }
        }
        return builder.toString();
    }

    @Test
    @DisplayName("默认下发的声明就是 UserPrincipal.toClaims() 真实产出的那一批，一个不多一个不少")
    void defaultClaimsMatchWhatIsAlreadySent() {
        assertEquals(List.of("sub", "uuid", "preferred_username", "name", "email", "phone_number", "picture",
                        "locale", "tenant_id", "tenant_code", "principal_type", "roles", "groups",
                        "org_ids", "act", "delegation_id"),
                OidcClaimCatalog.defaultClaims());

        UserPrincipal principal = UserPrincipal.builder()
                // toClaims() 只在 uuid 非空时才产出那个声明，夹具不带它，下面那句 containsAll
                // 就覆盖不到「uuid 属于默认下发」这层约定，而它正是本条的断言对象
                .id(11L).uuid("3f9a1c7b6d5e4f20817a6b5c4d3e2f10").tenantId(TENANT)
                .tenantCode("acme").username("zhang")
                .displayName("张三").email("zhang@acme.test").mobile("13800000000")
                .avatar("avatar-1").locale("zh-CN").principalType(UserPrincipal.TYPE_USER)
                .orgIds(List.of(3L)).groupCodes(List.of("g1")).roleCodes(List.of("r1"))
                .onBehalfOfUserId(12L).delegationId("dlg-1")
                .build();
        // 主体真实产出的每一个声明都必须被认定为「默认下发」，否则它会出现在可勾选清单里，
        // 而勾选与否都不改变令牌内容。
        // 这批声明各自的 scope 标注由 SecurityConfigClaimScopesTest 以
        // SecurityConfig.releasesStandard 为判据逐项核对：那里能读到真正的签发判定，
        // 在此重复维护一份期望值只会多一处漂移来源
        assertTrue(OidcClaimCatalog.defaultClaims().containsAll(principal.toClaims().keySet()),
                "toClaims() 产出了词表之外的声明: " + principal.toClaims().keySet());
        principal.toClaims().keySet().forEach(name -> assertTrue(OidcClaimCatalog.isDefaultClaim(name)));
    }

    @Test
    @DisplayName("SecurityConfig 声明了却从没产出过的 email_verified / phone_number_verified 归入可追加")
    void verifiedFlagsAreSelectableExtras() {
        Set<String> names = catalog.selectableNames(TENANT);

        assertTrue(names.contains("email_verified"));
        assertTrue(names.contains("phone_number_verified"));
        assertFalse(OidcClaimCatalog.isDefaultClaim("email_verified"));
        assertFalse(OidcClaimCatalog.isDefaultClaim("phone_number_verified"));
        // 这两个声明受各自的标准 scope 约束，缺 scope 就不下发
        assertEquals("email", optionOf("email_verified").scope());
        assertEquals("phone", optionOf("phone_number_verified").scope());
        assertTrue(optionOf("email_verified").standard());
    }

    @Test
    @DisplayName("可追加声明不与协议声明、默认声明重名，同名的租户属性一律排除在词表外")
    void selectableClaimsNeverCollide() {
        Set<String> names = catalog.selectableNames(TENANT);

        for (String name : names) {
            assertFalse(OidcClaimCatalog.PROTOCOL_CLAIMS.contains(name), name + " 是协议保留声明");
            assertFalse(OidcClaimCatalog.isDefaultClaim(name), name + " 默认下发，不该再让管理员选一次");
        }
        // 属性定义里那几个同名的键：纳入后会使租户属性静默覆盖协议声明
        assertFalse(names.contains("tenant_id"));
        assertFalse(names.contains("sub"));
        // 脱敏属性与非法键
        assertFalse(names.contains("id_card_no"));
        assertFalse(names.contains("Nickname"));
        assertTrue(names.contains("cost_center"));
    }

    @Test
    @DisplayName("词表自身合法：声明名符合 JWT 约定、不重名、中文名与来源都不为空")
    void optionsAreWellFormed() {
        Set<String> seen = new LinkedHashSet<>();
        for (OidcClaimOption option : catalog.selectable(TENANT)) {
            assertTrue(CLAIM_NAME.matcher(option.claim()).matches(),
                    option.claim() + " 不是合法的声明名，严格的客户端库会拒绝整个 JWT");
            assertTrue(seen.add(option.claim()), "声明名重复: " + option.claim());
            assertFalse(option.label() == null || option.label().isBlank(),
                    option.claim() + " 缺中文名，下拉框里会显示成空白");
            assertFalse(option.source() == null || option.source().isBlank(),
                    option.claim() + " 没写来源，管理员看不出自己在放行什么");
            assertTrue(Set.of(OidcClaimCatalog.GROUP_STANDARD, OidcClaimCatalog.GROUP_IAM,
                            OidcClaimCatalog.GROUP_CUSTOM).contains(option.group()),
                    option.claim() + " 的分组不在约定词表里: " + option.group());
        }
        assertEquals(catalog.selectable(TENANT).size(), seen.size());
        assertEquals(seen, catalog.selectableNames(TENANT));
    }

    @Test
    @DisplayName("BaseUserFields 判为不可暴露的列，没有任何一个经声明来源进入令牌")
    void excludedColumnsNeverLeakIntoSelectableClaims() {
        List<OidcClaimOption> options = catalog.selectable(TENANT);
        for (String column : BaseUserFields.exclusions().keySet()) {
            String source = "nxi_user." + snake(column);
            if (VERIFIED_FLAG_SOURCES.contains(source)) {
                continue;
            }
            for (OidcClaimOption option : options) {
                assertFalse(option.source().contains(source),
                        option.claim() + " 的来源是 " + option.source() + "，引用了被排除的列 " + column
                                + "：" + BaseUserFields.exclusions().get(column));
            }
        }
    }

    @Test
    @DisplayName("OIDC 标准声明按标准规定的 scope 释放，IAM 自有声明与自定义属性不受 scope 约束")
    void scopesFollowOidcCore() {
        for (String claim : List.of("nickname", "gender", "birthdate", "zoneinfo")) {
            assertEquals("profile", optionOf(claim).scope(), claim + " 属 profile scope");
            assertTrue(optionOf(claim).standard());
            assertEquals(OidcClaimCatalog.GROUP_STANDARD, optionOf(claim).group());
        }
        for (String claim : List.of("real_name", "employee_no", "job_title", "hire_date", "leave_date",
                "mobile_country_code", "primary_org_id", "primary_org_name", "external_id", "status",
                "user_type", "remark", "cost_center")) {
            OidcClaimOption option = optionOf(claim);
            assertNull(option.scope(), claim + " 不该被 scope 挡住");
            assertFalse(option.standard(), claim + " 不是 OIDC Core 定义的声明");
        }
        assertEquals(OidcClaimCatalog.GROUP_IAM, optionOf("real_name").group());
        assertEquals(OidcClaimCatalog.GROUP_CUSTOM, optionOf("cost_center").group());
        // 中文名沿用字段契约里的那一份，不重复维护
        assertEquals(BaseUserFields.find("realName").label(), optionOf("real_name").label());
        assertEquals("成本中心", optionOf("cost_center").label());
    }

    @Test
    @DisplayName("下拉框里可选的内置声明，签发时都能取到值：不允许出现无实际效果的配置项")
    void everyBuiltInSelectableClaimResolves() {
        // 签发器自己取值的那批（permissions）不在断言范围内：它们的值来自一次实时授权查询，
        // 词表的取值函数签名 (UserEntity, UserPrincipal) -> Object 无法执行查询。
        // 该豁免逐项显式列出，不是为了让测试通过而过滤，下面那条专门覆盖它们
        List<String> names = catalog.selectable(TENANT).stream()
                .filter(option -> !OidcClaimCatalog.GROUP_CUSTOM.equals(option.group()))
                .filter(option -> !OidcClaimCatalog.issuerResolvedClaims().contains(option.claim()))
                .map(OidcClaimOption::claim)
                .toList();

        Map<String, Object> resolved = catalog.resolve(names, user(), principal(), TENANT);

        assertEquals(new LinkedHashSet<>(names), resolved.keySet(),
                "这些声明选了却取不到值: " + missing(names, resolved));
        // 日期必须是 JWT 里合法的形状，不能把 LocalDate 对象交给序列化器
        assertEquals("1990-04-05", resolved.get("birthdate"));
        assertEquals("2019-03-01", resolved.get("hire_date"));
        assertEquals(Boolean.TRUE, resolved.get("email_verified"));
        assertEquals(Boolean.FALSE, resolved.get("phone_number_verified"));
        assertEquals(31L, resolved.get("primary_org_id"));
        assertEquals("研发中心", resolved.get("primary_org_name"));
    }

    @Test
    @DisplayName("permissions 在词表里选得到，但 resolve 对它一律不产出值：它的值由签发器在签发那一刻现查")
    void issuerResolvedClaimsAreListedButNeverResolvedByTheCatalog() {
        assertEquals(Set.of(OidcClaimCatalog.CLAIM_PERMISSIONS), OidcClaimCatalog.issuerResolvedClaims());
        // 必须可选：控制台的下拉框与 OidcClientRegistrar 的保存期校验都读这份词表，
        // 不登记会产生「签发时下发、界面上不可选、保存时被拒」的声明
        assertTrue(catalog.selectableNames(TENANT).containsAll(OidcClaimCatalog.issuerResolvedClaims()));

        OidcClaimOption option = optionOf(OidcClaimCatalog.CLAIM_PERMISSIONS);
        assertEquals(OidcClaimCatalog.SCOPE_PERMISSIONS, option.scope(),
                "必须受 scope 约束：access_token 是 bearer 凭据，释放范围要严格等于实际授予的 scope");
        assertEquals(OidcClaimCatalog.TOKEN_TYPE_ACCESS_TOKEN, option.tokenType());
        assertTrue(option.appliesTo(OidcClaimCatalog.TOKEN_TYPE_ACCESS_TOKEN));
        assertFalse(option.appliesTo(OidcClaimCatalog.TOKEN_TYPE_ID_TOKEN));
        assertFalse(option.standard(), "permissions 不是 OIDC Core 定义的声明");
        assertEquals(OidcClaimCatalog.GROUP_IAM, option.group());
        // 其余可选声明的 tokenType 一律为空：它们的值来自 nxi_user 的列或会话主体，两种令牌都拿得到
        catalog.selectable(TENANT).stream()
                .filter(item -> !OidcClaimCatalog.issuerResolvedClaims().contains(item.claim()))
                .forEach(item -> assertNull(item.tokenType(), item.claim() + " 不该被限制在某一种令牌上"));

        assertTrue(catalog.resolve(List.of(OidcClaimCatalog.CLAIM_PERMISSIONS), user(), principal(), TENANT).isEmpty(),
                "词表对签发器取值的声明产出了值，两个来源会互相覆盖");
    }

    @Test
    @DisplayName("租户自定义属性名为 permissions 也不能覆盖签发器取值的那一条：同名属性一律排除在词表外")
    void tenantAttributeCannotImpersonateAnIssuerResolvedClaim() {
        UserAttributeService service = mock(UserAttributeService.class);
        when(service.activeSchemas(TENANT)).thenReturn(List.of(
                schema("permissions", "冒充权限码", 0),
                schema("cost_center", "成本中心", 0)));
        OidcClaimCatalog other = new OidcClaimCatalog(service);

        assertTrue(other.selectableNames(TENANT).contains("cost_center"));
        OidcClaimOption winner = other.selectable(TENANT).stream()
                .filter(option -> OidcClaimCatalog.CLAIM_PERMISSIONS.equals(option.claim()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("permissions 从词表里消失了"));
        assertEquals(OidcClaimCatalog.TOKEN_TYPE_ACCESS_TOKEN, winner.tokenType(),
                "胜出的是租户属性而不是签发器取值的那一条，管理员配到的是一个永远取不到值的声明");
        assertEquals(OidcClaimCatalog.GROUP_IAM, winner.group());
    }

    @Test
    @DisplayName("自定义属性从 attributes JSON 取值；脱敏的、未定义的、同名的一律不下发")
    void customAttributesResolveFromTheAttributesJson() {
        Map<String, Object> resolved = catalog.resolve(
                List.of("cost_center", "id_card_no", "gone", "tenant_id", "sub"), user(), principal(), TENANT);

        assertEquals(Map.of("cost_center", "CC-42"), resolved);
    }

    @Test
    @DisplayName("空值与空白值不进令牌：接入方分不清「声明缺失」与「值为空串」")
    void blankValuesAreSkipped() {
        UserEntity user = new UserEntity();
        user.setId(11L);
        user.setNickname("  ");
        user.setRealName("张三");

        Map<String, Object> resolved = catalog.resolve(List.of("nickname", "real_name", "job_title"),
                user, principal(), TENANT);

        assertEquals(Map.of("real_name", "张三"), resolved);
    }

    @Test
    @DisplayName("声明顺序按传入顺序保持，管理员配置的顺序就是令牌里的顺序")
    void resolvedMapKeepsRequestOrder() {
        Map<String, Object> resolved = catalog.resolve(List.of("remark", "real_name", "nickname"),
                user(), principal(), TENANT);

        assertEquals(List.of("remark", "real_name", "nickname"), new ArrayList<>(resolved.keySet()));
    }

    @Test
    @DisplayName("没有租户上下文时只给内置声明，并且不去查属性定义表")
    void platformLevelCallHasNoCustomAttributes() {
        // 基准要在清空调用记录之前取：selectableNames(TENANT) 本来就该查一次属性定义表，
        // 把它留在记录里，下面那句 verifyNoInteractions 断言的就是它而不是平台级调用
        int tenantLevel = catalog.selectableNames(TENANT).size();
        clearInvocations(attributeService);

        List<OidcClaimOption> options = catalog.selectable(null);

        assertTrue(options.stream().noneMatch(option ->
                OidcClaimCatalog.GROUP_CUSTOM.equals(option.group())));
        assertEquals(tenantLevel - 1, options.size());
        verifyNoInteractions(attributeService);
    }

    @Test
    @DisplayName("没有主体资料行时不产出任何声明，也不抛异常")
    void resolveWithoutUserIsEmpty() {
        assertTrue(catalog.resolve(List.of("nickname"), null, principal(), TENANT).isEmpty());
        assertTrue(catalog.resolve(List.of(), user(), principal(), TENANT).isEmpty());
        assertTrue(catalog.resolve(null, user(), principal(), TENANT).isEmpty());
    }

    private OidcClaimOption optionOf(String claim) {
        return catalog.selectable(TENANT).stream()
                .filter(option -> option.claim().equals(claim))
                .findFirst()
                .orElseThrow(() -> new AssertionError("词表里没有声明 " + claim));
    }

    private static List<String> missing(List<String> expected, Map<String, Object> resolved) {
        return expected.stream().filter(name -> !resolved.containsKey(name)).toList();
    }

    private static UserEntity user() {
        UserEntity user = new UserEntity();
        user.setId(11L);
        user.setTenantId(TENANT);
        user.setUsername("zhang");
        user.setExternalId("ext-11");
        user.setEmail("zhang@acme.test");
        user.setEmailVerified(1);
        user.setMobile("13800000000");
        user.setMobileVerified(0);
        user.setMobileCountryCode("+86");
        user.setNickname("小张");
        user.setDisplayName("张三");
        user.setRealName("张三丰");
        user.setAvatar("avatar-11");
        user.setGender("male");
        user.setBirthDate(LocalDate.of(1990, 4, 5));
        user.setLocale("zh-CN");
        user.setTimezone("Asia/Shanghai");
        user.setEmployeeNo("E-1024");
        user.setJobTitle("架构师");
        user.setHireDate(LocalDate.of(2019, 3, 1));
        user.setLeaveDate(LocalDate.of(2030, 12, 31));
        user.setPrimaryOrgId(31L);
        user.setStatus("ACTIVE");
        user.setUserType("EMPLOYEE");
        user.setRemark("核心成员");
        Map<String, Object> attributes = new LinkedHashMap<>();
        attributes.put("cost_center", "CC-42");
        attributes.put("id_card_no", "110101199004050011");
        attributes.put("tenant_id", "属性里的租户");
        attributes.put("gone", "已删除的属性");
        user.setAttributes(JsonUtils.toJson(attributes));
        return user;
    }

    private static UserPrincipal principal() {
        return UserPrincipal.builder()
                .id(11L).tenantId(TENANT).tenantCode("acme").username("zhang")
                .displayName("张三").primaryOrgId(31L).primaryOrgName("研发中心")
                .principalType(UserPrincipal.TYPE_USER).status("ACTIVE")
                .build();
    }
}

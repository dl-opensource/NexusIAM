package com.nexusiam.sso.federation.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.meta.IamFieldCatalog;
import com.nexusiam.sso.federation.dto.UpstreamIdpSaveRequest;
import com.nexusiam.sso.federation.entity.UpstreamIdpEntity;
import com.nexusiam.sso.federation.mapper.UpstreamIdpMapper;
import com.nexusiam.sso.federation.provider.FederationCache;
import com.nexusiam.sso.federation.provider.ProviderAdapter;
import com.nexusiam.sso.federation.provider.ProviderRegistry;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.sync.mapper.IdSourceMapper;
import com.nexusiam.sync.mapper.UserLinkMapper;
import com.nexusiam.sync.service.SourceConfigSecrets;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 上游 IdP 更新时可空列的写入语义（纯 Mockito，无 Spring 上下文/DB/Redis）。
 *
 * <p>{@code nxi_upstream_idp} 上有一批「只能写值、不能清空」的列：{@code logo}、{@code icon}、
 * {@code attribute_mapping}、{@code target_org_id}、{@code default_roles}、{@code trusted_email_domains}、
 * {@code button_text}、{@code button_color}。它们都可空，而全局 {@code update-strategy: not_null} 会让
 * {@code updateById} 整体跳过实体上为 null 的字段——管理员把登录按钮文案删空、保存、刷新后值仍在原处，
 * 保存不报错、审计照记，现场没有任何线索指向这里。</p>
 *
 * <p>其中 {@code default_roles} 与 {@code trusted_email_domains} 无法清空是安全问题而不只是显示问题：
 * 前者使一个已下线的角色继续被授予这条上游之后每一次 JIT 建号的用户，而角色成员列表里看不出
 * 这些人来自哪条上游；后者使管理员无法收窄「未验证邮箱也自动关联」的可信域，
 * 审计明细里记的是收窄后的新值，库里却仍是旧白名单——任何能在上游那个域注册邮箱的人都能接管本地账号。</p>
 *
 * <p>断言读的是 {@code LambdaUpdateWrapper} 的 SET 子句（还原成「列名 → 实参」）而不是生成的 SQL 文本：
 * 本测试要表达的是「哪一列被写成了什么值」，SQL 的排版不应导致失败。同时固定三条反向约束——
 * NOT NULL 的 {@code status} 不能被一起清掉、{@code updated_at} 必须显式写、
 * {@code tenant_id} 只许出现在 WHERE 里（逐列 SET 一旦把租户列也写进去，
 * 修改负载就能把配置搬到别的租户）。</p>
 */
class UpstreamIdpNullableColumnUpdateTest {

    private static final Long TENANT = 7L;
    private static final Long IDP_ID = 31L;
    private static final Long ORG_ID = 900L;
    private static final String TYPE = "OIDC";

    /** SET 与 WHERE 子句里赋值项的形态：{@code logo=#{ew.paramNameValuePairs.MPGENVAL3}}。 */
    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private UpstreamIdpMapper idpMapper;
    private SourceConfigSecrets secrets;
    private UpstreamIdpService service;

    /** LambdaUpdateWrapper 的 set()/eq() 会即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UpstreamIdpEntity.class);
    }

    @BeforeEach
    void setUp() {
        idpMapper = mock(UpstreamIdpMapper.class);
        secrets = mock(SourceConfigSecrets.class);
        ProviderAdapter adapter = mock(ProviderAdapter.class);
        when(adapter.type()).thenReturn(TYPE);
        // 不声明任何 config 字段：本测试考的是列写入语义，不是配置契约校验
        when(adapter.catalog()).thenReturn(ProviderCatalogVO.builder().type(TYPE).fields(List.of()).build());

        ProviderRegistry providerRegistry = mock(ProviderRegistry.class);
        when(providerRegistry.require(TYPE)).thenReturn(adapter);

        service = new UpstreamIdpService(idpMapper, mock(UserLinkMapper.class), mock(IdSourceMapper.class),
                providerRegistry, secrets,
                mock(FederationCache.class), mock(AuditService.class), mock(TenantResolver.class),
                mock(OrgService.class), mock(RoleService.class), mock(IamFieldCatalog.class));

        // 凭据合并与加密都不是本测试的对象：原样透传，让 config 走完整条写入链路即可
        when(secrets.mergeSecrets(any(), any())).thenAnswer(call -> call.getArgument(0));
        when(secrets.encryptTree(eq(TENANT), any())).thenAnswer(call -> call.getArgument(1));
        when(idpMapper.selectCount(any())).thenReturn(0L);
    }

    @Test
    @DisplayName("编辑时清空可空列：logo/icon/属性映射/落地组织/默认角色/可信邮箱域/按钮文案与颜色都必须真的发出 SET NULL")
    void updateClearsEveryNullableColumn() {
        givenStored(fullyConfigured());

        service.update(TENANT, IDP_ID, blankRequest());

        Map<String, Object> sets = capturedSets();
        for (String column : List.of("logo", "icon", "attribute_mapping", "target_org_id", "default_roles",
                "trusted_email_domains", "button_text", "button_color", "org_source_id", "org_claim_path")) {
            assertTrue(sets.containsKey(column),
                    "清空 " + column + " 必须真的发出一条 SET，缺了这一列就说明又走回了实体更新");
            assertNull(sets.get(column), column + " 必须被写成 NULL");
        }
    }

    @Test
    @DisplayName("编辑时收窄可信邮箱域：落库的是收窄后的那一串，不是旧白名单，也不是全部清空")
    void updatePersistsTheNarrowedTrustedEmailDomains() {
        givenStored(fullyConfigured());
        UpstreamIdpSaveRequest request = blankRequest();
        request.setAccountLinkPolicy("AUTO_BY_EMAIL");
        request.setTrustedEmailDomains(List.of("corp.example"));

        service.update(TENANT, IDP_ID, request);

        assertEquals("corp.example", capturedSets().get("trusted_email_domains"),
                "管理员删掉 .partner.com 之后，库里必须只剩 corp.example；"
                        + "这一列不在 SET 里，AUTO_BY_EMAIL 就会继续信任那个域下未验证的邮箱");
    }

    @Test
    @DisplayName("编辑时填写可空列：新值仍写进库，逐列 SET 未破坏正常路径")
    void updatePersistsNewlySetNullableColumns() {
        givenStored(emptyOfNullableColumns());
        UpstreamIdpSaveRequest request = blankRequest();
        request.setLogo("/assets/corp.png");
        request.setIcon("oidc");
        request.setTargetOrgId(ORG_ID);
        request.setButtonText("用公司账号登录");
        request.setButtonColor("#1677ff");

        service.update(TENANT, IDP_ID, request);

        Map<String, Object> sets = capturedSets();
        assertEquals("/assets/corp.png", sets.get("logo"));
        assertEquals("oidc", sets.get("icon"));
        assertEquals(ORG_ID, sets.get("target_org_id"));
        assertEquals("用公司账号登录", sets.get("button_text"));
        assertEquals("#1677ff", sets.get("button_color"));
    }

    @Test
    @DisplayName("请求没带 status：沿用库里那一个，NOT NULL 列不能跟着可空列一起被清掉")
    void updateKeepsStatusWhenRequestLeavesItBlank() {
        givenStored(fullyConfigured());

        service.update(TENANT, IDP_ID, blankRequest());

        assertEquals("ACTIVE", capturedSets().get("status"),
                "status 是 NOT NULL 列，留空必须按「不改」处理，否则一次普通的编辑就会把整条配置写坏");
    }

    @Test
    @DisplayName("请求没带组织落地模式：落 OFF 而不是 NULL，同时配套的身份源与 claim 路径跟着清空")
    void updateFallsBackToLandingModeOffAndClearsItsCompanions() {
        givenStored(fullyConfigured());

        service.update(TENANT, IDP_ID, blankRequest());

        Map<String, Object> sets = capturedSets();
        assertEquals("OFF", sets.get("org_landing_mode"),
                "org_landing_mode 是 NOT NULL 列，留空只能当成「关掉落地」；写成 NULL 会被 MySQL 拒绝，"
                        + "而一条已经关掉落地的上游若还留着 org_source_id，下一任管理员分不清哪份配置在生效");
        assertNull(sets.get("org_source_id"));
        assertNull(sets.get("org_claim_path"));
    }

    @Test
    @DisplayName("每次更新都写 updated_at：update(null, wrapper) 交不出实体，自动填充不会触发")
    void updateAlwaysWritesUpdatedAt() {
        givenStored(fullyConfigured());

        service.update(TENANT, IDP_ID, blankRequest());

        assertNotNull(capturedSets().get("updated_at"),
                "不显式写这一列，控制台的「更新时间」就只剩 MySQL 的 ON UPDATE，值没变时它不动");
    }

    @Test
    @DisplayName("WHERE 必须同时带 id 与 tenant_id，且 SET 里不许出现租户列")
    void updateIsScopedToTenantAndNeverRewritesTenantColumn() {
        givenStored(fullyConfigured());

        service.update(TENANT, IDP_ID, blankRequest());

        LambdaUpdateWrapper<UpstreamIdpEntity> wrapper = capturedWrapper();
        Map<String, Object> where = assignments(wrapper.getSqlSegment(), wrapper.getParamNameValuePairs());
        assertEquals(IDP_ID, where.get("id"));
        assertEquals(TENANT, where.get("tenant_id"), "本工程没有租户拦截器，这一条必须手写");
        assertFalse(capturedSets().containsKey("tenant_id"), "逐列 SET 不能把配置搬到别的租户");
        verify(idpMapper, never()).updateById(any(UpstreamIdpEntity.class));
    }

    // ============================== 桩与断言辅助 ==============================

    private void givenStored(UpstreamIdpEntity stored) {
        when(idpMapper.selectOne(any())).thenReturn(stored);
    }

    /** 库里现存的上游 IdP：可空列全都有值，使「清空」有可清空的内容。 */
    private static UpstreamIdpEntity fullyConfigured() {
        return UpstreamIdpEntity.builder()
                .id(IDP_ID)
                .tenantId(TENANT)
                .code("corp-oidc")
                .name("公司 OIDC")
                .type(TYPE)
                .logo("/assets/old.png")
                .icon("wechat")
                .config("{}")
                .attributeMapping("{\"email\":\"mail\"}")
                .accountLinkPolicy("AUTO_BY_EMAIL")
                .autoProvision(1)
                .targetOrgId(ORG_ID)
                .orgLandingMode("FOLLOW")
                .orgSourceId(77L)
                .orgClaimPath("department")
                .defaultRoles("STAFF")
                .trustedEmailDomains(".partner.com,corp.example")
                .jitEnabled(1)
                .showOnLoginPage(1)
                .sortNo(3)
                .buttonText("旧文案")
                .buttonColor("#000000")
                .status("ACTIVE")
                .build();
    }

    /** 可空列本来就空的存量记录，用于「填值」那一半。 */
    private static UpstreamIdpEntity emptyOfNullableColumns() {
        UpstreamIdpEntity stored = fullyConfigured();
        stored.setLogo(null);
        stored.setIcon(null);
        stored.setAttributeMapping(null);
        stored.setTargetOrgId(null);
        stored.setOrgLandingMode(null);
        stored.setOrgSourceId(null);
        stored.setOrgClaimPath(null);
        stored.setDefaultRoles(null);
        stored.setTrustedEmailDomains(null);
        stored.setButtonText(null);
        stored.setButtonColor(null);
        return stored;
    }

    /**
     * 一份把所有可空列都留空的保存请求，模拟管理员在编辑弹窗里逐项删空后提交。
     *
     * <p>{@code attributeMapping} 留空即 {@code null}，{@code normalizeMapping} 因此不会去问字段目录——
     * 词表校验不是本测试的对象。</p>
     */
    private static UpstreamIdpSaveRequest blankRequest() {
        UpstreamIdpSaveRequest request = new UpstreamIdpSaveRequest();
        request.setCode("corp-oidc");
        request.setName("公司 OIDC");
        request.setType(TYPE);
        request.setConfig(Map.of());
        return request;
    }

    /** SET 子句还原成「列名 → 实参」；更新若没走 {@code update(entity, wrapper)}，这里会先失败。 */
    private Map<String, Object> capturedSets() {
        LambdaUpdateWrapper<UpstreamIdpEntity> wrapper = capturedWrapper();
        return assignments(wrapper.getSqlSet(), wrapper.getParamNameValuePairs());
    }

    private LambdaUpdateWrapper<UpstreamIdpEntity> capturedWrapper() {
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Wrapper<UpstreamIdpEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(idpMapper).update(any(), captor.capture());
        Wrapper<UpstreamIdpEntity> wrapper = captor.getValue();
        assertTrue(wrapper instanceof LambdaUpdateWrapper,
                "更新必须走显式 SET 的 LambdaUpdateWrapper：实体更新在 not_null 策略下清不掉可空列");
        @SuppressWarnings("unchecked")
        LambdaUpdateWrapper<UpstreamIdpEntity> update = (LambdaUpdateWrapper<UpstreamIdpEntity>) wrapper;
        return update;
    }

    private static Map<String, Object> assignments(String clause, Map<String, Object> params) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (Matcher matcher = ASSIGNMENT.matcher(clause == null ? "" : clause); matcher.find(); ) {
            result.put(matcher.group(1), params.get(matcher.group(2)));
        }
        return result;
    }
}

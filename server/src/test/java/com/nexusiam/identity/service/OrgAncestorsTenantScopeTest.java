package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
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
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 组织祖先链查询必须带租户谓词。
 *
 * <p>{@code GET /api/v1/orgs/{id}/ancestors} 只要 {@code org:read}，而 id 是自增的：
 * 按主键直查就等于把「换个租户的组织 id 递进来」变成一次跨租户的组织结构枚举 ——
 * 返回的链条直接告诉调用方那个租户有哪些上级部门、id 分别是多少。</p>
 *
 * <p>查不到时返回空链而不是抛错，这条语义要保住：授权侧的 {@code SubjectScopeResolver}
 * 与治理侧的审批人推导都把它当「这个组织没有祖先」处理。</p>
 */
class OrgAncestorsTenantScopeTest {

    private static final Long TENANT = 7L;
    private static final Long ORG_ID = 30L;
    private static final Long PARENT_ID = 1L;

    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private OrgMapper orgMapper;
    private OrgService service;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, OrgEntity.class);
    }

    @BeforeEach
    void setUp() {
        orgMapper = mock(OrgMapper.class);
        service = new OrgService(orgMapper, mock(UserMapper.class), mock(UserOrgMapper.class),
                mock(AuditService.class), mock(IdentityEventPublisher.class),
                mock(SubjectRoleService.class), new AuthzCacheInvalidator(mock(AuthzCache.class)));
    }

    @Test
    @DisplayName("查祖先链那一条 SELECT 必须同时带 id 与 tenant_id，而不是裸 selectById")
    void lookupIsTenantScoped() {
        when(orgMapper.selectOne(any())).thenReturn(org("/1/30/"));

        service.ancestors(TENANT, ORG_ID);

        Map<String, Object> where = capturedConditions();
        assertEquals(ORG_ID, where.get("id"));
        assertEquals(TENANT, where.get("tenant_id"), "本工程没有租户拦截器，这一条必须手写");
        verify(orgMapper, never()).selectById(any());
    }

    @Test
    @DisplayName("链条自下而上，含自身与全部祖先")
    void chainIsBottomUpAndIncludesSelf() {
        when(orgMapper.selectOne(any())).thenReturn(org("/1/30/"));

        List<Long> chain = service.ancestors(TENANT, ORG_ID);

        assertEquals(ORG_ID, chain.get(0), "自下而上：第一个必须是自身");
        assertTrue(chain.containsAll(List.of(ORG_ID, PARENT_ID)), "实际链条=" + chain);
    }

    @Test
    @DisplayName("别的租户的组织 id：租户谓词把它挡在外面，返回空链而不是那条链")
    void foreignTenantOrgYieldsEmptyChain() {
        when(orgMapper.selectOne(any())).thenReturn(null);

        assertEquals(List.of(), service.ancestors(TENANT, 999L));
    }

    @Test
    @DisplayName("orgId 为空：空链，且一次库都不查")
    void nullOrgIdYieldsEmptyChainWithoutQuery() {
        assertEquals(List.of(), service.ancestors(TENANT, null));

        verify(orgMapper, never()).selectOne(any());
    }

    // ============================== 桩与断言辅助 ==============================

    private static OrgEntity org(String path) {
        OrgEntity entity = new OrgEntity();
        entity.setId(ORG_ID);
        entity.setTenantId(TENANT);
        entity.setParentId(PARENT_ID);
        entity.setCode("rd");
        entity.setName("研发中心");
        entity.setPath(path);
        entity.setLevel(2);
        entity.setStatus("ACTIVE");
        return entity;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> capturedConditions() {
        ArgumentCaptor<Wrapper<OrgEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(orgMapper).selectOne(captor.capture());
        LambdaQueryWrapper<OrgEntity> wrapper = (LambdaQueryWrapper<OrgEntity>) captor.getValue();
        Map<String, Object> result = new LinkedHashMap<>();
        String clause = wrapper.getSqlSegment();
        for (Matcher matcher = ASSIGNMENT.matcher(clause == null ? "" : clause); matcher.find(); ) {
            result.put(matcher.group(1), wrapper.getParamNameValuePairs().get(matcher.group(2)));
        }
        return result;
    }
}
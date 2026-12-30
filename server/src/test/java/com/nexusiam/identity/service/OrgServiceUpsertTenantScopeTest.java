package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.identity.spi.UserWritePort;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;

/**
 * 同步侧组织 upsert 的读取范围（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>{@code existingOrgId} 由调用方给出，不得直接 {@code selectById}：本工程刻意未启用
 * {@code TenantLineInnerInterceptor}，主键查询因此不带任何租户条件，命中其它租户的组织时，
 * 紧随其后的 {@code updateById} 会修改其它租户组织的名称、类型与父级，越权范围不限于读。
 * {@code UserWritePort.OrgUpsertRequest.existingOrgId} 目前没有赋值方，该路径尚未启用；
 * 其形态是同步引擎将上游部门 ID 作为 IAM 组织 ID 传入，一旦接入即构成跨租户写。</p>
 *
 * <p>断言读取 {@code LambdaQueryWrapper} 的 WHERE 子句（还原为「列名 → 实参」）：
 * 断言对象是该次读取是否带上 tenant_id，而非 SQL 文本形态。</p>
 */
class OrgServiceUpsertTenantScopeTest {

    private static final Long TENANT = 7L;
    /** 本租户自己的组织，按 code 也能匹配上。 */
    private static final Long OWN_ORG_ID = 30L;
    /** 别的租户的真实组织 ID：主键直读会命中它。 */
    private static final Long FOREIGN_ORG_ID = 88L;
    /** 本次同步所属的身份源。 */
    private static final Long SOURCE_ID = 5L;

    /** WHERE 子句里赋值项的形态：{@code tenant_id=#{ew.paramNameValuePairs.MPGENVAL2}}。 */
    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private OrgMapper orgMapper;
    private OrgService service;

    /** LambdaQueryWrapper 的 eq() 会即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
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
    @DisplayName("existingOrgId 指向别的租户的组织：按主键+租户读，读不到就回落到本租户内的匹配")
    void upsertNeverReadsOrgByBarePrimaryKey() {
        // 第一次读（existingOrgId）在本租户内查不到，第二次读（code）命中自己的组织
        when(orgMapper.selectOne(any())).thenReturn(null, ownOrg());

        Long id = service.upsertFromSource(request(FOREIGN_ORG_ID));

        assertEquals(OWN_ORG_ID, id, "查不到就该继续走本租户内的匹配，而不是把别的租户的组织当成命中");
        verify(orgMapper, never()).selectById(any());

        Map<String, Object> where = lookupConditions(0);
        assertEquals(FOREIGN_ORG_ID, where.get("id"));
        assertEquals(TENANT, where.get("tenant_id"), "本工程没有租户拦截器，这一条必须手写");
    }

    @Test
    @DisplayName("跨租户命中时不许写库：被改的只能是本租户那一行")
    void upsertNeverWritesForeignOrgRow() {
        when(orgMapper.selectOne(any())).thenReturn(null, ownOrg());

        service.upsertFromSource(request(FOREIGN_ORG_ID));

        ArgumentCaptor<OrgEntity> captor = ArgumentCaptor.forClass(OrgEntity.class);
        verify(orgMapper).updateById(captor.capture());
        assertEquals(OWN_ORG_ID, captor.getValue().getId());
        assertNotEquals(FOREIGN_ORG_ID, captor.getValue().getId(),
                "主键直读真正的代价在这里：读越权之后紧跟的就是改越权");
    }

    @Test
    @DisplayName("existingOrgId 属于本租户：一次读取即命中，不追加查询")
    void upsertStillMatchesOwnOrgById() {
        when(orgMapper.selectOne(any())).thenReturn(ownOrg());

        Long id = service.upsertFromSource(request(OWN_ORG_ID));

        assertEquals(OWN_ORG_ID, id);
        verify(orgMapper, times(1)).selectOne(any());
        verify(orgMapper, never()).selectById(any());
        assertEquals(TENANT, lookupConditions(0).get("tenant_id"));
    }

    @Test
    @DisplayName("code 级匹配必须带上 id_source_id：否则外部 dept_id 会静默接管一个同码的内部组织")
    void theCodeLookupIsScopedToTheSource() {
        // 三次读取依次是 existingOrgId → (id_source_id, external_id) → (id_source_id, code)，
        // 前两次未命中，第三次是本用例的断言对象
        when(orgMapper.selectOne(any())).thenReturn(null, null, ownOrg());

        service.upsertFromSource(requestWithSource(FOREIGN_ORG_ID, SOURCE_ID, "dept-100"));

        Map<String, Object> where = lookupConditions(2);
        assertEquals(TENANT, where.get("tenant_id"));
        assertEquals("corp-it", where.get("code"));
        assertEquals(SOURCE_ID, where.get("id_source_id"),
                "SyncEngine 在源组织没有 code 时拿 externalId 当 code，于是一个外部系统的 dept_id = \"100\" "
                        + "会撞上租户里内部 code = \"100\" 的那个组织。少了这个条件，同步会静默「接管」它——"
                        + "改名、换父级、盖上外部身份戳，审计只留一条 org.sync_updated，"
                        + "运维看到的现象是「一个跟同步毫无关系的组织突然变了」。"
                        + "按源隔离之后，撞码会变成 create 的「组织编码已存在」，由运维决定合并还是改名");
    }

    // ============================== 桩与断言辅助 ==============================

    private static OrgEntity ownOrg() {
        OrgEntity org = new OrgEntity();
        org.setId(OWN_ORG_ID);
        org.setTenantId(TENANT);
        org.setParentId(0L);
        org.setCode("corp-it");
        org.setName("IT 部");
        org.setPath("/" + OWN_ORG_ID);
        org.setLevel(1);
        return org;
    }

    /**
     * 一份带着 {@code existingOrgId} 的同步请求。
     *
     * <p>{@code idSourceId}/{@code externalId} 留空，跳过中间那条匹配，读取次数才可预期；
     * {@code parentId} 留空则不会触发 {@code move} 的级联改路径，那不是本测试的对象。</p>
     */
    private static UserWritePort.OrgUpsertRequest request(Long existingOrgId) {
        return UserWritePort.OrgUpsertRequest.builder()
                .tenantId(TENANT)
                .existingOrgId(existingOrgId)
                .code("corp-it")
                .name("IT 部门")
                .build();
    }

    /** 带齐源身份的同步请求：三条匹配路径全都会走，读取次数因此是三次。 */
    private static UserWritePort.OrgUpsertRequest requestWithSource(Long existingOrgId, Long idSourceId,
                                                                    String externalId) {
        return UserWritePort.OrgUpsertRequest.builder()
                .tenantId(TENANT)
                .existingOrgId(existingOrgId)
                .idSourceId(idSourceId)
                .externalId(externalId)
                .code("corp-it")
                .name("IT 部门")
                .build();
    }

    /** 第 index 次读取的 WHERE 条件，还原成「列名 → 实参」。 */
    @SuppressWarnings("unchecked")
    private Map<String, Object> lookupConditions(int index) {
        ArgumentCaptor<Wrapper<OrgEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        // 命中路径不同，读取次数也不同（一次到三次），调用方自己保证 index 落在范围内
        verify(orgMapper, atLeastOnce()).selectOne(captor.capture());
        Wrapper<OrgEntity> wrapper = captor.getAllValues().get(index);
        assertTrue(wrapper instanceof LambdaQueryWrapper,
                "同步侧的组织读取必须走带条件的查询，而不是主键直读");
        LambdaQueryWrapper<OrgEntity> query = (LambdaQueryWrapper<OrgEntity>) wrapper;
        String segment = query.getSqlSegment() == null ? "" : query.getSqlSegment();
        Map<String, Object> params = query.getParamNameValuePairs();
        Map<String, Object> result = new LinkedHashMap<>();
        for (Matcher matcher = ASSIGNMENT.matcher(segment); matcher.find(); ) {
            result.put(matcher.group(1), params.get(matcher.group(2)));
        }
        return result;
    }
}

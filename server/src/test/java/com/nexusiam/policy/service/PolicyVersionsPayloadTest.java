package com.nexusiam.policy.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.policy.dto.PolicyVersionVO;
import com.nexusiam.policy.engine.PolicyCache;
import com.nexusiam.policy.engine.PolicyEngine;
import com.nexusiam.policy.entity.PolicyEntity;
import com.nexusiam.policy.entity.PolicyVersionEntity;
import com.nexusiam.policy.mapper.PolicyMapper;
import com.nexusiam.policy.mapper.PolicyVersionMapper;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 版本列表的载荷边界：列表只返回元信息，正文与 diff 留给单版本接口。
 *
 * <p>每个版本行同时存有整份 DSL 正文和最长 60000 字符的行级 diff（{@code PolicyService.snapshot} 的截断上限）。
 * 全量返回时，控制台版本面板每次打开需传输「版本数 × 几十 KB」，而列表并不展示正文，
 * 面板响应随版本数增长而变慢且原因不可见。列表精简后，查看内容仍走 {@code GET /policies/{id}/versions/{version}}，
 * 比较差异仍走 {@code GET /policies/{id}/diff}，两个方向都不得因精简而少返回数据，因此两侧均固定。</p>
 */
class PolicyVersionsPayloadTest {

    private static final long POLICY_ID = 7L;

    private PolicyMapper policyMapper;
    private PolicyVersionMapper versionMapper;
    private PolicyService service;

    /** LambdaQueryWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, PolicyVersionEntity.class);
    }

    @BeforeEach
    void setUp() {
        policyMapper = mock(PolicyMapper.class);
        versionMapper = mock(PolicyVersionMapper.class);
        service = new PolicyService(policyMapper, versionMapper, mock(PolicyCache.class),
                mock(PolicyEngine.class), mock(AuditService.class), mock(IdentityEventPublisher.class));
    }

    @Test
    @DisplayName("版本列表不带正文与 diff，但版本号、变更说明、当前标记仍")
    void listCarriesOnlyMetadata() {
        // 平台档（tenant_id=0）对所有租户可读，此处借它规避安全上下文依赖
        when(policyMapper.selectById(POLICY_ID)).thenReturn(policy(3));
        when(versionMapper.selectList(any())).thenReturn(List.of(version(3), version(2), version(1)));

        List<PolicyVersionVO> versions = service.versions(POLICY_ID);

        assertEquals(3, versions.size());
        for (PolicyVersionVO vo : versions) {
            assertNull(vo.getDefinition(), "列表不该带整份正文：" + vo.getVersion());
            assertNull(vo.getDefinitionJson(), "列表不该带结构化定义：" + vo.getVersion());
            assertNull(vo.getDiff(), "列表不该带行级 diff：" + vo.getVersion());
            assertNotNull(vo.getVersion());
            assertNotNull(vo.getChangeSummary());
            assertNotNull(vo.getCreatedBy());
            assertNotNull(vo.getPolicyCode());
        }
        // 「当前」标记与回滚入口都在列表上，精简载荷不得移除这两项
        assertTrue(versions.get(0).getCurrent());
        assertFalse(versions.get(1).getCurrent());
    }

    @Test
    @DisplayName("单版本查看仍回正文与 diff，列表瘦身不能把内容一并删掉")
    void singleVersionStillCarriesBody() {
        when(policyMapper.selectById(POLICY_ID)).thenReturn(policy(3));
        when(versionMapper.selectByPolicyAndVersion(POLICY_ID, 2)).thenReturn(version(2));

        PolicyVersionVO vo = service.version(POLICY_ID, 2);

        assertEquals("allow when role == \"admin\";", vo.getDefinition());
        assertNotNull(vo.getDiff());
        assertTrue(vo.getDiff().contains("+"));
        assertFalse(vo.getCurrent());
    }

    private PolicyEntity policy(int currentVersion) {
        PolicyEntity entity = new PolicyEntity();
        entity.setId(POLICY_ID);
        entity.setTenantId(0L);
        entity.setCode("finance-write");
        entity.setName("财务写入");
        entity.setCurrentVersion(currentVersion);
        return entity;
    }

    private PolicyVersionEntity version(int version) {
        PolicyVersionEntity entity = new PolicyVersionEntity();
        entity.setId((long) version);
        entity.setTenantId(0L);
        entity.setPolicyId(POLICY_ID);
        entity.setVersion(version);
        entity.setDefinition("allow when role == \"admin\";");
        entity.setDefinitionJson(null);
        entity.setChangeSummary("第 " + version + " 次调整");
        entity.setDiff("- allow when true;\n+ allow when role == \"admin\";");
        entity.setPublished(1);
        entity.setCreatedBy("admin");
        entity.setCreatedAt(LocalDateTime.now());
        return entity;
    }
}

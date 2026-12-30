package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditEvent;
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

import java.io.Serializable;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;

/**
 * 组织侧「源侧已消失」检测与复活的处置口径（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>本类固定四个契约：</p>
 * <ol>
 *   <li><b>永不物理删除</b>：部门被上游删除时，本地的历史归属、审计与子树引用仍然存在，
 *       因此处置只有「仅标记」与「标记 + 停用」两种，{@code deleteById} 不得出现；</li>
 *   <li><b>有在用子组织或在职成员时不变更状态</b>：在职成员留在已停用部门中的排查成本高于
 *       保留一个多余部门，后者仅表现为组织树多一个节点，前者表现为成员不属于任何可用部门；</li>
 *   <li><b>深到浅</b>：整棵子树被上游删除时先停用子组织，父组织的「在用下级组织」计数才会归零；</li>
 *   <li><b>复活只认自身写入的标记</b>：上游删除后重新添加须能恢复启用，管理员手工停用的组织
 *       不得因一次同步被静默启用。</li>
 * </ol>
 */
class OrgServiceOrgMissingTest {

    private static final Long TENANT = 7L;
    private static final Long SOURCE = 5L;
    private static final Long ROOT_ORG_ID = 1L;
    private static final Long LEAF_ORG_ID = 20L;
    private static final String OPERATOR = "tester";

    private OrgMapper orgMapper;
    private AuditService auditService;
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
        auditService = mock(AuditService.class);
        service = new OrgService(orgMapper, mock(UserMapper.class), mock(UserOrgMapper.class),
                auditService, mock(IdentityEventPublisher.class),
                mock(SubjectRoleService.class), new AuthzCacheInvalidator(mock(AuthzCache.class)));
        // rootOrgId() 读一次；根组织永远不参与检测
        when(orgMapper.selectOne(any())).thenReturn(rootOrg());
        // 在用下级组织数：默认一个都没有
        when(orgMapper.selectCount(any())).thenReturn(0L);
    }

    // ============================== 候选与处置 ==============================

    @Test
    @DisplayName("源侧消失的叶子组织：标记 + 停用 + 写审计，且不物理删除")
    void aVanishedLeafIsMarkedAndDisabled() {
        when(orgMapper.selectList(any())).thenReturn(List.of(
                org(LEAF_ORG_ID, ROOT_ORG_ID, 2, "/1/20/", "D-20", "研发二组", "ACTIVE", null)));

        List<UserWritePort.OrgMissingOutcome> outcomes =
                service.sweepMissingOrgs(TENANT, SOURCE, Set.of("D-99"), null, OPERATOR);

        assertEquals(1, outcomes.size());
        UserWritePort.OrgMissingOutcome outcome = outcomes.get(0);
        assertEquals(LEAF_ORG_ID, outcome.orgId());
        assertEquals("D-20", outcome.externalId());
        assertEquals("研发二组", outcome.name(), "明细里要能看出是哪个部门，只有外部 ID 运维还得去上游翻");
        assertTrue(outcome.disabled(), "没有子组织、没有在职成员，就该停用");

        OrgEntity update = capturedUpdate();
        assertEquals(OrgService.STATUS_DISABLED, update.getStatus());
        assertTrue(update.getExtra().contains(OrgService.EXTRA_MISSING_IN_SOURCE),
                "标记是给人看的证据，也是下一轮「复活」唯一认的凭据");
        assertTrue(update.getExtra().contains("\"idSourceId\":" + SOURCE),
                "标记的形状要与 UserService.markMissingInSource 一致（idSourceId + markedAt）");
        assertEquals(OPERATOR, update.getUpdatedBy());

        assertAudited("org.missing_in_source");
        // BaseMapper 上 updateById/deleteById 都有「实体」与「集合/主键」两个重载，
        // 裸 any() 会让编译器选不出是哪一个，因此这里一律写明类型
        verify(orgMapper, never()).deleteById(any(Serializable.class));
        verify(orgMapper, never()).delete(any());
    }

    @Test
    @DisplayName("仍有在职成员：仅标记不停用，原因写入明细")
    void anOrgWithActiveMembersKeepsItsStatus() {
        when(orgMapper.selectList(any())).thenReturn(List.of(
                org(LEAF_ORG_ID, ROOT_ORG_ID, 2, "/1/20/", "D-20", "研发二组", "ACTIVE", null)));
        when(orgMapper.countActiveMembers(TENANT, LEAF_ORG_ID)).thenReturn(3L);

        UserWritePort.OrgMissingOutcome outcome =
                service.sweepMissingOrgs(TENANT, SOURCE, Set.of("D-99"), null, OPERATOR).get(0);

        assertFalse(outcome.disabled(), "3 个在职成员还在里面，停用等于让人挂在一个死部门上");
        assertEquals(3, outcome.activeMembers());
        assertTrue(outcome.reason().contains("在职成员") && outcome.reason().contains("3"),
                "原因须指明阻止停用的是成员，而非笼统的「无法停用」: " + outcome.reason());

        OrgEntity update = capturedUpdate();
        assertNull(update.getStatus(), "仅标记：status 不应出现在 UPDATE 中（NOT_NULL 策略下 null 表示未提供）");
        assertTrue(update.getExtra().contains(OrgService.EXTRA_MISSING_IN_SOURCE),
                "标记仍须写入：它使该组织在后续每一轮中都可被识别为「源侧已不存在、待人工处理」");
    }

    @Test
    @DisplayName("仍有在用子组织：仅标记不停用")
    void anOrgWithActiveChildrenKeepsItsStatus() {
        when(orgMapper.selectList(any())).thenReturn(List.of(
                org(2L, ROOT_ORG_ID, 1, "/1/2/", "D-2", "研发中心", "ACTIVE", null)));
        when(orgMapper.selectCount(any())).thenReturn(2L);

        UserWritePort.OrgMissingOutcome outcome =
                service.sweepMissingOrgs(TENANT, SOURCE, Set.of("D-99"), null, OPERATOR).get(0);

        assertFalse(outcome.disabled());
        assertEquals(2, outcome.activeChildren());
        assertTrue(outcome.reason().contains("下级组织"), outcome.reason());
        assertNull(capturedUpdate().getStatus());
    }

    @Test
    @DisplayName("落地组织永不停用：它是所有未解析出部门的用户的默认归属")
    void theLandingOrgIsNeverDisabled() {
        when(orgMapper.selectList(any())).thenReturn(List.of(
                org(LEAF_ORG_ID, ROOT_ORG_ID, 2, "/1/20/", "D-20", "研发二组", "ACTIVE", null)));

        UserWritePort.OrgMissingOutcome outcome =
                service.sweepMissingOrgs(TENANT, SOURCE, Set.of("D-99"), LEAF_ORG_ID, OPERATOR).get(0);

        assertFalse(outcome.disabled(), "落地组织一旦被停用，后续每个解析不出部门的上游用户都会写失败");
        assertTrue(outcome.reason().contains("落地组织"), outcome.reason());
        assertNull(capturedUpdate().getStatus());
    }

    @Test
    @DisplayName("整棵子树消失：从叶子往上处理，父组织才有机会跟着停用")
    void aVanishedSubtreeIsSweptFromLeavesUp() {
        OrgEntity parent = org(2L, ROOT_ORG_ID, 1, "/1/2/", "D-2", "研发中心", "ACTIVE", null);
        OrgEntity child = org(3L, 2L, 2, "/1/2/3/", "D-3", "研发一组", "ACTIVE", null);
        when(orgMapper.selectList(any())).thenReturn(List.of(parent, child));

        List<UserWritePort.OrgMissingOutcome> outcomes =
                service.sweepMissingOrgs(TENANT, SOURCE, Set.of("D-99"), null, OPERATOR);

        // 此处 selectCount 被桩为常量 0，无法模拟子组织停用后父组织的在用下级组织归零，
        // 因此只断言顺序：先处理叶子，父组织随后处理
        assertEquals(List.of(3L, 2L), outcomes.stream().map(UserWritePort.OrgMissingOutcome::orgId).toList(),
                "按 id 升序处理会使父组织先因「仍有 1 个在用下级组织」被阻止，整棵被删子树无法停用");
    }

    @Test
    @DisplayName("已标记且已停用：不再重复返回，也不重复写库与写审计")
    void alreadyDisabledOrgsAreNotReportedAgain() {
        when(orgMapper.selectList(any())).thenReturn(List.of(
                org(LEAF_ORG_ID, ROOT_ORG_ID, 2, "/1/20/", "D-20", "研发二组", "DISABLED",
                        "{\"missingInSource\":{\"idSourceId\":5}}")));

        List<UserWritePort.OrgMissingOutcome> outcomes =
                service.sweepMissingOrgs(TENANT, SOURCE, Set.of("D-99"), null, OPERATOR);

        assertTrue(outcomes.isEmpty(), "不做清理则每一轮全量都会产生数百条已处理完的旧记录");
        verify(orgMapper, never()).updateById(any(OrgEntity.class));
        verify(auditService, never()).record(any());
    }

    @Test
    @DisplayName("租户根组织永不参与检测：一次读漏不能停用整棵树")
    void theRootOrgIsNeverACandidate() {
        when(orgMapper.selectList(any())).thenReturn(List.of(
                org(ROOT_ORG_ID, 0L, 1, "/1/", "ROOT-EXT", "重庆的卢网络科技有限公司", "ACTIVE", null)));

        assertTrue(service.sweepMissingOrgs(TENANT, SOURCE, Set.of("D-99"), null, OPERATOR).isEmpty());
        verify(orgMapper, never()).updateById(any(OrgEntity.class));
    }

    @Test
    @DisplayName("本轮读到过的组织不动：externalId 相同即视为仍在源侧")
    void anOrgSeenThisRoundIsUntouched() {
        when(orgMapper.selectList(any())).thenReturn(List.of(
                org(LEAF_ORG_ID, ROOT_ORG_ID, 2, "/1/20/", "D-20", "研发二组", "ACTIVE", null)));

        assertTrue(service.sweepMissingOrgs(TENANT, SOURCE, Set.of("D-20"), null, OPERATOR).isEmpty());
        verify(orgMapper, never()).updateById(any(OrgEntity.class));
    }

    // ============================== 复活 ==============================

    @Test
    @DisplayName("源侧删了又加回来：带标记的停用组织恢复启用并撤销标记")
    void aReappearingOrgIsRestored() {
        OrgEntity existing = org(LEAF_ORG_ID, ROOT_ORG_ID, 2, "/1/20/", "D-20", "研发二组", "DISABLED",
                "{\"missingInSource\":{\"idSourceId\":5,\"markedAt\":\"2026-01-01T00:00:00\"}}");
        when(orgMapper.selectOne(any())).thenReturn(existing);

        Long id = service.upsertFromSource(request());

        assertEquals(LEAF_ORG_ID, id);
        OrgEntity update = capturedUpdate();
        assertEquals(OrgService.STATUS_ACTIVE, update.getStatus(),
                "不复活的话它会永远停在 DISABLED，而每一轮同步又把它当成「源侧不存在」重新标记一遍");
        assertNull(update.getExtra(), "标记必须撤掉：留着就等于「已标记且已停用」，下一轮连候选都不会进");
        assertAudited("org.sync_restored");
    }

    @Test
    @DisplayName("管理员手工停用的组织不会被同步静默启用")
    void aManuallyDisabledOrgIsNotRevived() {
        OrgEntity existing = org(LEAF_ORG_ID, ROOT_ORG_ID, 2, "/1/20/", "D-20", "研发二组", "DISABLED", null);
        when(orgMapper.selectOne(any())).thenReturn(existing);

        service.upsertFromSource(request());

        OrgEntity update = capturedUpdate();
        assertNull(update.getStatus(),
                "没有 missingInSource 标记就说明不是同步停的；一次同步把它打开，事后没人查得出是谁干的");
        assertNull(update.getExtra());
        assertTrue(capturedAudits().stream().noneMatch(e -> "org.sync_restored".equals(e.getEventType())));
    }

    // ============================== 桩与断言辅助 ==============================

    private static OrgEntity rootOrg() {
        return org(ROOT_ORG_ID, 0L, 1, "/1/", null, "重庆的卢网络科技有限公司", "ACTIVE", null);
    }

    private static OrgEntity org(long id, Long parentId, int level, String path, String externalId,
                                 String name, String status, String extra) {
        OrgEntity org = new OrgEntity();
        org.setId(id);
        org.setTenantId(TENANT);
        org.setParentId(parentId);
        org.setLevel(level);
        org.setPath(path);
        org.setExternalId(externalId);
        org.setName(name);
        org.setStatus(status);
        org.setExtra(extra);
        return org;
    }

    /** 一条同步 upsert：parentId 留空，不触发 move 的级联改路径。 */
    private static UserWritePort.OrgUpsertRequest request() {
        return UserWritePort.OrgUpsertRequest.builder()
                .tenantId(TENANT)
                .idSourceId(SOURCE)
                .externalId("D-20")
                .code("D-20")
                .name("研发二组")
                .build();
    }

    private OrgEntity capturedUpdate() {
        ArgumentCaptor<OrgEntity> captor = ArgumentCaptor.forClass(OrgEntity.class);
        verify(orgMapper).updateById(captor.capture());
        return captor.getValue();
    }

    private List<AuditEvent> capturedAudits() {
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        // 有的用例一条审计都不该有，所以这里不能用 verify(...) 的默认「至少一次」
        verify(auditService, atLeast(0)).record(captor.capture());
        return captor.getAllValues();
    }

    private void assertAudited(String eventType) {
        List<String> types = capturedAudits().stream().map(AuditEvent::getEventType).toList();
        assertTrue(types.contains(eventType), "缺少审计事件 " + eventType + "，实际上只有 " + types);
    }
}

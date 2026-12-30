package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserOrgEntity;
import com.nexusiam.identity.mapper.GroupMemberMapper;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 归属改写的变化判定，以及控制台入口据此是否发出变更事件（纯 Mockito，无 Spring / DB / Redis）。
 *
 * <p>组织也是授权主体，变更部门即变更一组有效角色，下游（Webhook / SCIM 出站 / 应用开通）必须获知。
 * 但 {@code PUT /users/{id}/orgs} 是幂等接口，前端每次保存都整份提交，只勾选 USER_ORG 的同步源
 * 每轮遍历全员，无条件发出 {@code user.updated} 会将一次保存放大为向所有下游推送全量。
 * 因此本类固定的是变化判据本身：清单、<b>顺序</b>、主组织三者任一不同才算变化。</p>
 *
 * <p>顺序计入变化的原因：{@code sortNo} 按提交顺序写入，而 {@code orgIds.get(0)} 是下游取默认主组织的依据。
 * 只比较集合会将「B 提到第一位」判为未变化，下游的主组织因此始终停留在 A。</p>
 */
class UserServiceOrgChangeDetectionTest {

    private static final Long TENANT = 7L;
    private static final Long USER = 100L;

    private UserMapper userMapper;
    private UserOrgMapper userOrgMapper;
    private IdentityEventPublisher eventPublisher;
    private AuditService auditService;
    private UserService service;

    /** Lambda 条件包装器要即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
        TableInfoHelper.initTableInfo(assistant, UserOrgEntity.class);
    }

    @BeforeEach
    void setUp() {
        userMapper = mock(UserMapper.class);
        userOrgMapper = mock(UserOrgMapper.class);
        eventPublisher = mock(IdentityEventPublisher.class);
        auditService = mock(AuditService.class);
        service = new UserService(userMapper, userOrgMapper, mock(OrgMapper.class),
                mock(GroupMemberMapper.class), mock(OrgService.class), mock(UserAttributeService.class),
                mock(PasswordService.class), mock(PasswordPolicyService.class), mock(TenantService.class),
                auditService, eventPublisher,
                new TransactionTemplate(mock(PlatformTransactionManager.class)),
                mock(SubjectRoleService.class), new AuthzCacheInvalidator(mock(AuthzCache.class)));
        when(userOrgMapper.selectCount(any())).thenReturn(0L);
    }

    // ============================== bindOrgs 的返回值 ==============================

    @Test
    @DisplayName("同一份清单原样再提交一次：不算变化")
    void resubmittingTheSameListIsNotAChange() {
        given(List.of(900L, 901L), 900L);

        assertFalse(service.bindOrgs(TENANT, USER, List.of(900L, 901L), 900L));
    }

    @Test
    @DisplayName("清单相同但顺序不同：算变化 —— sortNo 决定下游取哪个当主组织")
    void reorderingTheSameMembersIsAChange() {
        given(List.of(900L, 901L), 900L);

        assertTrue(service.bindOrgs(TENANT, USER, List.of(901L, 900L), 900L),
                "只比集合会把「把 901 提到第一位」判成没变，而 sortNo 变了，下游的默认主组织也就变了");
    }

    @Test
    @DisplayName("清单与顺序都不变、只换主组织：算变化")
    void movingOnlyThePrimaryPointerIsAChange() {
        given(List.of(900L, 901L), 900L);

        assertTrue(service.bindOrgs(TENANT, USER, List.of(900L, 901L), 901L));
    }

    @Test
    @DisplayName("增删部门：算变化")
    void addingOrRemovingADepartmentIsAChange() {
        given(List.of(900L), 900L);

        assertTrue(service.bindOrgs(TENANT, USER, List.of(900L, 902L), 900L));
    }

    @Test
    @DisplayName("本来就没有归属、这次也提交空清单：不算变化，也不该冒出事件")
    void clearingAnAlreadyEmptyMembershipIsNotAChange() {
        given(List.of(), null);

        assertFalse(service.bindOrgs(TENANT, USER, List.of(), null));
    }

    @Test
    @DisplayName("去重后的清单与库里一致：不算变化（提交里带重复项不该被当成改动）")
    void duplicateEntriesCollapseBeforeTheComparison() {
        given(List.of(900L, 901L), 900L);

        assertFalse(service.bindOrgs(TENANT, USER, List.of(900L, 900L, 901L), 900L));
    }

    // ============================== replaceOrgs：事件与审计 ==============================

    @Test
    @DisplayName("确实变化时才发出 user.updated，载荷带 userId 与 username")
    void replaceOrgsPublishesOnlyWhenSomethingChanged() {
        given(List.of(900L), 900L);

        service.replaceOrgs(TENANT, USER, List.of(900L, 901L), 901L);

        ArgumentCaptor<IdentityEvent> captor = ArgumentCaptor.forClass(IdentityEvent.class);
        verify(eventPublisher).publish(captor.capture());
        IdentityEvent event = captor.getValue();
        assertEquals(IdentityEvents.USER_UPDATED, event.getEventType());
        assertEquals(USER, event.getPayload().get("userId"));
        assertEquals("alice", event.getPayload().get("username"));
    }

    @Test
    @DisplayName("原样重提交不发事件，但审计照记 —— 「谁在什么时候点了保存」与「数据变没变」是两件事")
    void anIdempotentResubmitStillAuditsButDoesNotPublish() {
        given(List.of(900L, 901L), 900L);

        service.replaceOrgs(TENANT, USER, List.of(900L, 901L), 900L);

        verify(eventPublisher, never()).publish(any(IdentityEvent.class));
        verify(auditService).record(any());
    }

    @Test
    @DisplayName("用户不存在时直接报错，一行关系都不写 —— 此前会往 nxi_user_org 插孤儿行")
    void replaceOrgsRefusesAMissingUserInsteadOfWritingOrphanRows() {
        when(userMapper.selectOne(any())).thenReturn(null);

        assertThrows(BizException.class,
                () -> service.replaceOrgs(TENANT, USER, List.of(900L), 900L));

        verify(userOrgMapper, never()).insert(any(UserOrgEntity.class));
        verify(userOrgMapper, never()).delete(any());
        verify(eventPublisher, never()).publish(any(IdentityEvent.class));
    }

    // ============================== 桩辅助 ==============================

    /**
     * 库里的既有状态：{@code held} 是已绑定的部门（按 sortNo 升序），{@code primary} 是当前主指针。
     *
     * <p>{@code requireUser} 与归属状态查询走的是同一个 {@code selectOne}，所以一个桩同时满足两者；
     * {@code isPlatformAdmin=0} 让平台管理员守卫放行。</p>
     */
    private void given(List<Long> held, Long primary) {
        UserEntity user = new UserEntity();
        user.setId(USER);
        user.setTenantId(TENANT);
        user.setUsername("alice");
        user.setIsPlatformAdmin(0);
        user.setPrimaryOrgId(primary);
        when(userMapper.selectOne(any())).thenReturn(user);

        List<UserOrgEntity> rows = new java.util.ArrayList<>();
        int sortNo = 0;
        for (Long orgId : held) {
            UserOrgEntity row = new UserOrgEntity();
            row.setTenantId(TENANT);
            row.setUserId(USER);
            row.setOrgId(orgId);
            row.setSortNo(sortNo++);
            rows.add(row);
        }
        when(userOrgMapper.selectList(any())).thenReturn(rows);
    }
}
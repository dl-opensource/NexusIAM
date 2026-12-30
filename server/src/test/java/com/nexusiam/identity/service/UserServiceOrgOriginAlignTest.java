package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserOrgEntity;
import com.nexusiam.identity.mapper.GroupMemberMapper;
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
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;

/**
 * 组织归属「按来源分域」的写入形状（纯 Mockito，无 Spring 上下文 / DB / Redis）。
 *
 * <p>{@code nxi_user_org.origin} 将同一用户的部门归属划分为三个在人工视角下无法区分的域：
 * 控制台（{@code MANUAL}）、身份源同步（{@code SYNC:{idSourceId}}）、上游登录
 * （{@code FEDERATION:{idpId}}）。划分该列而不同步划分删除范围时，
 * 三条链路均按全量覆盖执行，每一轮都会批量删除另外两条链路刚建立的归属，
 * 且审计中查不到对方，表现为同步成功后成员从部门中消失的不可复现漂移。</p>
 *
 * <p>本类固定删除与插入两步的边界，以及主组织指针在「本次不主张主组织」时
 * 必须保持的不变式。</p>
 */
class UserServiceOrgOriginAlignTest {

    private static final Long TENANT = 7L;
    private static final Long USER = 100L;
    private static final String SYNC_DOMAIN = UserWritePort.originOfSource(11L);
    private static final String FED_DOMAIN = UserWritePort.originOfFederation(31L);

    private UserMapper userMapper;
    private UserOrgMapper userOrgMapper;
    private OrgService orgService;
    private UserService service;

    /** Lambda 条件与更新包装器都要即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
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
        orgService = mock(OrgService.class);
        service = new UserService(userMapper, userOrgMapper, mock(OrgMapper.class),
                mock(GroupMemberMapper.class), orgService, mock(UserAttributeService.class),
                mock(PasswordService.class), mock(PasswordPolicyService.class), mock(TenantService.class),
                mock(AuditService.class), mock(IdentityEventPublisher.class),
                new TransactionTemplate(mock(PlatformTransactionManager.class)),
                mock(SubjectRoleService.class), new AuthzCacheInvalidator(mock(AuthzCache.class)));
        // selectCount 的返回类型是包装类 Long，未设置桩会在拆箱时 NPE
        when(userOrgMapper.selectCount(any())).thenReturn(0L);
    }

    // ============================== 域内对齐：删除边界 ==============================

    @Test
    @DisplayName("对齐只回收本域的行，MANUAL 与别的地方的行一条都不碰")
    void theAlignNeverTouchesRowsOwnedByAnotherOrigin() {
        givenRows(
                row(1L, 900L, UserWritePort.ORIGIN_MANUAL),
                row(2L, 901L, SYNC_DOMAIN),
                row(3L, 902L, "SYNC:12"));

        service.alignOrgsOfOrigin(TENANT, USER, List.of(903L), 903L, SYNC_DOMAIN, true);

        verify(userOrgMapper).deleteById(2L);
        verify(userOrgMapper, never()).deleteById(1L);
        verify(userOrgMapper, never()).deleteById(3L);
        // 全域覆盖使用 delete(wrapper)，其出现在该链路上即表示来源分域失效
        verify(userOrgMapper, never()).delete(any());
        // 主组织由本次主张，因此只有一个目标组织：该行必须是本域新建的
        assertEquals(List.of(903L), capturedInserts(1).stream().map(UserOrgEntity::getOrgId).toList());
    }

    @Test
    @DisplayName("orgId 已被别的域占用时只补差集，绝不重复 insert")
    void anOrgAlreadyBoundByAnotherOriginIsNotInsertedAgain() {
        givenRows(
                row(1L, 900L, UserWritePort.ORIGIN_MANUAL),
                row(2L, 903L, SYNC_DOMAIN));

        service.alignOrgsOfOrigin(TENANT, USER, List.of(900L, 903L, 904L), null, SYNC_DOMAIN, false);

        List<UserOrgEntity> inserted = capturedInserts(1);
        assertEquals(List.of(904L), inserted.stream().map(UserOrgEntity::getOrgId).toList(),
                "uk_user_org(user_id, org_id) 是全局唯一的：900 这一行已经由控制台建好，"
                        + "再插一次不是幂等更新而是直接撞唯一键，整轮写入回滚");
        assertTrue(inserted.stream().allMatch(e -> SYNC_DOMAIN.equals(e.getOrigin())),
                "新补的行必须落在本次的来源域里，否则下一轮对齐既删不掉它、也认不出它");
    }

    // ============================== 主组织指针 ==============================

    @Test
    @DisplayName("不主张主组织时，指针不会跳到本轮新解析出的组织上")
    void withoutClaimingPrimaryThePointerStaysOnARowThatStillHolds() {
        givenRows(
                row(1L, 900L, UserWritePort.ORIGIN_MANUAL),
                row(2L, 901L, SYNC_DOMAIN));
        // 指针初始指向 901（本域的行），本轮 901 被移出
        when(userMapper.selectOne(any())).thenReturn(user(901L));
        // 对齐后仍成立的归属（控制台创建的行）：repointPrimaryIfStale 以其为回落目标
        when(userOrgMapper.selectOne(any())).thenReturn(row(1L, 900L, UserWritePort.ORIGIN_MANUAL));

        service.alignOrgsOfOrigin(TENANT, USER, List.of(903L), 903L, SYNC_DOMAIN, false);

        assertEquals(900L, capturedPrimaryPointer(),
                "上游只负责「他在哪些部门」：主组织是本地管理数据，901 被移出后应当落到仍然成立的"
                        + " 900，而不是抢本轮刚解出来的 903 —— 那会盖掉管理员手工指定的那一个");
    }

    @Test
    @DisplayName("主张主组织时，指针与 primary_flag 必须一起对齐")
    void claimingPrimaryMovesBothThePointerAndTheFlag() {
        givenRows(row(1L, 901L, FED_DOMAIN));

        service.alignOrgsOfOrigin(TENANT, USER, List.of(903L, 904L), 904L, FED_DOMAIN, true);

        assertEquals(904L, capturedPrimaryPointer());
        // 先全清 0、再把主行置 1：少了前者会出现两行 primary_flag=1
        verify(userOrgMapper, times(2)).update(any(), any());
    }

    @Test
    @DisplayName("本域的行被删空时，指针先落到仍成立的其它域那一行，而不是直接置 NULL")
    void anEmptiedDomainRepointsOntoAnotherOriginRowInsteadOfNullingItOut() {
        givenRows(
                row(1L, 901L, SYNC_DOMAIN),
                row(2L, 900L, UserWritePort.ORIGIN_MANUAL));
        when(userMapper.selectOne(any())).thenReturn(user(901L));
        when(userOrgMapper.selectOne(any())).thenReturn(row(2L, 900L, UserWritePort.ORIGIN_MANUAL));

        // 即使本次主张主组织，本轮无任何组织时也必须走 repoint 分支：
        // 强制置 NULL 会一并清除控制台已绑定的 900，而该用户仍属于该部门
        service.alignOrgsOfOrigin(TENANT, USER, List.of(), null, SYNC_DOMAIN, true);

        verify(userOrgMapper).deleteById(1L);
        verify(userMapper, never()).clearPrimaryOrg(any());
        assertEquals(900L, capturedPrimaryPointer());
    }

    @Test
    @DisplayName("归属一行都不剩时主指针显式置 NULL，绝不留悬空指针")
    void anEmptiedMembershipClearsThePointerInsteadOfLeavingItDangling() {
        givenRows(row(1L, 901L, SYNC_DOMAIN));
        when(userMapper.selectOne(any())).thenReturn(user(901L));
        // 对齐后已没有任何归属行（selectOne 默认返回 null）

        service.alignOrgsOfOrigin(TENANT, USER, List.of(), null, SYNC_DOMAIN, true);

        verify(userOrgMapper).deleteById(1L);
        assertNull(capturedPrimaryPointer());
        // updateById 在 NOT_NULL 策略下会整体跳过 null，清空只能靠那条显式 SET NULL
        verify(userMapper).clearPrimaryOrg(USER);
    }

    // ============================== 控制台全域覆盖 ==============================

    @Test
    @DisplayName("bindOrgs 仍是全域覆盖并写 MANUAL：管理员提交的就是这个人完整的部门清单")
    void theConsoleBindStillOverwritesEverythingAsManual() {
        service.bindOrgs(TENANT, USER, List.of(900L, 901L), 900L);

        verify(userOrgMapper).delete(any());
        verify(userOrgMapper, never()).deleteById(any(Long.class));
        List<UserOrgEntity> inserted = capturedInserts(2);
        assertEquals(List.of(900L, 901L), inserted.stream().map(UserOrgEntity::getOrgId).toList());
        assertTrue(inserted.stream().allMatch(e -> UserWritePort.ORIGIN_MANUAL.equals(e.getOrigin())),
                "控制台增量绑定也来自人工：不带 origin 的话它会被下一轮按域清理误伤");
        assertEquals(900L, capturedPrimaryPointer());
    }

    // ============================== PRIMARY_ONLY 用的 setPrimaryOrgIfMember ==============================

    @Test
    @DisplayName("setPrimaryOrgIfMember 只在确实属于该组织时才动指针")
    void setPrimaryOrgIfMemberRefusesAnOrgTheUserDoesNotBelongTo() {
        when(userOrgMapper.selectCount(any())).thenReturn(0L);

        assertFalse(service.setPrimaryOrgIfMember(TENANT, USER, 909L));
        verify(userMapper, never()).updateById(any(UserEntity.class));

        when(userOrgMapper.selectCount(any())).thenReturn(1L);
        assertTrue(service.setPrimaryOrgIfMember(TENANT, USER, 909L));
        assertEquals(909L, capturedPrimaryPointer());
    }

    @Test
    @DisplayName("传入 null 组织直接拒绝，不查库也不清除指针")
    void aNullOrgIsRejectedWithoutTouchingAnything() {
        assertFalse(service.setPrimaryOrgIfMember(TENANT, USER, null));

        verify(userOrgMapper, never()).selectCount(any());
        verify(userMapper, never()).updateById(any(UserEntity.class));
        verify(userMapper, never()).clearPrimaryOrg(any());
    }

    // ============================== 桩与断言辅助 ==============================

    private void givenRows(UserOrgEntity... rows) {
        when(userOrgMapper.selectList(any())).thenReturn(List.of(rows));
    }

    private static UserEntity user(Long primaryOrgId) {
        UserEntity entity = new UserEntity();
        entity.setId(USER);
        entity.setTenantId(TENANT);
        entity.setPrimaryOrgId(primaryOrgId);
        return entity;
    }

    private static UserOrgEntity row(Long id, Long orgId, String origin) {
        UserOrgEntity entity = new UserOrgEntity();
        entity.setId(id);
        entity.setTenantId(TENANT);
        entity.setUserId(USER);
        entity.setOrgId(orgId);
        entity.setOrigin(origin);
        entity.setPrimaryFlag(0);
        entity.setSortNo(0);
        return entity;
    }

    private List<UserOrgEntity> capturedInserts(int times) {
        ArgumentCaptor<UserOrgEntity> captor = ArgumentCaptor.forClass(UserOrgEntity.class);
        verify(userOrgMapper, times(times)).insert(captor.capture());
        return captor.getAllValues();
    }

    /** 本组用例里每次写入最多调一次 {@code updateById}（{@code applyPrimaryOrg} 的内部行为），因此直接 verify()。 */
    private Long capturedPrimaryPointer() {
        ArgumentCaptor<UserEntity> captor = ArgumentCaptor.forClass(UserEntity.class);
        verify(userMapper).updateById(captor.capture());
        return captor.getValue().getPrimaryOrgId();
    }
}

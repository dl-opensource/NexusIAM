package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.identity.dto.InvitationQuery;
import com.nexusiam.identity.dto.InvitationUpsertRequest;
import com.nexusiam.identity.dto.InvitationVO;
import com.nexusiam.identity.entity.InvitationEntity;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.mapper.InvitationMapper;
import com.nexusiam.identity.mapper.OrgMapper;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 邀请码防范的三类问题：配额在并发下超发、匿名侧依据响应差异枚举邀请码、
 * 可用性判据在三处（核销 SQL / 列表筛选 / Java 前置校验）不一致。
 *
 * <p>纯 Mockito，无 Spring 上下文与 DB，因此核销的原子性只能断言 SQL 谓词的字面量；
 * 实际并发行为由 {@code InvitationMapper.consumeAtomically} 的条件 UPDATE 保证。</p>
 */
class InvitationServiceTest {

    private static final Long TENANT = 7L;
    private static final String CODE = "Ab3xY9kQ2mNp";

    /** SET 与 WHERE 子句里赋值项的形态：{@code quota=#{ew.paramNameValuePairs.MPGENVAL3}}。 */
    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private InvitationMapper invitationMapper;
    private OrgMapper orgMapper;
    private RoleService roleService;
    private AuthorizationQueryPort authorizationQueryPort;
    private AuditService auditService;
    private InvitationService service;

    /** Lambda 包装器要解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, InvitationEntity.class);
        TableInfoHelper.initTableInfo(assistant, OrgEntity.class);
    }

    @BeforeEach
    void setUp() {
        invitationMapper = mock(InvitationMapper.class);
        orgMapper = mock(OrgMapper.class);
        roleService = mock(RoleService.class);
        authorizationQueryPort = mock(AuthorizationQueryPort.class);
        auditService = mock(AuditService.class);
        service = new InvitationService(invitationMapper, orgMapper, roleService, authorizationQueryPort, auditService);
        when(invitationMapper.selectCount(any())).thenReturn(0L);
        when(orgMapper.selectCount(any())).thenReturn(1L);
        when(roleService.findRoleId(anyLong(), anyString())).thenReturn(Optional.of(99L));
        when(roleService.rolesByIds(anyLong(), any())).thenReturn(List.of());
    }

    private static InvitationEntity active() {
        return InvitationEntity.builder()
                .id(1L).tenantId(TENANT).code(CODE).name("校招批次")
                .quota(2).usedCount(0).status(InvitationEntity.STATUS_ACTIVE)
                .build();
    }

    private void stubLookup(InvitationEntity entity) {
        when(invitationMapper.selectOne(any())).thenReturn(entity);
    }

    private static InvitationUpsertRequest request() {
        InvitationUpsertRequest request = new InvitationUpsertRequest();
        request.setName("校招批次");
        return request;
    }

    private static InvitationService.Invitation snapshot(String defaultRoles) {
        return new InvitationService.Invitation(1L, CODE, "校招批次", null, defaultRoles, null);
    }

    // ============================== 匿名侧：响应不可区分 ==============================

    @Test
    @DisplayName("没填邀请码时返回 null，是否必填交给注册页的 register_fields 决定")
    void blankCodeIsNotAnError() {
        assertNull(service.resolveForRegister(TENANT, null));
        assertNull(service.resolveForRegister(TENANT, "   "));
        verify(invitationMapper, never()).selectOne(any());
    }

    @Test
    @DisplayName("不存在 / 已停用 / 已过期 / 配额用完对外统一文案，避免成为邀请码枚举器")
    void everyRejectionLooksIdentical() {
        InvitationEntity disabled = active();
        disabled.setStatus(InvitationEntity.STATUS_DISABLED);
        InvitationEntity expired = active();
        expired.setExpireAt(LocalDateTime.now().minusMinutes(1));
        InvitationEntity exhausted = active();
        exhausted.setUsedCount(2);

        String message = null;
        for (InvitationEntity entity : List.of(disabled, expired, exhausted)) {
            stubLookup(entity);
            BizException e = assertThrows(BizException.class, () -> service.resolveForRegister(TENANT, CODE));
            assertEquals(ErrorCode.BAD_REQUEST, e.getErrorCode());
            if (message == null) {
                message = e.getMessage();
            }
            assertEquals(message, e.getMessage(), "不同失效原因给出了不同文案，可被用来区分码的状态");
        }
        stubLookup(null);
        BizException missing = assertThrows(BizException.class, () -> service.resolveForRegister(TENANT, CODE));
        assertEquals(message, missing.getMessage(),
                "「码不存在」与「码已失效」文案不同，等于向猜码的人确认了他猜中的码真实存在");
        for (String leak : List.of("停用", "过期", "配额", "不存在")) {
            assertFalse(message.contains(leak), "对外文案泄露了具体失效原因: " + message);
        }
    }

    @Test
    @DisplayName("有效邀请码交出落地默认值，但不带配额与状态——放行只由核销 SQL 在写库那一刻决定")
    void validCodeYieldsLandingDefaults() {
        InvitationEntity entity = active();
        entity.setDefaultOrgId(42L);
        entity.setDefaultRoles("EMPLOYEE_BASIC,99");
        entity.setUserType("CONTRACTOR");
        stubLookup(entity);

        InvitationService.Invitation invitation = service.resolveForRegister(TENANT, "  " + CODE + "  ");
        assertNotNull(invitation);
        assertEquals(CODE, invitation.code());
        assertEquals(Long.valueOf(42L), invitation.defaultOrgId());
        assertEquals("EMPLOYEE_BASIC,99", invitation.defaultRoles());
        assertEquals("CONTRACTOR", invitation.userType());
    }

    @Test
    @DisplayName("默认组织已被删除时不写主组织，而不是让注册失败或把内部组织 ID 报给匿名注册者")
    void deletedOrgIsDroppedQuietly() {
        InvitationEntity entity = active();
        entity.setDefaultOrgId(42L);
        stubLookup(entity);
        when(orgMapper.selectCount(any())).thenReturn(0L);

        InvitationService.Invitation invitation = service.resolveForRegister(TENANT, CODE);
        assertNotNull(invitation, "组织没了不该把整次注册否掉：邀请码本身仍然授权了这次注册");
        assertNull(invitation.defaultOrgId());
    }

    @Test
    @DisplayName("不限次数（quota=0）且已用很多次，仍然可用，且不报一个假的余量")
    void unlimitedQuotaNeverExhausts() {
        InvitationEntity entity = active();
        entity.setQuota(0);
        entity.setUsedCount(9999);
        stubLookup(entity);
        assertNotNull(service.resolveForRegister(TENANT, CODE));
        assertNull(InvitationVO.unusableReasonOf(entity, LocalDateTime.now()));
        assertNull(InvitationVO.remainingOf(entity), "不限次数报 0 会在界面上显示成「还剩 0 次」");
    }

    @Test
    @DisplayName("查询按租户 + 码定位：少了租户条件就是拿 A 租户的码查 B 租户")
    void lookupIsTenantScoped() {
        stubLookup(active());
        service.resolveForRegister(TENANT, CODE);

        LambdaQueryWrapper<InvitationEntity> wrapper = capturedLookup();
        wrapper.getTargetSql();
        assertTrue(wrapper.getParamNameValuePairs().containsValue(TENANT),
                "本工程没有租户拦截器，租户条件必须手写");
        assertTrue(wrapper.getParamNameValuePairs().containsValue(CODE));
    }

    // ============================== 核销与归还 ==============================

    @Test
    @DisplayName("核销影响 0 行时必须抛错，让调用方删掉刚建的账号，而不是「账号留下了、配额没扣」")
    void consumeFailureThrows() {
        when(invitationMapper.consumeAtomically(TENANT, CODE)).thenReturn(0);
        BizException e = assertThrows(BizException.class, () -> service.consume(TENANT, snapshot(null)));
        assertEquals(ErrorCode.BAD_REQUEST, e.getErrorCode());
    }

    @Test
    @DisplayName("核销成功不抛错，且只核销一次")
    void consumeSuccessIsSilent() {
        when(invitationMapper.consumeAtomically(TENANT, CODE)).thenReturn(1);
        service.consume(TENANT, snapshot(null));
        verify(invitationMapper).consumeAtomically(TENANT, CODE);
    }

    @Test
    @DisplayName("归还配额失败只记日志：调用点随后删除账号，归还异常覆盖该步骤会留下残留账号")
    void releaseFailureIsSwallowed() {
        when(invitationMapper.releaseAtomically(TENANT, CODE)).thenThrow(new IllegalStateException("db down"));
        service.release(TENANT, snapshot(null));
    }

    // ============================== 默认角色 ==============================

    @Test
    @DisplayName("角色 ID 与角色编码都收，来源标成 INVITATION，与 FEDERATION_JIT 区分得开")
    void grantsBothIdAndCodeTokens() {
        when(authorizationQueryPort.findRoleId(TENANT, "EMPLOYEE_BASIC")).thenReturn(Optional.of(34L));

        service.grantDefaultRoles(TENANT, 5L, snapshot("12,EMPLOYEE_BASIC"));

        verify(authorizationQueryPort).grantRole(TENANT, SubjectTypes.USER, 5L, 12L, null, "INVITATION", "register");
        verify(authorizationQueryPort).grantRole(TENANT, SubjectTypes.USER, 5L, 34L, null, "INVITATION", "register");
    }

    @Test
    @DisplayName("角色不存在只跳过；互斥冲突也只跳过——少一个角色比毁掉刚建好的账号轻")
    void missingRoleAndConflictAreSkipped() {
        when(authorizationQueryPort.findRoleId(TENANT, "GONE")).thenReturn(Optional.empty());
        doThrow(new BizException(ErrorCode.CONFLICT, "互斥角色冲突"))
                .when(authorizationQueryPort)
                .grantRole(anyLong(), anyString(), anyLong(), eq(12L), any(), anyString(), anyString());

        service.grantDefaultRoles(TENANT, 5L, snapshot("GONE,12"));

        verify(authorizationQueryPort, times(1))
                .grantRole(anyLong(), anyString(), anyLong(), anyLong(), any(), anyString(), anyString());
    }

    @Test
    @DisplayName("没配默认角色时一次授权都不发")
    void noRolesMeansNoGrant() {
        service.grantDefaultRoles(TENANT, 5L, snapshot(null));
        verify(authorizationQueryPort, never())
                .grantRole(anyLong(), anyString(), anyLong(), anyLong(), any(), anyString(), anyString());
    }

    // ============================== 保存期校验 ==============================

    @Test
    @DisplayName("留空 code 生成 12 位随机码，配额缺省 1，状态缺省 ACTIVE，并记一条审计")
    void createFillsDefaults() {
        service.create(TENANT, request());

        InvitationEntity saved = capturedInsert();
        assertEquals(12, saved.getCode().length());
        assertTrue(saved.getCode().matches("^[A-Za-z0-9]{12}$"), saved.getCode());
        assertEquals(1, saved.getQuota());
        assertEquals(0, saved.getUsedCount());
        assertEquals(InvitationEntity.STATUS_ACTIVE, saved.getStatus());
        assertEquals(TENANT, saved.getTenantId());
        verify(auditService).record(any(AuditEvent.class));
    }

    @Test
    @DisplayName("两个邀请码不重复：随机码来自 SecureRandom，不是时间戳或自增")
    void generatedCodesDiffer() {
        service.create(TENANT, request());
        service.create(TENANT, request());

        ArgumentCaptor<InvitationEntity> captor = ArgumentCaptor.forClass(InvitationEntity.class);
        verify(invitationMapper, times(2)).insert(captor.capture());
        List<InvitationEntity> saved = captor.getAllValues();
        assertFalse(saved.get(0).getCode().equals(saved.get(1).getCode()));
    }

    @Test
    @DisplayName("手工指定的 code 冲突时返回 CONFLICT，不静默替换")
    void duplicateExplicitCodeConflicts() {
        InvitationUpsertRequest request = request();
        request.setCode("Acme2026");
        when(invitationMapper.selectCount(any())).thenReturn(1L);
        BizException e = assertThrows(BizException.class, () -> service.create(TENANT, request));
        assertEquals(ErrorCode.CONFLICT, e.getErrorCode());
        verify(invitationMapper, never()).insert(any(InvitationEntity.class));
    }

    @Test
    @DisplayName("拒绝配额越界立即：负数使核销 SQL 的 used_count < quota 恒不成立，该邀请码发出后不可用")
    void quotaOutOfRangeIsRejected() {
        InvitationUpsertRequest negative = request();
        negative.setQuota(-1);
        assertEquals(ErrorCode.BAD_REQUEST,
                assertThrows(BizException.class, () -> service.create(TENANT, negative)).getErrorCode());
        InvitationUpsertRequest huge = request();
        huge.setQuota(1_000_001);
        assertEquals(ErrorCode.BAD_REQUEST,
                assertThrows(BizException.class, () -> service.create(TENANT, huge)).getErrorCode());
        verify(invitationMapper, never()).insert(any(InvitationEntity.class));
    }

    @Test
    @DisplayName("配额 0 是合法值，表示不限次数")
    void zeroQuotaIsAccepted() {
        InvitationUpsertRequest request = request();
        request.setQuota(0);
        service.create(TENANT, request);
        assertEquals(0, capturedInsert().getQuota());
    }

    @Test
    @DisplayName("默认组织不存在时保存即报错，不延后到注册时才失败")
    void unknownOrgIsRejectedAtSaveTime() {
        InvitationUpsertRequest request = request();
        request.setDefaultOrgId(42L);
        when(orgMapper.selectCount(any())).thenReturn(0L);
        assertEquals(ErrorCode.ORG_NOT_FOUND,
                assertThrows(BizException.class, () -> service.create(TENANT, request)).getErrorCode());
    }

    @Test
    @DisplayName("默认角色不存在时保存就报错，口径与上游身份源的 defaultRoles 一致")
    void unknownRoleIsRejectedAtSaveTime() {
        InvitationUpsertRequest request = request();
        request.setDefaultRoles(List.of("GONE"));
        when(roleService.findRoleId(TENANT, "GONE")).thenReturn(Optional.empty());
        assertEquals(ErrorCode.NOT_FOUND,
                assertThrows(BizException.class, () -> service.create(TENANT, request)).getErrorCode());
    }

    @Test
    @DisplayName("默认角色去重、去空白后逗号拼接落库，运行期只按逗号切开，两边不会分叉")
    void rolesAreNormalizedBeforeStorage() {
        InvitationUpsertRequest request = request();
        request.setDefaultRoles(List.of(" EMPLOYEE_BASIC ", "EMPLOYEE_BASIC", "", "  "));
        service.create(TENANT, request);
        assertEquals("EMPLOYEE_BASIC", capturedInsert().getDefaultRoles());
    }

    @Test
    @DisplayName("默认角色拼起来超过列宽时保存就报错，而不是让 MySQL 报 Data too long")
    void tooManyRolesAreRejected() {
        InvitationUpsertRequest request = request();
        request.setDefaultRoles(List.of("ROLE_" + "x".repeat(60), "ROLE_" + "y".repeat(60),
                "ROLE_" + "z".repeat(60), "ROLE_" + "w".repeat(60), "ROLE_" + "v".repeat(60),
                "ROLE_" + "u".repeat(60), "ROLE_" + "t".repeat(60), "ROLE_" + "s".repeat(60),
                "ROLE_" + "r".repeat(60)));
        assertEquals(ErrorCode.BAD_REQUEST,
                assertThrows(BizException.class, () -> service.create(TENANT, request)).getErrorCode());
    }

    @Test
    @DisplayName("更新逐列显式 SET：默认组织/角色/失效时间留空即清空，否则下线的角色会一直授予下去")
    void updateClearsNullableColumns() {
        stubLookup(active());
        service.update(TENANT, 1L, request());

        Map<String, Object> sets = capturedSets();
        for (String column : List.of("default_org_id", "default_roles", "user_type", "expire_at", "remark")) {
            assertTrue(sets.containsKey(column),
                    "清空 " + column + " 必须实际发出一条 SET，缺少该列表示退回 not_null 的实体更新");
            assertNull(sets.get(column), column + " 必须被写成 NULL");
        }
        assertTrue(sets.containsKey("updated_at"),
                "update(null, wrapper) 不提供实体，自动填充不触发，该列必须显式写入");
        // code 是已发出的凭据，used_count 只由原子 SQL 增减，两者都不应出现在 SET 中
        assertFalse(sets.containsKey("code"), "修改 code 会使持有旧码的用户全部失效");
        assertFalse(sets.containsKey("used_count"), "核销计数只由原子 SQL 增减");
        assertFalse(sets.containsKey("tenant_id"), "更新不能把邀请码搬到别的租户");
    }

    @Test
    @DisplayName("更新的 WHERE 同时带 id 与 tenant_id")
    void updateIsTenantScoped() {
        stubLookup(active());
        service.update(TENANT, 1L, request());

        LambdaUpdateWrapper<InvitationEntity> wrapper = capturedUpdate();
        Map<String, Object> where = assignments(wrapper.getSqlSegment(), wrapper.getParamNameValuePairs());
        assertEquals(Long.valueOf(1L), where.get("id"));
        assertEquals(TENANT, where.get("tenant_id"), "本工程没有租户拦截器，这一条必须手写");
    }

    @Test
    @DisplayName("状态只收 ACTIVE / DISABLED，且已经是目标状态时报错而不是空写一次")
    void changeStatusIsValidated() {
        stubLookup(active());
        assertEquals(ErrorCode.BAD_REQUEST,
                assertThrows(BizException.class, () -> service.changeStatus(TENANT, 1L, "ARCHIVED")).getErrorCode());
        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED,
                assertThrows(BizException.class, () -> service.changeStatus(TENANT, 1L, "ACTIVE")).getErrorCode());
        verify(invitationMapper, never()).update(any(), any());

        service.changeStatus(TENANT, 1L, "DISABLED");
        assertEquals(InvitationEntity.STATUS_DISABLED, capturedSets().get("status"));
    }

    @Test
    @DisplayName("跨租户拿不到别人的邀请码")
    void requireOwnedIsTenantScoped() {
        stubLookup(null);
        assertEquals(ErrorCode.NOT_FOUND,
                assertThrows(BizException.class, () -> service.get(TENANT, 1L)).getErrorCode());
        assertEquals(ErrorCode.NOT_FOUND,
                assertThrows(BizException.class, () -> service.delete(TENANT, 1L)).getErrorCode());
        verify(invitationMapper, never()).deleteById(anyLong());
    }

    // ============================== 三处判据一致 ==============================

    @Test
    @DisplayName("核销 SQL 的谓词三个条件一个都不能少，且不限次数与永久有效都留了口子")
    void sqlPredicateCoversAllThreeConditions() {
        String predicate = InvitationMapper.USABLE_PREDICATE;
        assertTrue(predicate.contains("deleted = 0"), predicate);
        assertTrue(predicate.contains("status = 'ACTIVE'"), predicate);
        assertTrue(predicate.contains("expire_at IS NULL OR expire_at > NOW()"), predicate);
        assertTrue(predicate.contains("quota = 0 OR used_count < quota"), predicate);
    }

    @Test
    @DisplayName("列表筛选「可用」时确实将该谓词拼入 SQL，而不是另写一套条件")
    void usableFilterReusesTheSamePredicate() {
        when(invitationMapper.selectPage(any(), any())).thenReturn(new Page<>());
        InvitationQuery query = new InvitationQuery();
        query.setUsable(true);
        service.page(TENANT, query);

        ArgumentCaptor<LambdaQueryWrapper<InvitationEntity>> captor = queryCaptor();
        verify(invitationMapper).selectPage(any(), captor.capture());
        String sql = captor.getValue().getTargetSql();
        assertTrue(sql.contains(InvitationMapper.USABLE_PREDICATE),
                "列表与核销用了两套条件，就会出现「筛出来说可用、注册说无效」。实际 SQL：" + sql);
    }

    @Test
    @DisplayName("Java 前置判据与 SQL 谓词逐项对齐：列表说可用的，注册前置校验也必须放行")
    void javaMirrorAgreesWithSqlPredicate() {
        LocalDateTime now = LocalDateTime.now();
        assertNull(InvitationVO.unusableReasonOf(active(), now));

        InvitationEntity unlimited = active();
        unlimited.setQuota(0);
        unlimited.setUsedCount(Integer.MAX_VALUE);
        assertNull(InvitationVO.unusableReasonOf(unlimited, now), "quota=0 是不限次数，不是用完了");

        InvitationEntity future = active();
        future.setExpireAt(now.plusDays(1));
        assertNull(InvitationVO.unusableReasonOf(future, now));

        InvitationEntity lastSlot = active();
        lastSlot.setUsedCount(1);
        assertNull(InvitationVO.unusableReasonOf(lastSlot, now), "还剩最后一个名额时不该判为用完");

        InvitationEntity disabled = active();
        disabled.setStatus(InvitationEntity.STATUS_DISABLED);
        assertEquals("已停用", InvitationVO.unusableReasonOf(disabled, now));

        InvitationEntity past = active();
        past.setExpireAt(now.minusSeconds(1));
        assertEquals("已过期", InvitationVO.unusableReasonOf(past, now));

        InvitationEntity full = active();
        full.setUsedCount(2);
        assertEquals("配额已用完", InvitationVO.unusableReasonOf(full, now));
    }

    @Test
    @DisplayName("VO 的剩余次数不会变成负数，不限次数时是 null")
    void remainingNeverGoesNegative() {
        InvitationEntity over = active();
        over.setUsedCount(5);
        assertEquals(0, InvitationVO.remainingOf(over));
        InvitationEntity unlimited = active();
        unlimited.setQuota(0);
        assertNull(InvitationVO.remainingOf(unlimited));
    }

    @Test
    @DisplayName("VO 把角色串切回列表，与运行期授予用的是同一套切词规则")
    void voSplitsRolesBackIntoList() {
        InvitationEntity entity = active();
        entity.setDefaultRoles("12,EMPLOYEE_BASIC");
        InvitationVO vo = InvitationVO.from(entity);
        assertEquals(Set.of("12", "EMPLOYEE_BASIC"), Set.copyOf(vo.getDefaultRoles()));
        assertEquals(Set.of("12", "EMPLOYEE_BASIC"), SubjectTypes.splitTokens(entity.getDefaultRoles()));
        assertTrue(vo.getUsable());
        assertNull(vo.getUnusableReason());
    }

    // ============================== 桩与断言辅助 ==============================

    @SuppressWarnings("unchecked")
    private static ArgumentCaptor<LambdaQueryWrapper<InvitationEntity>> queryCaptor() {
        return ArgumentCaptor.forClass(LambdaQueryWrapper.class);
    }

    private LambdaQueryWrapper<InvitationEntity> capturedLookup() {
        ArgumentCaptor<LambdaQueryWrapper<InvitationEntity>> captor = queryCaptor();
        verify(invitationMapper).selectOne(captor.capture());
        return captor.getValue();
    }

    private InvitationEntity capturedInsert() {
        ArgumentCaptor<InvitationEntity> captor = ArgumentCaptor.forClass(InvitationEntity.class);
        verify(invitationMapper).insert(captor.capture());
        return captor.getValue();
    }

    @SuppressWarnings("unchecked")
    private LambdaUpdateWrapper<InvitationEntity> capturedUpdate() {
        ArgumentCaptor<LambdaUpdateWrapper<InvitationEntity>> captor =
                ArgumentCaptor.forClass(LambdaUpdateWrapper.class);
        verify(invitationMapper).update(any(), captor.capture());
        return captor.getValue();
    }

    /** SET 子句还原成「列名 → 实参」，断言的是「哪一列被写成了什么值」而不是 SQL 排版。 */
    private Map<String, Object> capturedSets() {
        LambdaUpdateWrapper<InvitationEntity> wrapper = capturedUpdate();
        return assignments(wrapper.getSqlSet(), wrapper.getParamNameValuePairs());
    }

    private static Map<String, Object> assignments(String clause, Map<String, Object> params) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (Matcher matcher = ASSIGNMENT.matcher(clause == null ? "" : clause); matcher.find(); ) {
            result.put(matcher.group(1), params.get(matcher.group(2)));
        }
        return result;
    }
}
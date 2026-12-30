package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.identity.dto.UserUpdateRequest;
import com.nexusiam.identity.entity.UserEntity;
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

import java.util.LinkedHashMap;
import java.util.Map;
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
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;

/**
 * 本人自助维护头像与联系方式（纯 Mockito，无 Spring 上下文/DB/Redis）。
 *
 * <p>这组方法与 {@code UserServiceNullableColumnClearTest} 覆盖的管理员编辑路径受同一约束：
 * 全局 {@code update-strategy: not_null} 使 {@code updateById} 跳过实体上为 null 的字段，
 * 因此解绑邮箱这类需要写 NULL 的操作只能另走显式 SET 的 {@code update(null, wrapper)}。
 * 断言读取该 wrapper 实际插值出的 SET 子句。</p>
 *
 * <p>另一条固定的语义是 {@code email_verified} / {@code mobile_verified}：
 * 绑定必须置 1（调用方已校验验证码），解绑必须归 0，管理员更换地址同样必须归 0，
 * 否则个人设置会将未经验证的地址显示为已验证。</p>
 */
class UserServiceSelfContactTest {

    private static final Long TENANT = 7L;
    private static final Long USER_ID = 31L;
    private static final String STORED_EMAIL = "zhangsan@example.com";
    private static final String STORED_MOBILE = "13800000000";
    private static final String STORED_COUNTRY_CODE = "+852";

    /** SET 与 WHERE 子句里赋值项的形态：{@code email=#{ew.paramNameValuePairs.MPGENVAL3}}。 */
    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*(?:=|<>)\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private UserMapper userMapper;
    private AuditService auditService;
    private UserService service;

    /** LambdaUpdateWrapper 的 set()/eq() 会即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
    }

    @BeforeEach
    void setUp() {
        userMapper = mock(UserMapper.class);
        auditService = mock(AuditService.class);
        service = new UserService(userMapper, mock(UserOrgMapper.class), mock(OrgMapper.class),
                mock(GroupMemberMapper.class), mock(OrgService.class), mock(UserAttributeService.class),
                mock(PasswordService.class), mock(PasswordPolicyService.class), mock(TenantService.class),
                auditService, mock(IdentityEventPublisher.class),
                new TransactionTemplate(mock(PlatformTransactionManager.class)),
                mock(SubjectRoleService.class), new AuthzCacheInvalidator(mock(AuthzCache.class)));
        when(userMapper.selectOne(any())).thenReturn(stored(STORED_COUNTRY_CODE));
        when(userMapper.selectCount(any())).thenReturn(0L);
    }

    // ============================== 邮箱绑定 ==============================

    @Test
    @DisplayName("绑定邮箱写入 email_verified=1，并且只碰邮箱那几列、WHERE 带齐 id 与 tenant_id")
    void bindEmailMarksTheAddressVerifiedAndStaysInScope() {
        service.bindEmail(TENANT, USER_ID, "  new@example.com  ");

        Map<String, Object> sets = capturedSets();
        assertEquals("new@example.com", sets.get("email"), "地址要先去掉首尾空白再落库");
        assertEquals(1, sets.get("email_verified"),
                "调用方已校验该地址可收信，不置 1 时个人设置将持续显示「未验证」");
        assertNotNull(sets.get("updated_at"),
                "update(null, wrapper) 不提供实体，自动填充不触发，该列必须显式写入");
        assertFalse(sets.containsKey("mobile"), "绑定邮箱不得同时修改手机号");
        assertFalse(sets.containsKey("avatar"), "绑定邮箱不得同时修改头像");

        LambdaUpdateWrapper<UserEntity> wrapper = capturedWrapper();
        Map<String, Object> where = assignments(wrapper.getSqlSegment(), wrapper.getParamNameValuePairs());
        assertEquals(USER_ID, where.get("id"));
        assertEquals(TENANT, where.get("tenant_id"), "本工程没有租户拦截器，这一条必须手写");
        assertEquals("user.contact_bound", capturedAudit().getEventType());
    }

    @Test
    @DisplayName("同租户内已被别人占用的邮箱必须被拒，且一条 UPDATE 都不许发出")
    void bindEmailRejectsAnAddressAlreadyTakenInTheSameTenant() {
        when(userMapper.selectCount(any())).thenReturn(1L);

        BizException ex = assertThrows(BizException.class,
                () -> service.bindEmail(TENANT, USER_ID, "taken@example.com"));

        assertEquals(ErrorCode.USER_EXISTS.getCode(), ex.getCode());
        verify(userMapper, never()).update(any(), any());
        verify(userMapper, never()).updateById(any(UserEntity.class));
    }

    @Test
    @DisplayName("唯一性校验必须排除本人，否则重新绑定当前邮箱会被自身记录阻止")
    void uniquenessCheckExcludesTheCaller() {
        service.bindEmail(TENANT, USER_ID, STORED_EMAIL);

        ArgumentCaptor<Wrapper<UserEntity>> captor = wrapperCaptor();
        verify(userMapper).selectCount(captor.capture());
        @SuppressWarnings("unchecked")
        LambdaQueryWrapper<UserEntity> query = (LambdaQueryWrapper<UserEntity>) captor.getValue();
        Map<String, Object> where = assignments(query.getSqlSegment(), query.getParamNameValuePairs());
        assertEquals(USER_ID, where.get("id"), "缺少 id <> ? 这一项，换绑回原地址会报「已被占用」");
        assertEquals(TENANT, where.get("tenant_id"), "占用判断必须限定在本租户内");
    }

    @Test
    @DisplayName("超过列宽的邮箱在落库前就被拒——让 MySQL 去截断等于存进一个永远收不到信的地址")
    void bindEmailRejectsAnOverlongAddressBeforeTouchingTheDatabase() {
        String tooLong = "a".repeat(UserService.EMAIL_MAX_LENGTH + 1) + "@example.com";

        BizException ex = assertThrows(BizException.class,
                () -> service.bindEmail(TENANT, USER_ID, tooLong));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains(String.valueOf(UserService.EMAIL_MAX_LENGTH)),
                "报错要把上限说出来，实际是: " + ex.getMessage());
        verify(userMapper, never()).update(any(), any());
    }

    @Test
    @DisplayName("解绑邮箱写的是 NULL 而不是空串，并且 email_verified 跟着归零")
    void unbindEmailWritesNullNotTheEmptyString() {
        service.unbindEmail(TENANT, USER_ID);

        Map<String, Object> sets = capturedSets();
        assertTrue(sets.containsKey("email"),
                "全局 not_null 策略下实体上为 null 的字段根本进不了 SET 子句，解绑必须显式发这一条");
        assertNull(sets.get("email"),
                "必须是 NULL 而不是空串：「忘记密码」按邮箱查人，空串会把所有解绑了邮箱的账号撞在同一个键上");
        assertEquals(0, sets.get("email_verified"),
                "不跟着归零，下一次绑定前这一列还留着上一次的「已验证」");
        assertEquals("user.contact_unbound", capturedAudit().getEventType());
    }

    @Test
    @DisplayName("用户不属于本租户时直接拒绝，一条 UPDATE 都不许发出")
    void selfServiceWritesAreRejectedForAUserOutsideTheTenant() {
        when(userMapper.selectOne(any())).thenReturn(null);

        BizException ex = assertThrows(BizException.class,
                () -> service.bindEmail(TENANT, USER_ID, "new@example.com"));

        assertEquals(ErrorCode.USER_NOT_FOUND.getCode(), ex.getCode());
        verify(userMapper, never()).update(any(), any());
    }

    // ============================== 手机号绑定 ==============================

    @Test
    @DisplayName("区号留空时沿用账号上已有的值，绝不写 NULL")
    void bindMobileKeepsTheStoredCountryCodeWhenTheCallerOmitsIt() {
        service.bindMobile(TENANT, USER_ID, "   ", "13900000000");

        Map<String, Object> sets = capturedSets();
        assertEquals(STORED_COUNTRY_CODE, sets.get("mobile_country_code"),
                "mobile_country_code 在 DDL 上是 NOT NULL DEFAULT '+86'，写 NULL 直接报错");
        assertEquals("13900000000", sets.get("mobile"));
        assertEquals(1, sets.get("mobile_verified"));
    }

    @Test
    @DisplayName("账号上也没有区号时回落到 +86")
    void bindMobileFallsBackToTheDefaultCountryCode() {
        when(userMapper.selectOne(any())).thenReturn(stored(null));

        service.bindMobile(TENANT, USER_ID, null, "13900000000");

        assertEquals("+86", capturedSets().get("mobile_country_code"));
    }

    @Test
    @DisplayName("解绑手机号写 NULL，但不动 NOT NULL 的区号列")
    void unbindMobileWritesNullAndLeavesTheNotNullCountryCodeAlone() {
        service.unbindMobile(TENANT, USER_ID);

        Map<String, Object> sets = capturedSets();
        assertTrue(sets.containsKey("mobile"));
        assertNull(sets.get("mobile"));
        assertEquals(0, sets.get("mobile_verified"));
        assertFalse(sets.containsKey("mobile_country_code"),
                "区号列 DDL 上是 NOT NULL，解绑时保持原值");
    }

    // ============================== 头像 ==============================

    @Test
    @DisplayName("头像地址为空时必须拒绝，而不是静默把 avatar 写成 NULL")
    void updateAvatarRejectsAnEmptyUrlInsteadOfSilentlyClearingIt() {
        BizException ex = assertThrows(BizException.class,
                () -> service.updateAvatar(TENANT, USER_ID, "   "));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("移除头像"),
                "报错要把「移除请走清除接口」说出来，实际是: " + ex.getMessage());
        verify(userMapper, never()).update(any(), any());
    }

    @Test
    @DisplayName("写入头像存的就是传进来的那串地址，并且只碰 avatar 一列")
    void updateAvatarWritesOnlyTheAvatarColumn() {
        String url = "/api/v1/assets/raw/tenant-7/avatar/2026/09/a1b2c3.png";

        service.updateAvatar(TENANT, USER_ID, url);

        Map<String, Object> sets = capturedSets();
        assertEquals(Set.of("avatar", "updated_at"), sets.keySet(),
                "本人自助更新只碰自己那一列，多写一列就是多一个能被这条路径改掉的字段");
        assertEquals(url, sets.get("avatar"));
        assertEquals("user.avatar_updated", capturedAudit().getEventType());
    }

    @Test
    @DisplayName("超过 avatar 列宽（512）的地址在落库前就被拒")
    void updateAvatarRejectsAUrlLongerThanTheColumn() {
        String tooLong = "/api/v1/assets/raw/" + "x".repeat(UserService.AVATAR_MAX_LENGTH);

        BizException ex = assertThrows(BizException.class,
                () -> service.updateAvatar(TENANT, USER_ID, tooLong));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains(String.valueOf(UserService.AVATAR_MAX_LENGTH)),
                "报错要把上限说出来，实际是: " + ex.getMessage());
        verify(userMapper, never()).update(any(), any());
    }

    @Test
    @DisplayName("移除头像走的是能写 NULL 的那条路径")
    void clearAvatarUsesTheNullableClearPath() {
        service.clearAvatar(TENANT, USER_ID);

        Map<String, Object> sets = capturedSets();
        assertTrue(sets.containsKey("avatar"), "avatar 必须实际发出 SET，缺失表示退回实体更新");
        assertNull(sets.get("avatar"));
        assertEquals("user.avatar_cleared", capturedAudit().getEventType());
    }

    // ============================== 语句形态 ==============================

    @Test
    @DisplayName("五个自助 builder 各自只碰自己那几列，且都写 updated_at / updated_by")
    void everySelfServiceStatementTouchesOnlyItsOwnColumns() {
        Map<LambdaUpdateWrapper<UserEntity>, Set<String>> expected = new LinkedHashMap<>();
        expected.put(service.avatarWrapper(TENANT, USER_ID, "/a.png", "admin"),
                Set.of("avatar", "updated_at", "updated_by"));
        expected.put(service.bindEmailWrapper(TENANT, USER_ID, "a@b.c", "admin"),
                Set.of("email", "email_verified", "updated_at", "updated_by"));
        expected.put(service.bindMobileWrapper(TENANT, USER_ID, "+86", "139", "admin"),
                Set.of("mobile_country_code", "mobile", "mobile_verified", "updated_at", "updated_by"));
        expected.put(service.unbindEmailWrapper(TENANT, USER_ID, "admin"),
                Set.of("email", "email_verified", "updated_at", "updated_by"));
        expected.put(service.unbindMobileWrapper(TENANT, USER_ID, "admin"),
                Set.of("mobile", "mobile_verified", "updated_at", "updated_by"));

        expected.forEach((wrapper, columns) -> assertEquals(columns, setsOf(wrapper).keySet(),
                "SET 子句的列集合变了: " + setsOf(wrapper).keySet()));

        assertFalse(setsOf(service.avatarWrapper(TENANT, USER_ID, "/a.png", null)).containsKey("updated_by"),
                "取不到操作人时不得写 updated_by：无条件写 null 会清除该列");
    }

    @Test
    @DisplayName("审计明细里只记渠道，绝不记地址本身")
    void contactAuditRecordsTheChannelButNeverTheAddress() {
        service.bindEmail(TENANT, USER_ID, "new@example.com");

        AuditEvent event = capturedAudit();
        assertEquals(Map.of("channel", "EMAIL"), event.getDetail(),
                "地址已经在 nxi_user 里、对有 user:read 的人本来就可见；"
                        + "往哈希链里再抄一份只是多出一处没有掩码的 PII 副本");
        assertFalse(String.valueOf(event.getDetail()).contains("new@example.com"));
    }

    // ============================== 管理员改地址时的 verified 归零 ==============================

    @Test
    @DisplayName("管理员改了邮箱就必须把 email_verified 归零，没改的手机号不动")
    void adminEditThatChangesTheEmailZeroesTheVerifiedFlag() {
        UserUpdateRequest request = new UserUpdateRequest();
        request.setEmail("someone-else@example.com");
        request.setMobile(STORED_MOBILE);
        request.setMobileCountryCode(STORED_COUNTRY_CODE);

        service.update(TENANT, USER_ID, request);

        UserEntity written = capturedEntity();
        assertEquals(Integer.valueOf(0), written.getEmailVerified(),
                "更换地址后仍保留前一用户的已验证标记，个人设置会将未经验证的地址显示为已验证");
        assertNull(written.getMobileVerified(),
                "手机号未更换时不得清除其已验证标记；null 在 not_null 策略下表示该列不进 SET");
    }

    @Test
    @DisplayName("CSV 导入表头里没有 email 列时，verified 标记必须原样保留")
    void importRowWithoutAnEmailColumnLeavesTheVerifiedFlagsAlone() {
        UserUpdateRequest request = new UserUpdateRequest();
        request.setNickname("新昵称");

        service.update(TENANT, USER_ID, request, Set.of("nickname"));

        UserEntity written = capturedEntity();
        assertNull(written.getEmailVerified(),
                "导入只提交表头中出现过的列，未提供不等于清空，更不等于更换地址；"
                        + "将其视为更换地址时，不带 email 列的表格会清空全租户的已验证标记");
        assertNull(written.getMobileVerified());
        assertEquals("新昵称", written.getNickname(), "正常写入路径未被该判断破坏");
        verify(userMapper, never()).update(any(), any());
    }

    // ============================== 桩与断言辅助 ==============================

    private static UserEntity stored(String countryCode) {
        UserEntity user = new UserEntity();
        user.setId(USER_ID);
        user.setTenantId(TENANT);
        user.setUsername("zhangsan");
        user.setEmail(STORED_EMAIL);
        user.setEmailVerified(1);
        user.setMobile(STORED_MOBILE);
        user.setMobileVerified(1);
        user.setMobileCountryCode(countryCode);
        user.setAvatar("/api/v1/assets/raw/tenant-7/avatar/old.png");
        user.setStatus("ACTIVE");
        user.setUserType("EMPLOYEE");
        return user;
    }

    private Map<String, Object> capturedSets() {
        return setsOf(capturedWrapper());
    }

    private LambdaUpdateWrapper<UserEntity> capturedWrapper() {
        ArgumentCaptor<Wrapper<UserEntity>> captor = wrapperCaptor();
        verify(userMapper).update(isNull(), captor.capture());
        Wrapper<UserEntity> wrapper = captor.getValue();
        assertTrue(wrapper instanceof LambdaUpdateWrapper,
                "写 NULL 必须走显式 SET 的 LambdaUpdateWrapper：实体更新在 not_null 策略下做不到");
        @SuppressWarnings("unchecked")
        LambdaUpdateWrapper<UserEntity> update = (LambdaUpdateWrapper<UserEntity>) wrapper;
        return update;
    }

    private static ArgumentCaptor<Wrapper<UserEntity>> wrapperCaptor() {
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Wrapper<UserEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        return captor;
    }

    private UserEntity capturedEntity() {
        ArgumentCaptor<UserEntity> captor = ArgumentCaptor.forClass(UserEntity.class);
        verify(userMapper).updateById(captor.capture());
        return captor.getValue();
    }

    private AuditEvent capturedAudit() {
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        return captor.getValue();
    }

    private static Map<String, Object> setsOf(LambdaUpdateWrapper<UserEntity> wrapper) {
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

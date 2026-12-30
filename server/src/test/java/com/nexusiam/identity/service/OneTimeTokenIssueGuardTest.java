package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.entity.OneTimeTokenEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.OneTimeTokenMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.support.UserStatusFlow;
import com.nexusiam.session.impl.RedisLockSupport;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 一次性令牌签发侧的两条边界：谁能取得该凭据，以及旧凭据何时失效。
 *
 * <p>签发接口将<b>明文</b>随响应返回调用方，因此可签发即等同于可取得。缺少目标校验时，
 * 与平台管理员同租户的 {@code TENANT_ADMIN} 仅凭 {@code user:reset-password} 一个权限点，
 * 即可为平台管理员签发 {@code PASSWORD_RESET}，再通过匿名的
 * {@code /api/v1/one-time-tokens/password-reset} 完成全平台接管；{@code MAGIC_LINK} /
 * {@code STEP_UP} 本身即登录凭据，为他人签发等同于以他人身份登录。</p>
 *
 * <p>另一条边界同样固定：匿名自助流程（忘记密码、魔法链接、验证码登录、注册核验）不得被守卫中断。
 * 这些链路没有主体，userId 由服务端按登录标识查出，令牌只投递到账号自身登记的邮箱或手机，
 * 调用方无法取得明文；在签发处抛错会使平台管理员无法自助找回口令，并使
 * 「该账号是平台管理员」成为匿名可探测的信号。</p>
 *
 * <p>断言读取包装器的 SET / WHERE 子句（还原为「列名 → 实参」）而非 SQL 文本：
 * 断言对象是各列的写入值与筛选条件，SQL 排版不应影响结果。</p>
 */
class OneTimeTokenIssueGuardTest {

    private static final Long TENANT = 7L;
    private static final Long CALLER_ID = 1L;
    private static final Long PLATFORM_ADMIN_ID = 99L;
    private static final Long ORDINARY_ID = 31L;
    private static final String EMAIL = "zhangsan@example.com";

    /** SET 与 WHERE 子句里赋值项的形态：{@code user_id=#{ew.paramNameValuePairs.MPGENVAL3}}。 */
    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private OneTimeTokenMapper tokenMapper;
    private UserMapper userMapper;
    private OneTimeTokenService service;

    /** Lambda 包装器会即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, OneTimeTokenEntity.class);
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
    }

    @BeforeEach
    void setUp() {
        tokenMapper = mock(OneTimeTokenMapper.class);
        userMapper = mock(UserMapper.class);
        service = new OneTimeTokenService(tokenMapper, userMapper, mock(AuditService.class),
                mock(RedisLockSupport.class));
    }

    @AfterEach
    void clearContexts() {
        // surefire 复用同一个 JVM 与同一条线程：漏清会让后面的用例莫名其妙地变成管理员
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    // ============================== 目标归属与平台管理员守卫 ==============================

    @Nested
    @DisplayName("签发目标必须落在签发租户内，且调用方有权操作它")
    class TargetValidation {

        @Test
        @DisplayName("目标不在本租户：拒绝，且一枚令牌都不落库")
        void crossTenantTargetIsRejected() {
            loginAs(TENANT, true, false);
            when(userMapper.selectOne(any())).thenReturn(null);

            BizException e = assertThrows(BizException.class,
                    () -> issue(OneTimeTokenService.TYPE_PASSWORD_RESET, ORDINARY_ID));

            assertEquals(ErrorCode.USER_NOT_FOUND, e.getErrorCode());
            verify(tokenMapper, never()).insert(any(OneTimeTokenEntity.class));
        }

        @Test
        @DisplayName("查目标那一条 SELECT 必须手写 tenant_id：本工程没有租户拦截器")
        void targetLookupIsTenantScoped() {
            loginAs(TENANT, true, false);
            when(userMapper.selectOne(any())).thenReturn(ordinaryUser());

            issue(OneTimeTokenService.TYPE_PASSWORD_RESET, ORDINARY_ID);

            Map<String, Object> where = lookupConditions();
            assertEquals(ORDINARY_ID, where.get("id"));
            assertEquals(TENANT, where.get("tenant_id"));
        }

        @Test
        @DisplayName("租户管理员给同租户的平台管理员签重置令牌：拒绝，明文一个字都没发出去")
        void tenantAdminMayNotIssueForAPlatformAdmin() {
            loginAs(TENANT, true, false);
            when(userMapper.selectOne(any())).thenReturn(platformAdmin());

            BizException e = assertThrows(BizException.class,
                    () -> issue(OneTimeTokenService.TYPE_PASSWORD_RESET, PLATFORM_ADMIN_ID));

            assertEquals(ErrorCode.FORBIDDEN, e.getErrorCode());
            verify(tokenMapper, never()).insert(any(OneTimeTokenEntity.class));
        }

        @Test
        @DisplayName("平台管理员本人给平台管理员签：放行")
        void platformAdminMayIssueForAPlatformAdmin() {
            loginAs(TENANT, true, true);
            when(userMapper.selectOne(any())).thenReturn(platformAdmin());

            assertDoesNotThrow(() -> issue(OneTimeTokenService.TYPE_PASSWORD_RESET, PLATFORM_ADMIN_ID));
            verify(tokenMapper).insert(any(OneTimeTokenEntity.class));
        }

        @Test
        @DisplayName("普通用户仍可签：守卫不得把整条重置路径变成只读")
        void ordinaryTargetIsStillIssuable() {
            loginAs(TENANT, true, false);
            when(userMapper.selectOne(any())).thenReturn(ordinaryUser());

            OneTimeTokenService.IssuedToken issued =
                    issue(OneTimeTokenService.TYPE_PASSWORD_RESET, ORDINARY_ID);

            assertFalse(issued.getToken().isBlank(), "放行时必须将明文返回调用方");
            verify(tokenMapper).insert(any(OneTimeTokenEntity.class));
        }

        @Test
        @DisplayName("is_platform_admin 为 null 的历史账号不属于防护对象")
        void nullFlagIsNotGuarded() {
            loginAs(TENANT, true, false);
            UserEntity legacy = ordinaryUser();
            legacy.setIsPlatformAdmin(null);
            when(userMapper.selectOne(any())).thenReturn(legacy);

            assertDoesNotThrow(() -> issue(OneTimeTokenService.TYPE_PASSWORD_RESET, ORDINARY_ID));
        }
    }

    // ============================== 登录凭据只能本人 ==============================

    @Nested
    @DisplayName("MAGIC_LINK / STEP_UP / LOGIN_OTP 只能为调用者本人签发")
    class SelfOnlyTypes {

        @Test
        @DisplayName("管理员为他人签发魔法链接：拒绝，该令牌是可直接登录的凭据")
        void magicLinkForAnotherUserIsRejected() {
            loginAs(TENANT, true, false);
            when(userMapper.selectOne(any())).thenReturn(ordinaryUser());

            BizException e = assertThrows(BizException.class,
                    () -> issue(OneTimeTokenService.TYPE_MAGIC_LINK, ORDINARY_ID));

            assertEquals(ErrorCode.FORBIDDEN, e.getErrorCode());
            verify(tokenMapper, never()).insert(any(OneTimeTokenEntity.class));
        }

        @Test
        @DisplayName("替别人签升级认证令牌与验证码登录凭据：同样拒绝")
        void stepUpAndLoginOtpForAnotherUserAreRejected() {
            loginAs(TENANT, true, false);
            when(userMapper.selectOne(any())).thenReturn(ordinaryUser());

            assertEquals(ErrorCode.FORBIDDEN, assertThrows(BizException.class,
                    () -> issue(OneTimeTokenService.TYPE_STEP_UP, ORDINARY_ID)).getErrorCode());
            assertEquals(ErrorCode.FORBIDDEN, assertThrows(BizException.class,
                    () -> issue(OneTimeTokenService.TYPE_LOGIN_OTP, ORDINARY_ID)).getErrorCode());
            verify(tokenMapper, never()).insert(any(OneTimeTokenEntity.class));
        }

        @Test
        @DisplayName("为本人签发魔法链接：放行，自助「用魔法链接登录」走该路径")
        void magicLinkForSelfIsAllowed() {
            loginAs(TENANT, true, false);
            UserEntity self = ordinaryUser();
            self.setId(CALLER_ID);
            when(userMapper.selectOne(any())).thenReturn(self);

            assertDoesNotThrow(() -> issue(OneTimeTokenService.TYPE_MAGIC_LINK, CALLER_ID));
            verify(tokenMapper).insert(any(OneTimeTokenEntity.class));
        }

        @Test
        @DisplayName("平台管理员同样不得为他人签发登录凭据：权限级别不构成以他人身份登录的依据")
        void platformAdminMayNotMintSomeoneElsesLoginCredential() {
            loginAs(TENANT, true, true);
            when(userMapper.selectOne(any())).thenReturn(ordinaryUser());

            assertEquals(ErrorCode.FORBIDDEN, assertThrows(BizException.class,
                    () -> issue(OneTimeTokenService.TYPE_MAGIC_LINK, ORDINARY_ID)).getErrorCode());
        }

        @Test
        @DisplayName("重置令牌不是登录凭据：管理员替普通用户签仍然放行")
        void passwordResetForAnotherOrdinaryUserIsAllowed() {
            loginAs(TENANT, true, false);
            when(userMapper.selectOne(any())).thenReturn(ordinaryUser());

            assertDoesNotThrow(() -> issue(OneTimeTokenService.TYPE_PASSWORD_RESET, ORDINARY_ID));
        }
    }

    // ============================== 匿名自助流程 ==============================

    @Nested
    @DisplayName("没有主体的匿名自助流程不被守卫打断")
    class AnonymousSelfService {

        @Test
        @DisplayName("匿名忘记密码给平台管理员签令牌：放行，否则首登强制改密与找回密码全断，且响应差异本身就是账号探测口")
        void anonymousResetForPlatformAdminIsIssued() {
            SecurityContextHolder.clearContext();
            when(userMapper.selectOne(any())).thenReturn(platformAdmin());

            assertDoesNotThrow(() -> issue(OneTimeTokenService.TYPE_PASSWORD_RESET, PLATFORM_ADMIN_ID));
            verify(tokenMapper).insert(any(OneTimeTokenEntity.class));
        }

        @Test
        @DisplayName("匿名魔法链接同样放行：userId 由服务端按登录标识查出，明文只投递到账号自身的邮箱")
        void anonymousMagicLinkIsIssued() {
            SecurityContextHolder.clearContext();
            when(userMapper.selectOne(any())).thenReturn(ordinaryUser());

            assertDoesNotThrow(() -> issue(OneTimeTokenService.TYPE_MAGIC_LINK, ORDINARY_ID));
        }

        @Test
        @DisplayName("注册核验码 userId 为空：账号还不存在，不该去查用户表")
        void registrationVerifySkipsUserLookup() {
            OneTimeTokenService.IssuedToken issued = service.issue(TENANT,
                    OneTimeTokenService.TYPE_EMAIL_VERIFY, null, EMAIL, "EMAIL", null, null, null);

            assertFalse(issued.getToken().isBlank());
            verify(userMapper, never()).selectOne(any());
            verify(tokenMapper).insert(any(OneTimeTokenEntity.class));
        }
    }

    // ============================== 旧令牌作废 ==============================

    @Nested
    @DisplayName("签发即作废同主体同类型的未用旧令牌")
    class SupersedePrevious {

        @Test
        @DisplayName("重置令牌：旧令牌被顶满 used_count，核销的条件更新与前置校验都会拒")
        void passwordResetSupersedesPreviousUnusedTokens() {
            loginAs(TENANT, true, false);
            when(userMapper.selectOne(any())).thenReturn(ordinaryUser());

            issue(OneTimeTokenService.TYPE_PASSWORD_RESET, ORDINARY_ID);

            LambdaUpdateWrapper<OneTimeTokenEntity> wrapper = supersedeWrapper();
            assertTrue(wrapper.getSqlSet().contains("used_count = max_uses"),
                    "必须顶满次数而不是删行：审计里还要留着签发记录，实际 SET=" + wrapper.getSqlSet());
            assertTrue(wrapper.getSqlSet().contains("consumed_at = NOW()"));
            Map<String, Object> where = assignments(wrapper.getSqlSegment(), wrapper.getParamNameValuePairs());
            assertEquals(TENANT, where.get("tenant_id"));
            assertEquals(OneTimeTokenService.TYPE_PASSWORD_RESET, where.get("token_type"));
            assertEquals(ORDINARY_ID, where.get("user_id"));
            assertTrue(wrapper.getSqlSegment().contains("consumed_at IS NULL"),
                    "已经用掉的令牌不该再被这条 UPDATE 碰");
        }

        @Test
        @DisplayName("魔法链接与验证码登录同样作废旧凭据：未作废的旧码在有效期内持续可用")
        void loginCredentialsSupersedeToo() {
            loginAs(TENANT, true, false);
            UserEntity self = ordinaryUser();
            self.setId(CALLER_ID);
            when(userMapper.selectOne(any())).thenReturn(self);

            issue(OneTimeTokenService.TYPE_MAGIC_LINK, CALLER_ID);
            issue(OneTimeTokenService.TYPE_LOGIN_OTP, CALLER_ID);

            verify(tokenMapper, times(2)).update(isNull(), any());
        }

        @Test
        @DisplayName("注册核验码没有 userId：按投递目标圈定，并显式限定 user_id IS NULL")
        void verifyCodeWithoutUserIsScopedByTarget() {
            service.issue(TENANT, OneTimeTokenService.TYPE_EMAIL_VERIFY, null, EMAIL, "EMAIL", null, null, null);

            LambdaUpdateWrapper<OneTimeTokenEntity> wrapper = supersedeWrapper();
            Map<String, Object> where = assignments(wrapper.getSqlSegment(), wrapper.getParamNameValuePairs());
            assertEquals(EMAIL, where.get("target"));
            assertTrue(wrapper.getSqlSegment().contains("user_id IS NULL"),
                    "不限定这一条，会把所有已绑定用户的核验码一起作废");
        }

        @Test
        @DisplayName("邀请 / 设备审批 / 升级认证不作废：这三类本来就该同时存在多枚未用令牌")
        void multiTokenTypesAreNotSuperseded() {
            loginAs(TENANT, true, false);
            when(userMapper.selectOne(any())).thenReturn(ordinaryUser());
            UserEntity self = ordinaryUser();
            self.setId(CALLER_ID);

            issue(OneTimeTokenService.TYPE_ADMIN_INVITE, ORDINARY_ID);
            issue(OneTimeTokenService.TYPE_DEVICE_APPROVAL, ORDINARY_ID);
            when(userMapper.selectOne(any())).thenReturn(self);
            issue(OneTimeTokenService.TYPE_STEP_UP, CALLER_ID);

            verify(tokenMapper, never()).update(isNull(), any());
            verify(tokenMapper, times(3)).insert(any(OneTimeTokenEntity.class));
        }

        @Test
        @DisplayName("主体完全未知（userId 与 target 都为空）：不发这条 UPDATE，否则等于全表作废")
        void unknownSubjectIssuesNoSupersedeStatement() {
            service.issue(TENANT, OneTimeTokenService.TYPE_EMAIL_VERIFY, null, null, "EMAIL", null, null, null);

            verify(tokenMapper, never()).update(isNull(), any());
            verify(tokenMapper).insert(any(OneTimeTokenEntity.class));
        }
    }

    // ============================== 夹具与断言辅助 ==============================

    private OneTimeTokenService.IssuedToken issue(String type, Long userId) {
        return service.issue(TENANT, type, userId, null, null, null, null, null);
    }

    private static UserEntity platformAdmin() {
        UserEntity user = ordinaryUser();
        user.setId(PLATFORM_ADMIN_ID);
        user.setUsername("admin");
        user.setIsPlatformAdmin(1);
        return user;
    }

    private static UserEntity ordinaryUser() {
        UserEntity user = new UserEntity();
        user.setId(ORDINARY_ID);
        user.setTenantId(TENANT);
        user.setUsername("zhangsan");
        user.setStatus(UserStatusFlow.ACTIVE);
        user.setIsPlatformAdmin(0);
        return user;
    }

    private static void loginAs(Long tenantId, boolean tenantAdmin, boolean platformAdmin) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(CALLER_ID)
                .tenantId(tenantId)
                .username(platformAdmin ? "ops" : "tenant-admin")
                .principalType(UserPrincipal.TYPE_USER)
                .status(UserStatusFlow.ACTIVE)
                .tenantAdmin(tenantAdmin)
                .platformAdmin(platformAdmin)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, List.of()));
    }

    /** 查目标用户那一条 SELECT 的 WHERE，还原成「列名 → 实参」。 */
    private Map<String, Object> lookupConditions() {
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Wrapper<UserEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(userMapper).selectOne(captor.capture());
        Wrapper<UserEntity> captured = captor.getValue();
        assertTrue(captured instanceof LambdaQueryWrapper, "目标查询必须是带租户谓词的 LambdaQueryWrapper");
        LambdaQueryWrapper<UserEntity> wrapper = (LambdaQueryWrapper<UserEntity>) captured;
        return assignments(wrapper.getSqlSegment(), wrapper.getParamNameValuePairs());
    }

    private LambdaUpdateWrapper<OneTimeTokenEntity> supersedeWrapper() {
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Wrapper<OneTimeTokenEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(tokenMapper).update(isNull(), captor.capture());
        Wrapper<OneTimeTokenEntity> wrapper = captor.getValue();
        assertTrue(wrapper instanceof LambdaUpdateWrapper,
                "作废旧令牌必须走显式 SET 的包装器：实体更新在 not_null 策略下写不出 NULL");
        @SuppressWarnings("unchecked")
        LambdaUpdateWrapper<OneTimeTokenEntity> update = (LambdaUpdateWrapper<OneTimeTokenEntity>) wrapper;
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
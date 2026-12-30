package com.nexusiam.identity.task;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.identity.entity.PasswordPolicyEntity;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.service.PasswordPolicyService;
import com.nexusiam.identity.support.UserStatusFlow;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.session.impl.RedisLockSupport;
import com.nexusiam.template.TemplateSeedData;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 口令到期前提醒的窗口判读、跨轮幂等与模板落地（{@link PasswordExpiryWarnTask}，纯 Mockito，无 Spring/DB/网络）。
 *
 * <p>固定的核心与 {@code TenantExpiryTaskTest} 同源：窗口内只发一条、窗口外不发、同一到期周期重复执行不再发、
 * warn_before_days=0 静默；去重依赖 Redis SETNX，键含到期时刻，改密后周期变化即换键。本类用进程内 Set
 * 模拟 SETNX 的首次 true、再次 false，因此「第二轮不重发」由实际执行两轮得出，而非将标记直接 stub 为 false。</p>
 */
class PasswordExpiryWarnTaskTest {

    private static final long TENANT_ID = 0L;
    private static final long USER_ID = 101L;

    private TenantMapper tenantMapper;
    private UserMapper userMapper;
    private PasswordPolicyService policyService;
    private RedisLockSupport lockSupport;
    private ValueOperations<String, String> ops;
    private NotificationPort notificationPort;
    private PasswordExpiryWarnTask task;
    private Set<String> marks;

    /** LambdaQueryWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
        TableInfoHelper.initTableInfo(assistant, TenantEntity.class);
    }

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        tenantMapper = mock(TenantMapper.class);
        userMapper = mock(UserMapper.class);
        policyService = mock(PasswordPolicyService.class);
        lockSupport = mock(RedisLockSupport.class);
        notificationPort = mock(NotificationPort.class);

        // 取得锁才执行：实际执行 Runnable，否则每条用例断言的都是空方法
        when(lockSupport.runWithLock(anyString(), any(Duration.class), any(Runnable.class)))
                .thenAnswer(invocation -> {
                    invocation.getArgument(2, Runnable.class).run();
                    return true;
                });

        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        ops = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(ops);
        // 进程内 Set 模拟 SETNX：首次写入 true，键已存在 false——跨轮幂等由此真实复现
        marks = new HashSet<>();
        when(ops.setIfAbsent(anyString(), anyString(), any(Duration.class)))
                .thenAnswer(invocation -> marks.add(invocation.getArgument(0, String.class)));

        task = new PasswordExpiryWarnTask(tenantMapper, userMapper, policyService, lockSupport, redis,
                Optional.of(notificationPort));

        // 默认只扫平台租户(0)：tenantMapper 返回空，tenantIds() 仍会显式补上 0
        when(tenantMapper.selectList(any())).thenReturn(List.of());
        when(policyService.getEffectivePolicy(TENANT_ID)).thenReturn(policy(7, 90));
        when(userMapper.selectList(any())).thenReturn(List.of());
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("窗口内（剩余 3 天 ≤ 7）：恰好发一条站内信，模板、收件人与租户均正确")
    void userInsideWarnWindowGetsExactlyOneNotification() {
        givenUsers(user(USER_ID, LocalDateTime.now().plusDays(3)));

        task.warnExpiringPasswords();

        ArgumentCaptor<NotificationPort.SendRequest> captor =
                ArgumentCaptor.forClass(NotificationPort.SendRequest.class);
        verify(notificationPort, times(1)).send(captor.capture());
        NotificationPort.SendRequest request = captor.getValue();
        assertEquals("INBOX", request.getChannel());
        assertEquals(TemplateSeedData.builtinCode("INBOX", "NOTIFY"), request.getTemplateCode());
        assertEquals("NOTIFY", request.getScene());
        assertEquals(USER_ID, request.getRecipientUserId());
        assertEquals(TENANT_ID, request.getTenantId());
        assertTrue(request.isRecordInbox(), "不写站内信，用户在控制台里根本看不到这条提醒");
        assertNotNull(request.getVariables().get("title"));
        assertNotNull(request.getVariables().get("body"));
    }

    @Test
    @DisplayName("窗口外（剩余 10 天 > 7）：查询上界早于其到期时刻，一条也不发")
    void userOutsideWarnWindowGetsNone() {
        LocalDateTime expiry = LocalDateTime.now().plusDays(10);
        givenUsers(); // 窗口上界把该用户挡在 SQL 之外，库里查不到

        task.warnExpiringPasswords();

        verify(notificationPort, never()).send(any());
        LocalDateTime upperBound = maxDateTime(capturedUserQuery());
        assertTrue(upperBound.isBefore(expiry),
                "查询上界应早于窗口外用户的到期时刻，否则他会被扫进来：" + upperBound + " vs " + expiry);
    }

    @Test
    @DisplayName("同一到期周期跑两轮：第二轮标记已存在，不再重发")
    void secondRunDoesNotReNotifyTheSameUser() {
        givenUsers(user(USER_ID, LocalDateTime.now().plusDays(3)));

        task.warnExpiringPasswords();
        task.warnExpiringPasswords();

        verify(notificationPort, times(1)).send(any());
    }

    @Test
    @DisplayName("改密换了到期时刻（新周期）：键随之变，重新提醒")
    void aNewExpiryCycleWarnsAgain() {
        UserEntity user = user(USER_ID, LocalDateTime.now().plusDays(3));
        givenUsers(user);
        task.warnExpiringPasswords();

        user.setPasswordExpiredAt(LocalDateTime.now().plusDays(5));
        task.warnExpiringPasswords();

        verify(notificationPort, times(2)).send(any());
    }

    @Test
    @DisplayName("warn_before_days=0：关闭提醒，连用户查询都不做")
    void warnBeforeDaysZeroSendsNothing() {
        when(policyService.getEffectivePolicy(TENANT_ID)).thenReturn(policy(0, 90));
        givenUsers(user(USER_ID, LocalDateTime.now().plusDays(1)));

        task.warnExpiringPasswords();

        verify(notificationPort, never()).send(any());
        verify(userMapper, never()).selectList(any());
    }

    @Test
    @DisplayName("所用模板编码确实在种子清单里（INBOX|NOTIFY），不是自造的")
    void templateCodeActuallyExistsInSeedData() {
        String code = TemplateSeedData.builtinCode("INBOX", "NOTIFY");
        assertNotNull(code, "INBOX|NOTIFY 必须存在内置模板，否则提醒将静默失效");
        assertTrue(TemplateSeedData.builtinTemplates().stream().anyMatch(seed ->
                        code.equals(seed.getCode()) && "INBOX".equals(seed.getChannel()) && "NOTIFY".equals(seed.getScene())),
                "编码必须能在 builtinTemplates() 里找到对应种子行");

        givenUsers(user(USER_ID, LocalDateTime.now().plusDays(3)));
        task.warnExpiringPasswords();
        verify(notificationPort).send(argThat(request -> code.equals(request.getTemplateCode())));
    }

    @Test
    @DisplayName("未取得锁：不执行租户扫描，一条也不发送")
    void scanIsSkippedWhenAnotherNodeHoldsTheLock() {
        when(lockSupport.runWithLock(anyString(), any(Duration.class), any(Runnable.class))).thenReturn(false);

        task.warnExpiringPasswords();

        verify(tenantMapper, never()).selectList(any());
        verify(userMapper, never()).selectList(any());
        verify(notificationPort, never()).send(any());
    }

    @Test
    @DisplayName("Redis 标记写入失败：按已提醒处理，少发一条优于每轮重发")
    void aBrokenRedisSendsNothing() {
        givenUsers(user(USER_ID, LocalDateTime.now().plusDays(3)));
        when(ops.setIfAbsent(anyString(), anyString(), any(Duration.class)))
                .thenThrow(new RuntimeException("redis down"));

        task.warnExpiringPasswords();

        verify(notificationPort, never()).send(any());
    }

    @Test
    @DisplayName("用户查询带 tenant_id 与 [now, now+warnDays] 窗口：手动租户隔离 + 窗口数学")
    void userQueryCarriesTenantIdAndWarnWindow() {
        givenUsers(user(USER_ID, LocalDateTime.now().plusDays(3)));

        task.warnExpiringPasswords();

        LambdaQueryWrapper<UserEntity> query = capturedUserQuery();
        String where = query.getSqlSegment();
        assertTrue(where.contains("tenant_id"), "缺 tenant_id 条件会跨租户扫到别人的人：" + where);
        assertTrue(where.contains("password_expired_at"), where);
        assertTrue(where.contains("status"), "只提醒 ACTIVE 用户，停用/离职的发了也没意义：" + where);

        List<LocalDateTime> bounds = dateTimes(query);
        LocalDateTime lower = bounds.stream().min(LocalDateTime::compareTo).orElseThrow();
        LocalDateTime upper = bounds.stream().max(LocalDateTime::compareTo).orElseThrow();
        LocalDateTime now = LocalDateTime.now();
        assertTrue(lower.isAfter(now.minusMinutes(5)) && lower.isBefore(now.plusMinutes(5)),
                "窗口下界应是「此刻」，已过期的不再提醒：" + lower);
        assertTrue(upper.isAfter(now.plusDays(6)) && upper.isBefore(now.plusDays(8)),
                "窗口上界应是 now+7 天：" + upper);
    }

    @Test
    @DisplayName("标记 TTL 覆盖到到期时刻又不过分长：窗口内不重发，到期后自然失效")
    void markTtlOutlivesTheWindowButNotTheNextCycle() {
        givenUsers(user(USER_ID, LocalDateTime.now().plusDays(3)));

        task.warnExpiringPasswords();

        ArgumentCaptor<String> key = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Duration> ttl = ArgumentCaptor.forClass(Duration.class);
        verify(ops).setIfAbsent(key.capture(), eq("1"), ttl.capture());
        assertTrue(key.getValue().contains(String.valueOf(USER_ID)), "标记键必须包含用户，否则会互相覆盖：" + key.getValue());
        assertTrue(ttl.getValue().toHours() >= 72, "TTL 必须覆盖到到期时刻，否则窗口内会被重复提醒：" + ttl.getValue());
        assertTrue(ttl.getValue().toDays() <= 5, "TTL 不该远超到期时刻，以免拖进下一个周期：" + ttl.getValue());
    }

    @Test
    @DisplayName("租户范围含平台(0)、排除归档：平台静默时真实租户照常提醒")
    void tenantScopeIncludesPlatformAndExcludesArchived() {
        when(tenantMapper.selectList(any())).thenReturn(List.of(tenant(7L)));
        when(policyService.getEffectivePolicy(0L)).thenReturn(policy(0, 90));
        when(policyService.getEffectivePolicy(7L)).thenReturn(policy(7, 90));
        UserEntity user = user(USER_ID, LocalDateTime.now().plusDays(3));
        user.setTenantId(7L);
        givenUsers(user);

        task.warnExpiringPasswords();

        verify(policyService).getEffectivePolicy(0L);
        verify(policyService).getEffectivePolicy(7L);
        // 平台 warnDays=0 静默，只有租户 7 发一条
        verify(notificationPort, times(1)).send(argThat(request -> request.getTenantId() == 7L));

        ArgumentCaptor<LambdaQueryWrapper<TenantEntity>> captor = tenantQueryCaptor();
        verify(tenantMapper).selectList(captor.capture());
        LambdaQueryWrapper<TenantEntity> tenantQuery = captor.getValue();
        String tenantWhere = tenantQuery.getSqlSegment();
        assertTrue(tenantQuery.getParamNameValuePairs().containsValue("ARCHIVED"),
                "租户枚举必须排除归档租户：" + tenantWhere);
    }

    // ============================== 夹具 ==============================

    private void givenUsers(UserEntity... users) {
        when(userMapper.selectList(any())).thenReturn(List.of(users));
    }

    @SuppressWarnings("unchecked")
    private LambdaQueryWrapper<UserEntity> capturedUserQuery() {
        ArgumentCaptor<LambdaQueryWrapper<UserEntity>> captor = ArgumentCaptor.forClass(LambdaQueryWrapper.class);
        verify(userMapper).selectList(captor.capture());
        return captor.getValue();
    }

    @SuppressWarnings("unchecked")
    private ArgumentCaptor<LambdaQueryWrapper<TenantEntity>> tenantQueryCaptor() {
        return ArgumentCaptor.forClass(LambdaQueryWrapper.class);
    }

    private static List<LocalDateTime> dateTimes(LambdaQueryWrapper<?> wrapper) {
        // MyBatis-Plus 的参数值在首次渲染 SQL 时才懒落进 paramNameValuePairs，先触发一次再读
        wrapper.getSqlSegment();
        return wrapper.getParamNameValuePairs().values().stream()
                .filter(LocalDateTime.class::isInstance)
                .map(LocalDateTime.class::cast)
                .toList();
    }

    private static LocalDateTime maxDateTime(LambdaQueryWrapper<?> wrapper) {
        return dateTimes(wrapper).stream().max(LocalDateTime::compareTo).orElseThrow();
    }

    private static PasswordPolicyEntity policy(int warnBeforeDays, int expireDays) {
        PasswordPolicyEntity policy = new PasswordPolicyEntity();
        policy.setTenantId(TENANT_ID);
        policy.setWarnBeforeDays(warnBeforeDays);
        policy.setExpireDays(expireDays);
        policy.setStatus("ACTIVE");
        return policy;
    }

    private static UserEntity user(long id, LocalDateTime passwordExpiredAt) {
        UserEntity user = new UserEntity();
        user.setId(id);
        user.setTenantId(TENANT_ID);
        user.setUsername("user" + id);
        user.setStatus(UserStatusFlow.ACTIVE);
        user.setPasswordExpiredAt(passwordExpiredAt);
        return user;
    }

    private static TenantEntity tenant(long id) {
        TenantEntity tenant = new TenantEntity();
        tenant.setId(id);
        tenant.setStatus("ACTIVE");
        return tenant;
    }
}
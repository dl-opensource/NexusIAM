package com.nexusiam.session;

import com.nexusiam.auth.oidc.OidcTokenCleanupTask;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.governance.service.AccessReviewService;
import com.nexusiam.governance.service.ApprovalTaskService;
import com.nexusiam.governance.service.RoleReviewScheduler;
import com.nexusiam.governance.service.TempPermissionScheduler;
import com.nexusiam.identity.service.OneTimeTokenService;
import com.nexusiam.identity.service.UserGroupService;
import com.nexusiam.nhi.service.NhiRetentionTask;
import com.nexusiam.nhi.service.NhiUsageRecorder;
import com.nexusiam.nhi.support.NhiRateLimiter;
import com.nexusiam.session.impl.RedisLockSupport;
import com.nexusiam.session.impl.SessionCleanupTask;
import com.nexusiam.identity.task.PasswordExpiryWarnTask;
import com.nexusiam.nhi.support.NhiConcurrencyLimiter;
import com.nexusiam.ueba.scheduler.UebaScheduler;
import com.nexusiam.webhook.WebhookRetryScheduler;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.scheduling.annotation.Scheduled;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 全局锁名登记表：跨类校验所有靠 {@code RedisLockSupport} 互斥的定时任务，锁名两两不同。
 *
 * <p>{@code RedisLockSupport} 的语义是「未取得锁则跳过本轮」。两个任务共用一个锁名不报错、不抛异常，
 * 只会让后执行的任务在每个节点上判定「已有实例在执行」而长期不运行，日志中难以发现。该类问题只能在锁名
 * 这一层横向比对发现，单个任务的用例无法覆盖。典型风险是 {@code TempPermissionScheduler}：同一个类
 * 里三条 {@code @Scheduled} 链路复用同一个 {@code LOCK_NAME} 常量在编译期合法，却会使到期回收长时间
 * 不执行，而到期必须回收是时限授权的前提。
 *
 * <p><b>新增需要多节点互斥的定时任务时，把它的类加进 {@link #LOCKED_TASK_CLASSES}</b>；
 * 未加入本类不会失败，但该任务的锁名不再被校验。</p>
 *
 * <p>锁名常量按「{@code private static final String} 且字段名以 {@code LOCK} 开头」识别，
 * TTL 之类的 {@code Duration} 常量与 {@code CODE_PREFIX} 这类同类型但无关的常量都不会被误收。</p>
 */
class ScheduledTaskLockRegistryTest {

    /**
     * 用分布式锁互斥的定时任务类。刻意不加全局锁的那几个留在表外，
     * 见 {@link #deliberatelyUnlockedTasksStayOutOfTheRegistry}。
     */
    private static final List<Class<?>> LOCKED_TASK_CLASSES = List.of(
            SessionCleanupTask.class,
            OidcTokenCleanupTask.class,
            NhiRetentionTask.class,
            OneTimeTokenService.class,
            SubjectRoleService.class,
            WebhookRetryScheduler.class,
            ApprovalTaskService.class,
            AccessReviewService.class,
            TempPermissionScheduler.class,
            UebaScheduler.class,
            RoleReviewScheduler.class,
            PasswordExpiryWarnTask.class);

    /** 登记表里的 {@code @Scheduled} 方法数，与锁名数必须一一对应。 */
    private static final int EXPECTED_SCHEDULED_METHODS = 14;

    /** 冒号分段的 kebab-case，例如 {@code governance:temp-permission-expire}。 */
    private static final Pattern LOCK_NAME_SHAPE =
            Pattern.compile("[a-z0-9]+(-[a-z0-9]+)*(:[a-z0-9]+(-[a-z0-9]+)*)+");

    @Test
    @DisplayName("登记表里的每个类都确实交出了锁名，避免登记不相干的类使比对失效")
    void everyRegisteredTaskClassContributesALockName() {
        for (Class<?> taskClass : LOCKED_TASK_CLASSES) {
            List<String> names = lockNamesOf(taskClass);
            assertFalse(names.isEmpty(),
                    taskClass.getSimpleName() + " 里没有 private static final String LOCK* 常量，登记表可能写错了类");
        }
    }

    @Test
    @DisplayName("锁名两两不同：共用锁名会使后执行的任务在每个节点上都判定「已有实例在执行」而长期不运行")
    void lockNamesArePairwiseDistinctAcrossAllScheduledTasks() {
        Map<String, List<String>> holders = new LinkedHashMap<>();
        for (Class<?> taskClass : LOCKED_TASK_CLASSES) {
            for (String name : lockNamesOf(taskClass)) {
                holders.computeIfAbsent(name, key -> new ArrayList<>()).add(taskClass.getSimpleName());
            }
        }

        Map<String, List<String>> collisions = new LinkedHashMap<>();
        holders.forEach((name, classes) -> {
            if (classes.size() > 1) {
                collisions.put(name, classes);
            }
        });

        assertTrue(collisions.isEmpty(), "以下锁名被多个定时任务共用：" + collisions);
    }

    @Test
    @DisplayName("每个 @Scheduled 方法都有自己的锁名，数量一一对应：新加调度方法而没加锁会在这里红")
    void everyScheduledMethodHasItsOwnLockName() {
        int scheduled = 0;
        int names = 0;
        for (Class<?> taskClass : LOCKED_TASK_CLASSES) {
            scheduled += scheduledMethodsOf(taskClass).size();
            names += lockNamesOf(taskClass).size();
        }

        assertEquals(EXPECTED_SCHEDULED_METHODS, scheduled,
                "登记表里的 @Scheduled 方法数变了，请同步核对 EXPECTED_SCHEDULED_METHODS");
        assertEquals(scheduled, names,
                "@Scheduled 方法数与锁名数不一致：要么有调度方法没上锁，要么有锁名没人用");
    }

    @Test
    @DisplayName("TempPermissionScheduler 三条链路用三个不同的锁名，共用一个会让到期回收长期不执行")
    void tempPermissionSchedulerUsesThreeDistinctLockNames() throws Exception {
        String expire = constant(TempPermissionScheduler.class, "LOCK_EXPIRE");
        String remind = constant(TempPermissionScheduler.class, "LOCK_REMIND");
        String reconcile = constant(TempPermissionScheduler.class, "LOCK_RECONCILE");

        assertEquals("governance:temp-permission-expire", expire);
        assertEquals("governance:temp-permission-remind", remind);
        assertEquals("governance:temp-permission-reconcile", reconcile);
        assertEquals(3, new HashSet<>(List.of(expire, remind, reconcile)).size(), "三条链路必须各用各的锁名");
    }

    @Test
    @DisplayName("锁名统一是「模块:用途」的 kebab-case，在 Redis 中可直接识别所属模块")
    void lockNamesFollowTheHouseNamingShape() {
        for (Class<?> taskClass : LOCKED_TASK_CLASSES) {
            for (String name : lockNamesOf(taskClass)) {
                assertTrue(LOCK_NAME_SHAPE.matcher(name).matches(),
                        taskClass.getSimpleName() + " 的锁名不符合 模块:用途 的小写连字符命名：" + name);
            }
        }
    }

    @Test
    @DisplayName("登记表里的每个类都真的注入了 RedisLockSupport：光有锁名常量而没接线，等于没锁")
    void everyRegisteredTaskClassIsWiredToTheLockSupport() {
        for (Class<?> taskClass : LOCKED_TASK_CLASSES) {
            assertTrue(declaresLockSupport(taskClass),
                    taskClass.getSimpleName() + " 有锁名常量却没有 RedisLockSupport 依赖，锁根本没接上");
        }
    }

    @Test
    @DisplayName("刻意不加全局锁的定时任务留在登记表之外，且不得被改为全局锁")
    void deliberatelyUnlockedTasksStayOutOfTheRegistry() {
        // UserGroupService.refreshDueDynamicGroups 采用「每个动态组一把锁」，粒度比全局锁细；
        // 换成全局锁会使本可并行的不同组在所有节点上串行执行，吞吐量下降一个数量级。
        // 它同样经 RedisLockSupport 取锁（锁名在运行时拼上组 id），因此本用例固定的是「没有静态全局锁名」
        assertFalse(LOCKED_TASK_CLASSES.contains(UserGroupService.class));
        assertTrue(lockNamesOf(UserGroupService.class).isEmpty(),
                "动态组刷新出现静态全局锁名，说明每组一把的细粒度锁被换成了全局锁");

        // NhiUsageRecorder.purgeThrottleState 与 NhiRateLimiter.purgeStaleWindows 清理的是本进程内存中的 Map，
        // 每个副本都必须清理自己那一份；加分布式锁会使只有一个副本执行清理，其余副本的内存持续增长至上限后整表重置
        assertFalse(LOCKED_TASK_CLASSES.contains(NhiUsageRecorder.class));
        assertFalse(declaresLockSupport(NhiUsageRecorder.class));
        assertFalse(LOCKED_TASK_CLASSES.contains(NhiRateLimiter.class));
        assertFalse(declaresLockSupport(NhiRateLimiter.class));

        // NhiConcurrencyLimiter.purgeIdleCounters 同理：在飞计数是本进程的堆内状态，
        // 每个副本必须清理自己那一份；加分布式锁会使只有一个副本执行清理，其余副本的计数只增不减，
        // 表现为该副本上的 Agent 并发额度被永久占满
        assertFalse(LOCKED_TASK_CLASSES.contains(NhiConcurrencyLimiter.class));
        assertFalse(declaresLockSupport(NhiConcurrencyLimiter.class));
    }

    private static List<String> lockNamesOf(Class<?> taskClass) {
        List<String> names = new ArrayList<>();
        for (Field field : taskClass.getDeclaredFields()) {
            int modifiers = field.getModifiers();
            if (field.getType() != String.class
                    || !Modifier.isPrivate(modifiers)
                    || !Modifier.isStatic(modifiers)
                    || !Modifier.isFinal(modifiers)
                    || !field.getName().startsWith("LOCK")) {
                continue;
            }
            names.add(read(field));
        }
        return names;
    }

    private static List<Method> scheduledMethodsOf(Class<?> taskClass) {
        return Arrays.stream(taskClass.getDeclaredMethods())
                .filter(method -> method.isAnnotationPresent(Scheduled.class))
                .toList();
    }

    /** 是否确实接入了分布式锁（{@code @RequiredArgsConstructor} 会把 final 字段变成构造参数）。 */
    private static boolean declaresLockSupport(Class<?> taskClass) {
        return Arrays.stream(taskClass.getDeclaredFields())
                .anyMatch(field -> field.getType() == RedisLockSupport.class);
    }

    private static String constant(Class<?> taskClass, String fieldName) throws Exception {
        Field field = taskClass.getDeclaredField(fieldName);
        return read(field);
    }

    private static String read(Field field) {
        field.setAccessible(true);
        try {
            return (String) field.get(null);
        } catch (IllegalAccessException e) {
            throw new IllegalStateException("读不到锁名常量 " + field, e);
        }
    }
}

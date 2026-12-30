package com.nexusiam.common.tenant;

import lombok.Builder;
import lombok.Data;

import java.util.Optional;

/**
 * 租户与调用主体上下文。由 TenantResolveFilter 在请求入口填充，
 * MyBatis-Plus 拦截器、审计服务、策略引擎均从此处读取。
 */
public final class TenantContext {

    public static final long PLATFORM_TENANT_ID = 0L;

    /**
     * 请求属性：本次请求解析出的租户 id。
     *
     * <p><b>请求属性与 {@link #tenantId()} 并存的原因。</b>{@code tenantId()} 读取 ThreadLocal，
     * 生命周期为一次请求；会话 Cookie 的名称在<b>请求结束时</b>才写出，
     * 而此前上下文可能已被清空（Spring Session 的会话过滤器在 ERROR 派发上会再执行一次，
     * 该派发发生在原请求的过滤器链退出之后）。请求属性在错误页转发与 ERROR 派发中原样保留，
     * 因此读取与写入 cookie 名称必然一致，这是按租户拆分会话的前提。
     * 详见 {@code TenantScopedSessionIdResolver}。</p>
     */
    public static final String ATTR_TENANT_ID = "nexusiam.tenantId";

    private static final ThreadLocal<Ctx> HOLDER = new ThreadLocal<>();

    private TenantContext() {
    }

    @Data
    @Builder
    public static class Ctx {
        private Long tenantId;
        private String tenantCode;
        /**
         * 平台管理员「以某个租户的身份操作」时的目标租户；未切换时为 null。
         *
         * <p><b>它与 {@link #tenantId} 语义不同，不得合并。</b>{@code tenantId} 是本次请求
         * 的<b>物理租户</b>，决定读取哪一个会话 Cookie（{@code {前缀}_T{id}}，见
         * {@code TenantScopedSessionIdResolver}）、决定协议端点上的租户归属、决定登录归属租户。
         * 将切换写入该字段后，浏览器会读取目标租户并不存在的 Cookie，导致平台管理员会话失效，
         * 且登出会清除其它租户的会话台账。本字段只影响<b>数据作用域</b>，不改变身份与会话。</p>
         */
        private Long actingTenantId;
        private String actingTenantCode;
        private Long userId;
        private String username;
        private String principalType;
        private boolean platformAdmin;
        private String clientId;
        private String ip;
        private String userAgent;
        private String deviceFingerprint;
        /** 跳过租户隔离（平台运维、跨租户联邦、内部任务） */
        private boolean tenantBypass;
    }

    public static void set(Ctx ctx) {
        HOLDER.set(ctx);
    }

    public static Ctx get() {
        return HOLDER.get();
    }

    public static Optional<Ctx> optional() {
        return Optional.ofNullable(HOLDER.get());
    }

    public static void clear() {
        HOLDER.remove();
    }

    public static long tenantId() {
        Ctx ctx = HOLDER.get();
        return ctx == null || ctx.getTenantId() == null ? PLATFORM_TENANT_ID : ctx.getTenantId();
    }

    public static String tenantCode() {
        Ctx ctx = HOLDER.get();
        return ctx == null ? null : ctx.getTenantCode();
    }

    /** 平台管理员显式切换到的租户；未切换（含所有非平台管理员请求）为 null。 */
    public static Long actingTenantId() {
        Ctx ctx = HOLDER.get();
        return ctx == null ? null : ctx.getActingTenantId();
    }

    public static String actingTenantCode() {
        Ctx ctx = HOLDER.get();
        return ctx == null ? null : ctx.getActingTenantCode();
    }

    /**
     * 数据操作真正生效的租户：切换过就取切换目标，否则就是物理租户。
     *
     * <p><b>凡是「读写某租户的业务数据」的地方都该用这个，而不是 {@link #tenantId()}。</b>
     * 两者只在平台管理员切换租户期间不同，而这段差异的代价极不对称：查询用了物理租户、
     * 插入却用了生效租户，就会把租户 B 的数据写进租户 A；反过来则是「界面显示 B、改动落到 A」，
     * 两种都不会报错。</p>
     *
     * <p>{@link #tenantId()} 的用处只剩那些「必须跟着请求本身的物理归属走」的场景：
     * 会话 Cookie 名、协议端点（OIDC / SAML / CAS / SCIM / 开放 API）的租户解析、登录与登出、
     * 匿名入口的品牌与词条。这些地方的共同点是——它们服务于<b>尚未登录</b>或<b>以应用为主体</b>
     * 的流量，这些流量不存在平台管理员切换租户的情形。</p>
     *
     * <p><b>上下文缺失时抛异常，不再回落平台租户。</b>回落 0 的后果是静默的：
     * {@code MybatisPlusConfig.AutoFillHandler} 见租户为 0 就跳过填充，于是这一行以
     * {@code tenant_id = 0} 落库——某个租户的数据变成了全平台可见，而且不报任何错。
     * 定时任务、异步线程、初始化引导这些没有请求上下文的入口，必须自己
     * {@link #runAs(Long, boolean, java.util.function.Supplier)} 声明在哪个租户上执行；
     * 需要操作平台数据时显式调用 {@code runAs(PLATFORM_TENANT_ID, ...)} 声明该意图。</p>
     */
    public static long effectiveTenantId() {
        Ctx ctx = HOLDER.get();
        if (ctx == null) {
            throw new IllegalStateException("缺少租户上下文，拒绝按平台租户读写数据；"
                    + "定时任务与异步入口请用 TenantContext.runAs 显式声明租户");
        }
        if (ctx.getActingTenantId() != null) {
            return ctx.getActingTenantId();
        }
        return ctx.getTenantId() == null ? PLATFORM_TENANT_ID : ctx.getTenantId();
    }

    /** 当前是否处于「平台管理员以某个租户的身份操作」的状态。 */
    public static boolean isActingAsTenant() {
        Ctx ctx = HOLDER.get();
        return ctx != null && ctx.getActingTenantId() != null;
    }

    public static Long userId() {
        Ctx ctx = HOLDER.get();
        return ctx == null ? null : ctx.getUserId();
    }

    public static String username() {
        Ctx ctx = HOLDER.get();
        return ctx == null ? null : ctx.getUsername();
    }

    public static boolean isPlatformAdmin() {
        Ctx ctx = HOLDER.get();
        return ctx != null && ctx.isPlatformAdmin();
    }

    public static boolean isTenantBypass() {
        Ctx ctx = HOLDER.get();
        return ctx != null && ctx.isTenantBypass();
    }

    public static String ip() {
        Ctx ctx = HOLDER.get();
        return ctx == null ? null : ctx.getIp();
    }

    public static String deviceFingerprint() {
        Ctx ctx = HOLDER.get();
        return ctx == null ? null : ctx.getDeviceFingerprint();
    }

    public static String principalType() {
        Ctx ctx = HOLDER.get();
        return ctx == null ? "ANONYMOUS" : Optional.ofNullable(ctx.getPrincipalType()).orElse("ANONYMOUS");
    }

    /**
     * 在临时切换的租户上下文中执行，结束后恢复原上下文。
     */
    public static <T> T runAs(Long tenantId, boolean bypass, java.util.function.Supplier<T> action) {
        Ctx previous = HOLDER.get();
        return runAs(tenantId, bypass, previous != null && previous.isPlatformAdmin(), action);
    }

    /**
     * 同上，并显式声明平台管理员身份。
     *
     * <p>初始化引导、定时任务这类系统流程没有 SecurityContext，而服务层的权限校验会回落到本上下文，
     * 因此必须显式传入，否则会被自身的 requirePlatformAdmin 拒绝。</p>
     */
    public static <T> T runAs(Long tenantId, boolean bypass, boolean platformAdmin,
                              java.util.function.Supplier<T> action) {
        Ctx previous = HOLDER.get();
        try {
            Ctx next = previous == null ? Ctx.builder().build() : Ctx.builder()
                    .tenantId(previous.getTenantId())
                    .tenantCode(previous.getTenantCode())
                    .userId(previous.getUserId())
                    .username(previous.getUsername())
                    .principalType(previous.getPrincipalType())
                    .platformAdmin(previous.isPlatformAdmin())
                    .clientId(previous.getClientId())
                    .ip(previous.getIp())
                    .userAgent(previous.getUserAgent())
                    .deviceFingerprint(previous.getDeviceFingerprint())
                    .build();
            next.setTenantId(tenantId);
            // runAs 的语义就是「临时切到另一个租户执行」，若继承进来的 acting 留着，
            // effectiveTenantId() 仍会返回外部那个切换目标，runAs 等于没生效
            next.setActingTenantId(null);
            next.setActingTenantCode(null);
            next.setTenantBypass(bypass);
            next.setPlatformAdmin(platformAdmin);
            HOLDER.set(next);
            return action.get();
        } finally {
            if (previous == null) {
                HOLDER.remove();
            } else {
                HOLDER.set(previous);
            }
        }
    }
}

package com.nexusiam.common.security;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.principal.UserPrincipal;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Optional;

/**
 * 当前调用主体的读取入口。所有 Controller / Service 通过它获取身份，
 * 避免直接依赖 SecurityContext 的细节。
 */
public final class SecurityUtils {

    private SecurityUtils() {
    }

    public static Optional<Authentication> authentication() {
        return Optional.ofNullable(SecurityContextHolder.getContext().getAuthentication());
    }

    public static Optional<UserPrincipal> currentPrincipal() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()) {
            return Optional.empty();
        }
        Object principal = authentication.getPrincipal();
        if (principal instanceof UserPrincipal userPrincipal) {
            return Optional.of(userPrincipal);
        }
        return Optional.empty();
    }

    public static UserPrincipal requirePrincipal() {
        return currentPrincipal().orElseThrow(() -> new BizException(ErrorCode.UNAUTHENTICATED));
    }

    public static Long currentUserId() {
        return currentPrincipal().map(UserPrincipal::getId).orElseGet(TenantContext::userId);
    }

    public static String currentUsername() {
        return currentPrincipal().map(UserPrincipal::getUsername).orElseGet(TenantContext::username);
    }

    /**
     * 当前调用主体的租户。
     *
     * <p><b>平台管理员在控制台切换到别的租户期间，这里返回的是切换目标。</b>否则「以租户 B 的身份
     * 操作」会变成「界面显示 B、数据还是 A」—— 最坏的一种错：改动确实生效了，只是落在另一个租户上。
     * 只有平台管理员会进入这条分支，非平台管理员即便请求里带了切换标记也不受影响
     * （{@code ActAsTenantFilter} 已经拒绝过一次，这里是第二道防线）。</p>
     *
     * <p>主体的 {@code tenantId} 仍是登录那一刻的租户，也仍然决定会话 Cookie 名与登出对象，
     * 那两条路走 {@link com.nexusiam.common.tenant.TenantContext#tenantId()}。</p>
     */
    public static Long currentTenantId() {
        return currentPrincipal()
                .map(principal -> Boolean.TRUE.equals(principal.getPlatformAdmin())
                        ? Long.valueOf(TenantContext.effectiveTenantId())
                        : principal.getTenantId())
                .orElseGet(TenantContext::effectiveTenantId);
    }

    /**
     * 调用主体<b>自身</b>的租户（归属租户），不跟随平台管理员的切换。
     *
     * <p><b>操作主体自身资源的端点必须使用本方法，不得使用 {@link #currentTenantId()}。</b>
     * 典型包括 MFA 因子、本人会话、本人设备、本人授权的应用、本人发出的委派、本人账号关联、
     * 本人审查待办、本人临时权限工单：其键均包含 {@code userId}，而 {@code userId} 取自
     * {@link #currentUserId()}，即主体本人。
     * 租户跟随切换会形成租户 B 的租户 id 与租户 A 的用户 id 的组合：
     * 租户 B 中不存在该用户，读取恒为空，写入则在租户 B 中留下属于其它主体的孤立数据。
     * 重新生成恢复码一类操作的影响更严重：界面显示成功，而主体实际的恢复码未发生变化。</p>
     *
     * <p>本方法与 {@link #currentTenantId()} 仅在平台管理员切换租户期间不同；非平台管理员的
     * 主体租户等于请求解析出的租户。</p>
     */
    public static Long homeTenantId() {
        UserPrincipal principal = currentPrincipal().orElse(null);
        if (principal == null) {
            // 无主体的内部流程（定时任务、事件消费这类以 runAs 指定租户的调用）：
            // 「谁在操作」由调用方指定的 Ctx 回答，物理租户就是唯一可用的值
            return TenantContext.tenantId();
        }
        Long home = principal.getTenantId();
        if (home != null) {
            return home;
        }
        /*
         * 用户行的 tenant_id 是 NOT NULL，主体走到此分支表示装配环节异常。
         * 此处回落物理租户而不抛异常：AuditService 在 @Async 线程上调用本方法，
         * 而审计按设计忽略异常，抛出会导致该条审计记录一并丢失，
         * 其代价大于在极端情况下记录一个可能受请求头影响的来源租户。
         */
        return TenantContext.tenantId();
    }

    public static boolean isPlatformAdmin() {
        return currentPrincipal()
                .map(p -> Boolean.TRUE.equals(p.getPlatformAdmin()))
                .orElseGet(TenantContext::isPlatformAdmin);
    }

    public static boolean isTenantAdmin() {
        return currentPrincipal()
                .map(p -> Boolean.TRUE.equals(p.getTenantAdmin()) || Boolean.TRUE.equals(p.getPlatformAdmin()))
                .orElse(false);
    }

    /**
     * 平台管理员账号（{@code nxi_user.is_platform_admin = 1}）只能由平台管理员操作。
     *
     * <p><b>为什么必须单独挡这一条</b>：{@code PLATFORM_ADMIN} 的跨租户能力来自
     * {@code TenantContext.PLATFORM_TENANT_ID} 上的角色绑定，<b>与这个账号行落在哪个租户无关</b>。
     * 而租户内的用户写路径都只按 {@code tenant_id} 过滤（{@code UserService#requireUser}、
     * {@code PasswordService#requireUser}），没有「目标是不是平台管理员」这一层判断 —— 于是与平台管理员
     * 同租户的 {@code TENANT_ADMIN} 只要拿到它的 id，就能重置口令、改邮箱（再走忘记密码）或直接删号，
     * 最终取得全平台的 {@code PLATFORM_ADMIN}。运营租户里同样可能有多个管理员，
     * 所以这一层判断不能省。
     *
     * <p>放行两类调用方：平台管理员本人（含其「以某租户身份操作」的状态），以及没有 SecurityContext
     * 但已显式声明平台身份的初始化 / 系统流程 —— 后者的判定见 {@link #isPlatformAdmin()} 对
     * {@code TenantContext} 的回落。
     *
     * <p>传 {@code null} 不拦截：未标记或未初始化的行不是这里的防护对象，拦住它只会制造无关故障。
     */
    public static void requireCanOperatePlatformAdmin(Integer targetIsPlatformAdmin) {
        if (Integer.valueOf(1).equals(targetIsPlatformAdmin) && !isPlatformAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "平台管理员账号只能由平台管理员操作");
        }
    }

    public static boolean isAuthenticated() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return authentication != null
                && authentication.isAuthenticated()
                && !(authentication instanceof org.springframework.security.authentication.AnonymousAuthenticationToken);
    }

    public static void requirePermission(String permissionCode) {
        UserPrincipal principal = requirePrincipal();
        if (!principal.hasPermission(permissionCode)) {
            throw new BizException(ErrorCode.FORBIDDEN, "缺少权限：" + permissionCode);
        }
    }

    public static void requireRole(String roleCode) {
        UserPrincipal principal = requirePrincipal();
        if (!principal.hasRole(roleCode) && !Boolean.TRUE.equals(principal.getPlatformAdmin())) {
            throw new BizException(ErrorCode.FORBIDDEN, "缺少角色：" + roleCode);
        }
    }

    /** 校验目标资源属于当前租户，平台管理员可跨租户。 */
    public static void requireSameTenant(Long resourceTenantId) {
        if (resourceTenantId == null || isPlatformAdmin()) {
            return;
        }
        if (!resourceTenantId.equals(currentTenantId())) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN);
        }
    }

    /**
     * 自助端点（「我的 XX」）的行内操作归属校验：资源必须属于主体的归属租户，平台管理员除外。
     *
     * <p>与 {@link #requireSameTenant} 的差别只有两点，都是自助端点需要的：</p>
     * <ol>
     *   <li>基准是 {@link #homeTenantId()} 而不是 {@link #currentTenantId()}。列表按归属租户取数，
     *       行内操作必须跟得上；否则管理员切到 B 之后，A 的列表里点得开、点下去说「不存在」。</li>
     *   <li>跨租户抛 {@code NOT_FOUND} 而不是 {@code TENANT_FORBIDDEN}。403 等于亲口承认
     *       「这个主键在别的租户里确实存在」，而主键是自增的，顺着能数出别人的数据规模。
     *       约定见 {@code UserLinkService#requireOwned} 与 {@code DeviceController}。</li>
     * </ol>
     *
     * <p>非平台管理员的归属租户与生效租户恒等，所以相对 {@link #requireSameTenant} 没有放宽，
     * 只是把「查不到」与「查到了但不归你」收敛成同一个答案。</p>
     */
    public static void requireHomeTenantOrAdmin(Long resourceTenantId) {
        if (resourceTenantId == null || isPlatformAdmin()) {
            return;
        }
        if (!resourceTenantId.equals(homeTenantId())) {
            throw new BizException(ErrorCode.NOT_FOUND);
        }
    }
}

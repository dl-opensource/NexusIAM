package com.nexusiam.nhi.support;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.toolkit.support.SFunction;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;

import java.util.List;

/**
 * NHI 资源的租户范围判定。
 *
 * <p>平台<b>没有</b>启用 MyBatis-Plus 的 TenantLineInnerInterceptor（它会把条件加入所有 SQL，
 * 包括跨租户的凭证解析与统计聚合），因此租户隔离必须在每个查询里手写。本类把该规则收敛到一处，
 * 避免六个 Service 分别实现而逐渐漂移。</p>
 *
 * <p>NHI 资源（服务账号 / API Key / Agent / 委派）都是租户私有资产，不存在平台级下发的行，
 * 读范围即调用方所在租户。唯一例外是平台运维视角：平台管理员或内部任务
 * （{@code tenantBypass}）以平台租户 0 调用时不加租户条件，用于跨租户巡检与到期清理。</p>
 */
public final class NhiTenants {

    private NhiTenants() {
    }

    /**
     * 计算查询应使用的租户集合。
     *
     * @return {@code null} 表示不限租户（平台运维视角）；调用方此时不应追加租户条件
     */
    public static List<Long> scopeOf(Long tenantId) {
        long tenant = tenantId == null ? TenantContext.PLATFORM_TENANT_ID : tenantId;
        if (tenant == TenantContext.PLATFORM_TENANT_ID && isPlatformView()) {
            return null;
        }
        return List.of(tenant);
    }

    /** 是否处于可跨租户的平台运维视角。 */
    public static boolean isPlatformView() {
        return SecurityUtils.isPlatformAdmin() || TenantContext.isTenantBypass();
    }

    /** 归一化租户 ID，null 落到平台租户。 */
    public static long normalize(Long tenantId) {
        return tenantId == null ? TenantContext.PLATFORM_TENANT_ID : tenantId;
    }

    /**
     * 把租户条件追加到查询包装器上。范围为 {@code null}（平台运维视角）时原样返回，
     * 这样调用方不需要为"要不要加条件"分支。
     */
    public static <T> LambdaQueryWrapper<T> apply(LambdaQueryWrapper<T> wrapper,
                                                  SFunction<T, ?> tenantColumn,
                                                  Long tenantId) {
        List<Long> scope = scopeOf(tenantId);
        if (scope != null) {
            wrapper.in(tenantColumn, scope);
        }
        return wrapper;
    }

    /**
     * 校验某一行资源对当前调用方是否可见。跨租户访问一律拒绝，
     * 平台运维视角放行 —— 与 {@code SecurityUtils.requireSameTenant} 语义一致，
     * 但错误消息针对非人类身份场景。
     */
    public static void requireAccess(Long rowTenantId, Long tenantId) {
        if (rowTenantId == null) {
            return;
        }
        List<Long> scope = scopeOf(tenantId);
        if (scope == null || scope.contains(rowTenantId)) {
            return;
        }
        throw new BizException(ErrorCode.TENANT_FORBIDDEN, "无权操作其它租户的非人类身份资源");
    }
}

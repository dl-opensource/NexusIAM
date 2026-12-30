package com.nexusiam.governance.support;

import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;

import java.util.List;

/**
 * 治理模块的租户范围工具。
 *
 * <p>本工程刻意没有启用 {@code TenantLineInnerInterceptor}，租户过滤必须在查询条件里手写；
 * 读路径统一放宽到 {@code tenant_id IN (0, 当前租户)}，这样平台级下发的审批流、内置角色对租户可见，
 * 与 {@code RoleService} / {@code AppGrantService} 的做法保持一致。写路径则必须落在当前租户上。</p>
 */
public final class GovTenants {

    private GovTenants() {
    }

    /** 读路径的租户范围：平台租户只看自己，业务租户额外能看到平台下发的数据。 */
    public static List<Long> readScope(Long tenantId) {
        long tenant = nullToPlatform(tenantId);
        return tenant == TenantContext.PLATFORM_TENANT_ID
                ? List.of(TenantContext.PLATFORM_TENANT_ID)
                : List.of(TenantContext.PLATFORM_TENANT_ID, tenant);
    }

    /** 写路径的租户范围：只允许操作本租户（或平台自身）的数据。 */
    public static List<Long> writeScope(Long tenantId) {
        return List.of(nullToPlatform(tenantId));
    }

    public static long nullToPlatform(Long tenantId) {
        return tenantId == null ? TenantContext.PLATFORM_TENANT_ID : tenantId;
    }

    /**
     * 该行数据当前调用方是否可改。平台下发的行（tenant_id = 0）只有平台管理员或租户旁路上下文可改，
     * 定时任务没有 SecurityContext，靠 {@code TenantContext.runAs(tenant, true, true, ...)} 取得旁路身份。
     */
    public static boolean canMutate(Long rowTenantId, Long tenantId) {
        if (rowTenantId == null || rowTenantId.equals(nullToPlatform(tenantId))) {
            return true;
        }
        return SecurityUtils.isPlatformAdmin() || TenantContext.isTenantBypass();
    }
}

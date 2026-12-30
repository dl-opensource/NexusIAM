package com.nexusiam.openapi.vo;

import com.nexusiam.authz.entity.RolePermissionEntity;
import com.nexusiam.common.tenant.TenantStamped;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 角色 ↔ 权限点关系行，用于目录同步的全量导出。
 *
 * <p>仅带 {@code permissionId} 不带权限码：权限码需按 {@code nxi_permission} 反查，而
 * {@code /directory/permissions} 已导出每一行，由调用方按 ID 关联。
 * 在关系行中重复保存权限码会使同一事实存在两份，两者不一致时无法判定权威来源。</p>
 *
 * <p>{@code effect} 必须导出：{@code DENY} 的绑定是显式收权，不参与权限码展开
 * （{@code RoleService#expandRoleIds} 只看 ALLOW）。仅导出 ALLOW 时，本地计算的
 * 用户权限范围会宽于平台侧，属于权限放大风险。</p>
 */
@Data
@Schema(description = "角色-权限点关系")
public class DirectoryRolePermissionVO implements TenantStamped {

    @Schema(description = "关系行 ID")
    private Long id;

    @Schema(description = "租户 ID，0 表示平台级")
    private Long tenantId;

    @Schema(description = "租户编码，平台级为 platform")
    private String tenantCode;

    @Schema(description = "角色 ID")
    private Long roleId;

    @Schema(description = "权限点 ID，按此关联 /directory/permissions 导出的行")
    private Long permissionId;

    @Schema(description = "ALLOW 授予 / DENY 显式收回")
    private String effect;

    @Schema(description = "ABAC 条件表达式，空表示无条件")
    private String conditionExpr;

    @Schema(description = "绑定时间")
    private LocalDateTime createdAt;

    public static DirectoryRolePermissionVO from(RolePermissionEntity e) {
        DirectoryRolePermissionVO vo = new DirectoryRolePermissionVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setRoleId(e.getRoleId());
        vo.setPermissionId(e.getPermissionId());
        vo.setEffect(e.getEffect());
        vo.setConditionExpr(e.getConditionExpr());
        vo.setCreatedAt(e.getCreatedAt());
        return vo;
    }
}

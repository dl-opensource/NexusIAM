package com.nexusiam.openapi.vo;

import com.nexusiam.authz.vo.PermissionTreeVO;
import com.nexusiam.common.tenant.TenantStamped;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * 目录同步中的权限树：一层按租户分组的包装。
 *
 * <p>{@link PermissionTreeVO} 本身只有模块 → 资源 → 权限点三层，缺少租户维度。
 * 跨租户一次性导出时，两个租户各自的 {@code user:read} 会落入同一个模块节点，调用方无法区分
 * 单行归属（叶子上的 {@code tenantId} 仍存在，但树的归属丢失）。因此外层再包一层分组。</p>
 *
 * <p>每个分组是<b>该租户视角的生效权限树</b>（{@code PermissionService.tree} 的口径：平台目录行
 * 未被本租户同码副本遮蔽时即出现）。因此同一行平台权限可能同时出现在多个分组中，
 * 各自的 {@code tenantCode} 均为 {@code platform}，这是其真实归属，不是重复导出。</p>
 */
@Data
@Schema(description = "按租户分组的权限树")
public class DirectoryPermissionTreeVO implements TenantStamped {

    @Schema(description = "租户 ID，0 表示平台级")
    private Long tenantId;

    @Schema(description = "租户编码，平台级为 platform")
    private String tenantCode;

    @Schema(description = "本组权限点总数")
    private int total;

    @Schema(description = "该租户视角的权限树")
    private List<PermissionTreeVO> tree = new ArrayList<>();

    public static DirectoryPermissionTreeVO of(Long tenantId, String tenantCode, List<PermissionTreeVO> tree) {
        DirectoryPermissionTreeVO vo = new DirectoryPermissionTreeVO();
        vo.setTenantId(tenantId);
        vo.setTenantCode(tenantCode);
        vo.setTree(tree == null ? new ArrayList<>() : new ArrayList<>(tree));
        vo.setTotal(vo.getTree().stream().mapToInt(PermissionTreeVO::getTotal).sum());
        return vo;
    }
}

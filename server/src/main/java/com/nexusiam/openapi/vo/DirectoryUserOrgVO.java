package com.nexusiam.openapi.vo;

import com.nexusiam.common.tenant.TenantStamped;
import com.nexusiam.identity.entity.UserOrgEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 用户 ↔ 组织关系行。
 *
 * <p>关系表本身没有对外视图：控制台按单个用户查询其组织，走 {@code /users/{id}/orgs}。
 * 目录同步需要<b>全量关系</b>，逐用户查询会产生 N+1 次请求，因此此处提供扁平视图。</p>
 *
 * <p>{@code tenantCode} 由调度层回填（实现 {@link TenantStamped}）：关系表上的权威字段只有
 * {@code tenant_id}，编码需查租户表。</p>
 */
@Data
@Schema(description = "用户-组织关系")
public class DirectoryUserOrgVO implements TenantStamped {

    @Schema(description = "关系行 ID")
    private Long id;

    @Schema(description = "租户 ID，0 表示平台级")
    private Long tenantId;

    @Schema(description = "租户编码，平台级为 platform")
    private String tenantCode;

    @Schema(description = "用户 ID")
    private Long userId;

    @Schema(description = "组织 ID")
    private Long orgId;

    @Schema(description = "是否主组织")
    private Boolean primary;

    @Schema(description = "岗位")
    private String jobTitle;

    @Schema(description = "同人多组织时的排序")
    private Integer sortNo;

    @Schema(description = "绑定时间")
    private LocalDateTime createdAt;

    public static DirectoryUserOrgVO from(UserOrgEntity e) {
        DirectoryUserOrgVO vo = new DirectoryUserOrgVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setUserId(e.getUserId());
        vo.setOrgId(e.getOrgId());
        vo.setPrimary(e.getPrimaryFlag() != null && e.getPrimaryFlag() == 1);
        vo.setJobTitle(e.getJobTitle());
        vo.setSortNo(e.getSortNo());
        vo.setCreatedAt(e.getCreatedAt());
        return vo;
    }
}

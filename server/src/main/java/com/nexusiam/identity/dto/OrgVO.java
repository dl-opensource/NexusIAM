package com.nexusiam.identity.dto;

import com.nexusiam.common.tenant.TenantStamped;
import com.nexusiam.identity.entity.OrgEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

@Data
@Schema(description = "组织节点（含子树）")
public class OrgVO implements TenantStamped {

    private Long id;
    private Long tenantId;

    @Schema(description = "租户编码；开放 API 按 tenantId 回填，控制台接口不返回")
    private String tenantCode;

    private Long parentId;
    private String code;
    private String name;
    private String type;
    private String path;
    private Integer level;
    private Integer sortNo;
    private Long leaderUserId;
    private String phone;
    private String email;
    private String status;
    private String externalId;
    private Long idSourceId;
    private LocalDateTime createdAt;

    @Schema(description = "子组织，树形查询时填充")
    private List<OrgVO> children = new ArrayList<>();

    public static OrgVO from(OrgEntity e) {
        OrgVO vo = new OrgVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setParentId(e.getParentId());
        vo.setCode(e.getCode());
        vo.setName(e.getName());
        vo.setType(e.getType());
        vo.setPath(e.getPath());
        vo.setLevel(e.getLevel());
        vo.setSortNo(e.getSortNo());
        vo.setLeaderUserId(e.getLeaderUserId());
        vo.setPhone(e.getPhone());
        vo.setEmail(e.getEmail());
        vo.setStatus(e.getStatus());
        vo.setExternalId(e.getExternalId());
        vo.setIdSourceId(e.getIdSourceId());
        vo.setCreatedAt(e.getCreatedAt());
        return vo;
    }
}

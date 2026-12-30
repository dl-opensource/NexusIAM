package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "组织创建/更新请求")
public class OrgSaveRequest {

    @Schema(description = "父组织 ID，0 表示根节点")
    private Long parentId;

    @NotBlank(message = "组织编码不能为空")
    @Pattern(regexp = "^[A-Za-z0-9_-]{1,64}$", message = "组织编码只允许字母、数字、下划线与中划线")
    private String code;

    @NotBlank(message = "组织名称不能为空")
    @Size(max = 128)
    private String name;

    @Schema(description = "COMPANY/DIVISION/DEPARTMENT/TEAM")
    @Size(max = 16)
    private String type;

    private Integer sortNo;

    private Long leaderUserId;

    @Size(max = 32)
    private String phone;

    @Size(max = 128)
    private String email;

    @Schema(description = "ACTIVE/DISABLED")
    private String status;
}

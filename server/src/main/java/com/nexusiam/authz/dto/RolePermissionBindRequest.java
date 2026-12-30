package com.nexusiam.authz.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
@Schema(description = "角色权限绑定请求（全量替换）")
public class RolePermissionBindRequest {

    @NotNull(message = "权限 ID 列表不能为 null，清空请传空数组")
    @Schema(description = "绑定后的权限 ID 全集，缺少的绑定会被移除", requiredMode = Schema.RequiredMode.REQUIRED)
    private List<Long> permissionIds = new ArrayList<>();
}

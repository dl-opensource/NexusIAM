package com.nexusiam.openapi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * 应用开放 API 授权的保存请求（全量替换）。
 *
 * <p>全量替换而非增量追加：增量追加会使授权范围持续扩大且无法收回，
 * 界面展示的即最终生效的集合，删除一项才真正收回该授权。</p>
 */
@Data
@Schema(description = "应用开放 API 授权保存请求（全量替换）")
public class OpenApiGrantSaveRequest {

    @NotNull(message = "permissionCodes 不能为 null，清空请传空数组")
    @Schema(description = "授权给该应用的权限码全集，如 user:read、org:write；* 表示该应用可用全部开放接口",
            requiredMode = Schema.RequiredMode.REQUIRED)
    private List<String> permissionCodes = new ArrayList<>();
}

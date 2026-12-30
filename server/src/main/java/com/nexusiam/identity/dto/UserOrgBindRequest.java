package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import lombok.Data;

import java.util.List;

@Data
@Schema(description = "用户组织关系绑定请求")
public class UserOrgBindRequest {

    @Schema(description = "组织 ID 列表，传入即全量覆盖用户的多组织关系")
    @NotNull(message = "orgIds 不能为空")
    private List<Long> orgIds;

    @Schema(description = "主组织 ID，必须包含在 orgIds 中")
    private Long primaryOrgId;
}

package com.nexusiam.sso.federation.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.Data;

/**
 * 账号关联启停请求。
 *
 * <p>与上游身份源的状态码刻意不同：关联只有 ACTIVE / DISABLED，
 * 停用一条关联的含义是「暂时关掉这条登录路径」，可逆，不需要第三个状态。</p>
 */
@Data
@Schema(description = "账号关联状态变更")
public class UserLinkStatusRequest {

    @Schema(description = "目标状态", example = "DISABLED")
    @NotBlank(message = "状态不能为空")
    @Pattern(regexp = "ACTIVE|DISABLED", message = "status 只能是 ACTIVE 或 DISABLED")
    private String status;
}

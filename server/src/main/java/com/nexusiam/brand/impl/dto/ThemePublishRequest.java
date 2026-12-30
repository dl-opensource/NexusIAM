package com.nexusiam.brand.impl.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

/** 自建主题的发布 / 回滚 / 下架请求。version 为空表示最新草稿（回滚时必填）。 */
@Data
@Schema(description = "自建主题发布请求")
public class ThemePublishRequest {

    @NotBlank
    private String code;

    @Schema(description = "PLATFORM/TENANT，默认 TENANT；平台级只有平台管理员能操作")
    private String scope;

    private Integer version;

    @Size(max = 512)
    private String changeNote;
}
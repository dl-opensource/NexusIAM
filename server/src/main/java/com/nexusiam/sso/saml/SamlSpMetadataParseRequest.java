package com.nexusiam.sso.saml;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
@Schema(description = "解析 SP 元数据请求")
public class SamlSpMetadataParseRequest {

    @Schema(description = "SP 元数据 XML 原文")
    @NotBlank
    private String xml;

    @Schema(description = "true（默认）时把解析结果写回该 SP 配置；false 只做解析预览，不落库")
    private Boolean apply;
}

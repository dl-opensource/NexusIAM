package com.nexusiam.brand.impl.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

@Data
@Schema(description = "配置发布/回滚请求")
public class PublishRequest {

    @Schema(description = "指定发布的版本号；为空则发布最新草稿")
    private Integer version;

    @Schema(description = "发布说明")
    private String changeNote;
}

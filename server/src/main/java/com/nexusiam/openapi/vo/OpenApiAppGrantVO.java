package com.nexusiam.openapi.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/** 应用与其开放 API 授权的一行视图，供授权管理页使用。 */
@Data
@Schema(description = "应用开放 API 授权视图")
public class OpenApiAppGrantVO {

    private Long appId;

    private String code;

    private String name;

    private String protocol;

    private String status;

    private String clientId;

    @Schema(description = "当前授权码；含 * 表示全部")
    private List<String> permissionCodes = new ArrayList<>();

    @Schema(description = "该应用协议是否支持用访问令牌调用开放 API")
    private Boolean callable;
}

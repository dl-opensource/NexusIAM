package com.nexusiam.openapi.vo;

import lombok.Data;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

/** 自定义开放接口的管理视图。 */
@Data
public class OpenApiCustomVO {

    private Long id;

    private String code;

    /** 对外完整路径，{@code {method} /open/v1/custom/{code}}。 */
    private String path;

    private String name;

    private String description;

    private String method;

    private String operationCode;

    /** 绑定操作的名称；操作已下线时为空。 */
    private String operationName;

    private Map<String, Object> presetParams = new LinkedHashMap<>();

    private String permissionCode;

    private Integer sortNo;

    private String status;

    private String createdBy;

    private LocalDateTime createdAt;

    private LocalDateTime updatedAt;
}

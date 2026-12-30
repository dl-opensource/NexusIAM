package com.nexusiam.sso.proxy;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "反向代理路由分页检索条件")
public class ProxyRouteQuery extends PageQuery {

    @Schema(description = "FORWARD_AUTH / OAUTH2_PROXY")
    private String mode;

    @Schema(description = "ACTIVE / DISABLED")
    private String status;

    @Schema(description = "按受保护主机名精确过滤")
    private String matchHost;

    @Schema(description = "按路径前缀模糊过滤")
    private String matchPathPrefix;

    @Schema(description = "按关联应用过滤")
    private Long appId;
}

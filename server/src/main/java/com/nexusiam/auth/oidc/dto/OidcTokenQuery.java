package com.nexusiam.auth.oidc.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

import java.time.LocalDateTime;

/**
 * 令牌台账的查询条件。
 *
 * <p>{@code keyword} 由基类提供，在这里匹配登录名、应用名与 client_id 三者——
 * 管理员掌握的是姓名或系统名等描述性信息，而非主键。</p>
 *
 * <p>没有 {@code tenantId} 字段：租户一律由服务层从安全上下文取，
 * 绝不能让调用方在查询串里指定，否则就是一个跨租户读取的口子。</p>
 */
@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "OIDC 令牌台账查询条件")
public class OidcTokenQuery extends PageQuery {

    @Schema(description = "按应用过滤，nxi_app.id")
    private Long appId;

    @Schema(description = "按用户过滤，nxi_user.id。批量吊销与链路排查都从这里进")
    private Long userId;

    @Schema(description = "按登录名精确过滤")
    private String principalName;

    @Schema(description = "按 OAuth2 client_id 精确过滤")
    private String clientId;

    @Schema(description = "按授权类型过滤，如 authorization_code / refresh_token / client_credentials")
    private String grantType;

    @Schema(description = "按台账状态过滤，取值见 OidcTokenStatus")
    private String status;

    @Schema(description = "按吊销来源过滤，取值见 OidcRevokeSource")
    private String revokeSource;

    @Schema(description = "只看仍有效的授权")
    private Boolean liveOnly;

    @Schema(description = "起始时间（含），按台账创建时间")
    private LocalDateTime from;

    @Schema(description = "结束时间（不含）")
    private LocalDateTime to;
}

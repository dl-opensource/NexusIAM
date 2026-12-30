package com.nexusiam.sso.federation.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

/**
 * 上游身份提供方分页检索条件。
 */
@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "上游身份提供方检索条件")
public class UpstreamIdpQuery extends PageQuery {

    @Schema(description = "按类型过滤，如 OIDC/GITHUB/WECOM")
    private String type;

    @Schema(description = "按状态过滤：ACTIVE/INACTIVE")
    private String status;

    @Schema(description = "按账号关联策略过滤")
    private String accountLinkPolicy;

    @Schema(description = "只看登录页展示的（1）或不展示的（0）")
    private Integer showOnLoginPage;
}

package com.nexusiam.sso.federation.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

/**
 * 账号关联分页检索条件。
 */
@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "账号关联检索条件")
public class UserLinkQuery extends PageQuery {

    @Schema(description = "按本平台用户 ID 过滤")
    private Long userId;

    @Schema(description = "按上游身份提供方 ID 过滤")
    private Long idpId;

    @Schema(description = "按上游标识类型过滤，如 WECOM/GITHUB")
    private String providerType;

    @Schema(description = "按上游 openId 精确过滤")
    private String externalId;

    @Schema(description = "按状态过滤：ACTIVE/DISABLED")
    private String status;
}

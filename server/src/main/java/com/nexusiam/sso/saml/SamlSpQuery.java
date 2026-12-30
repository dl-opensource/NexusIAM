package com.nexusiam.sso.saml;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "SAML SP 分页检索条件")
public class SamlSpQuery extends PageQuery {

    @Schema(description = "SP entityID 精确匹配")
    private String entityId;

    @Schema(description = "ACS 绑定：POST/ARTIFACT")
    private String acsBinding;

    @Schema(description = "NameID 格式")
    private String nameIdFormat;

    @Schema(description = "ACTIVE/DISABLED")
    private String status;

    @Schema(description = "平台管理员可指定租户")
    private Long tenantId;
}

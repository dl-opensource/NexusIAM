package com.nexusiam.sso.cas.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "协议转换网关分页检索条件")
public class ProtocolBridgeQuery extends PageQuery {

    @Schema(description = "按下游应用过滤")
    private Long appId;

    @Schema(description = "按上游身份源过滤")
    private Long upstreamIdpId;

    @Schema(description = "下游协议 CAS/SAML2/OIDC/JWT")
    private String downstreamProtocol;

    @Schema(description = "上游协议 OIDC/SAML/CAS/LDAP...")
    private String upstreamProtocol;

    @Schema(description = "ACTIVE/DISABLED")
    private String status;

    @Schema(description = "平台管理员可指定租户，租户管理员忽略该参数")
    private Long tenantId;
}

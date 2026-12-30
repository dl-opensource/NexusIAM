package com.nexusiam.sso.cas.vo;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sso.cas.entity.ProtocolBridgeRecord;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Schema(description = "协议转换网关规则")
public class ProtocolBridgeVO {

    private Long id;
    private Long tenantId;
    private String name;
    private Long appId;

    @Schema(description = "下游应用名称，冗余回显便于前端展示")
    private String appName;

    @Schema(description = "下游应用协议")
    private String appProtocol;

    private Long upstreamIdpId;

    @Schema(description = "上游身份源编码，冗余回显")
    private String upstreamIdpCode;

    @Schema(description = "上游身份源名称，冗余回显")
    private String upstreamIdpName;

    private String downstreamProtocol;
    private String upstreamProtocol;

    @Schema(description = "claim 映射，原样回显")
    private Object claimMapping;

    private String status;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static ProtocolBridgeVO from(ProtocolBridgeRecord e) {
        ProtocolBridgeVO vo = new ProtocolBridgeVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setName(e.getName());
        vo.setAppId(e.getAppId());
        vo.setUpstreamIdpId(e.getUpstreamIdpId());
        vo.setDownstreamProtocol(e.getDownstreamProtocol());
        vo.setUpstreamProtocol(e.getUpstreamProtocol());
        vo.setStatus(e.getStatus());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());
        String mapping = e.getClaimMapping();
        vo.setClaimMapping(mapping == null || mapping.isBlank() ? null : JsonUtils.toMap(mapping));
        return vo;
    }
}

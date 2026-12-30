package com.nexusiam.sso.cas.vo;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sso.cas.entity.CasServiceRecord;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

@Data
@Schema(description = "CAS 服务配置")
public class CasServiceVO {

    private Long id;
    private Long tenantId;
    private String name;
    private String serviceUrlPattern;
    private String protocolVersion;
    private String logoutUrl;

    @Schema(description = "属性释放白名单：字符串数组或 Map<CAS属性名, 源属性名>")
    private Object attributeRelease;

    @Schema(description = "允许的 pgtUrl 白名单")
    private List<String> allowedProxies;

    @Schema(description = "是否对断言签名。新建/更新一律为 false（CAS 无响应签名机制，开启会被拒绝）；"
            + "为 true 只可能是历史遗留数据，不产生任何签名")
    private Boolean signAssertion;
    private String status;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static CasServiceVO from(CasServiceRecord e) {
        CasServiceVO vo = new CasServiceVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setName(e.getName());
        vo.setServiceUrlPattern(e.getServiceUrlPattern());
        vo.setProtocolVersion(e.getProtocolVersion());
        vo.setLogoutUrl(e.getLogoutUrl());
        vo.setAllowedProxies(JsonUtils.toStringList(e.getAllowedProxies()));
        vo.setSignAssertion(e.getSignAssertion() != null && e.getSignAssertion() == 1);
        vo.setStatus(e.getStatus());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());
        String release = e.getAttributeRelease();
        if (release == null || release.isBlank()) {
            vo.setAttributeRelease(List.of());
        } else if (release.trim().startsWith("[")) {
            vo.setAttributeRelease(JsonUtils.toStringList(release));
        } else {
            vo.setAttributeRelease(JsonUtils.toMap(release));
        }
        return vo;
    }
}

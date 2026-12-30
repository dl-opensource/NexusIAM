package com.nexusiam.app.vo;

import com.nexusiam.app.entity.AppEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Schema(description = "应用信息（不含任何密钥明文）")
public class AppVO {

    private Long id;
    private Long tenantId;
    private String code;
    private String name;
    private String description;
    private String protocol;
    private String logo;
    private String homeUrl;
    private String category;
    private Integer sortNo;
    private Boolean visibleInPortal;
    private String clientId;
    private Long samlSpId;
    private Long casServiceId;
    private String authorizationMode;
    private String ssoInitiation;
    private Long mfaPolicyId;
    private Boolean provisioningEnabled;
    private String status;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;
    private String createdBy;
    private String updatedBy;

    public static AppVO from(AppEntity e) {
        AppVO vo = new AppVO();
        copy(e, vo);
        return vo;
    }

    public static void copy(AppEntity e, AppVO vo) {
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setCode(e.getCode());
        vo.setName(e.getName());
        vo.setDescription(e.getDescription());
        vo.setProtocol(e.getProtocol());
        vo.setLogo(e.getLogo());
        vo.setHomeUrl(e.getHomeUrl());
        vo.setCategory(e.getCategory());
        vo.setSortNo(e.getSortNo());
        vo.setVisibleInPortal(intToBool(e.getVisibleInPortal(), true));
        vo.setClientId(e.getClientId());
        vo.setSamlSpId(e.getSamlSpId());
        vo.setCasServiceId(e.getCasServiceId());
        vo.setAuthorizationMode(e.getAuthorizationMode());
        vo.setSsoInitiation(e.getSsoInitiation());
        vo.setMfaPolicyId(e.getMfaPolicyId());
        vo.setProvisioningEnabled(intToBool(e.getProvisioningEnabled(), false));
        vo.setStatus(e.getStatus());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());
        vo.setCreatedBy(e.getCreatedBy());
        vo.setUpdatedBy(e.getUpdatedBy());
    }

    private static Boolean intToBool(Integer value, boolean defaultValue) {
        return value == null ? defaultValue : value == 1;
    }
}

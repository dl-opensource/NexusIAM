package com.nexusiam.app.vo;

import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.common.tenant.TenantStamped;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Schema(description = "应用列表项（轻量视图，供门户与列表页使用）")
public class AppListVO implements TenantStamped {

    private Long id;
    private Long tenantId;

    @Schema(description = "租户编码；开放 API 按 tenantId 回填，控制台接口不返回")
    private String tenantCode;

    private String code;
    private String name;
    private String protocol;
    private String status;
    private String logo;
    private String homeUrl;
    private String category;
    private Integer sortNo;
    private Boolean visibleInPortal;
    private String clientId;
    private String authorizationMode;
    private String ssoInitiation;
    /**
     * 是否开启了账号同步（下游 SCIM 开通）。
     *
     * <p>列表里带上它，前端才能只给「真会推送」的应用显示「开通日志」入口：
     * 没开的应用点进去永远是一张空表，那会被误读成「推送全失败了」。</p>
     */
    private Boolean provisioningEnabled;
    private LocalDateTime updatedAt;

    public static AppListVO from(AppEntity e) {
        AppListVO vo = new AppListVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setCode(e.getCode());
        vo.setName(e.getName());
        vo.setProtocol(e.getProtocol());
        vo.setStatus(e.getStatus());
        vo.setLogo(e.getLogo());
        vo.setHomeUrl(e.getHomeUrl());
        vo.setCategory(e.getCategory());
        vo.setSortNo(e.getSortNo());
        vo.setVisibleInPortal(e.getVisibleInPortal() == null || e.getVisibleInPortal() == 1);
        vo.setClientId(e.getClientId());
        vo.setAuthorizationMode(e.getAuthorizationMode());
        vo.setSsoInitiation(e.getSsoInitiation());
        vo.setProvisioningEnabled(e.getProvisioningEnabled() != null && e.getProvisioningEnabled() == 1);
        vo.setUpdatedAt(e.getUpdatedAt());
        return vo;
    }
}

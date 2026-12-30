package com.nexusiam.identity.dto;

import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.support.SubjectIdentity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;

@Data
@Schema(description = "租户信息")
public class TenantVO {

    private Long id;
    private String code;
    private String name;
    private String displayName;
    /** 租户类型，取值见 {@link SubjectIdentity#TYPES}。 */
    private String tenantType;
    /** 登记号码的证件类型，取值见 {@link SubjectIdentity#CREDENTIAL_TYPES}。 */
    private String credentialType;
    /** 主体登记号码，含义由 {@link #credentialType} 决定；null 表示未登记。 */
    private String socialCreditCode;
    /** 登记全称（营业执照/登记证书上的名称），与 {@link #name} 可以不同。 */
    private String legalName;
    private String status;
    private String plan;
    private String defaultLocale;
    private String domain;
    private String contactName;
    private String contactEmail;
    private String contactPhone;
    private Boolean isDefault;
    private Boolean federationEnabled;
    /** 用户数配额，0 表示不限。 */
    private Integer maxUsers;
    /** 应用数配额，0 表示不限。 */
    private Integer maxApps;
    /** 存储量配额（字节），0 表示不限。用量在 {@code /tenants/{id}/stats} 里，列表不逐行算。 */
    private Long maxStorageBytes;
    /** 接口速率配额（每分钟请求数），0 表示不限。 */
    private Integer maxApiRpm;
    private LocalDateTime expireAt;
    /**
     * 到期时间已过。
     *
     * <p>与 {@code status} 独立：状态可能仍是 {@code ACTIVE}，而服务已经不可用。
     * 界面必须把两件事分开展示，否则一行「活跃」会把一整片 403 解释成「系统坏了」。
     */
    private Boolean expired;
    /** 距到期还有多少天（向下取整，当天到期为 0）；负数表示已过期多少天；null 表示不设到期。 */
    private Long daysToExpire;
    /**
     * 租户门户根地址：{@code {nexusiam.base-url}/t/{code}}。
     *
     * <p>由后端下发而非前端自行拼接：基址、路径前缀（{@code /t/}）与不拼接的条件
     * （平台租户、编码不合法）只在一处定义，邮件链接与页面复制的地址因此一致。
     * 前端自行拼接 {@code "/t/" + code} 在网关附加前缀或多域名部署时会得到错误地址且无错误提示。</p>
     *
     * <p>只在 {@code TenantService} 里填：{@link #from(TenantEntity)} 是静态的、拿不到基址。</p>
     */
    private String portalUrl;
    private String remark;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static TenantVO from(TenantEntity e) {
        TenantVO vo = new TenantVO();
        vo.setId(e.getId());
        vo.setCode(e.getCode());
        vo.setName(e.getName());
        vo.setDisplayName(e.getDisplayName());
        vo.setTenantType(e.getTenantType());
        vo.setCredentialType(e.getCredentialType());
        vo.setSocialCreditCode(e.getSocialCreditCode());
        vo.setLegalName(e.getLegalName());
        vo.setStatus(e.getStatus());
        vo.setPlan(e.getPlan());
        vo.setDefaultLocale(e.getDefaultLocale());
        vo.setDomain(e.getDomain());
        vo.setContactName(e.getContactName());
        vo.setContactEmail(e.getContactEmail());
        vo.setContactPhone(e.getContactPhone());
        vo.setIsDefault(intToBool(e.getIsDefault()));
        vo.setFederationEnabled(intToBool(e.getFederationEnabled()));
        vo.setMaxUsers(e.getMaxUsers());
        vo.setMaxApps(e.getMaxApps());
        vo.setMaxStorageBytes(e.getMaxStorageBytes());
        vo.setMaxApiRpm(e.getMaxApiRpm());
        LocalDateTime expireAt = e.getExpireAt();
        LocalDateTime now = LocalDateTime.now();
        vo.setExpireAt(expireAt);
        vo.setExpired(expireAt != null && !expireAt.isAfter(now));
        /*
         * 只计算一次 now，两个字段才共用同一基准。分别取两次时，处于到期秒附近的行
         * 可能出现 expired=false 而 daysToExpire=-1 的矛盾结果。
         */
        vo.setDaysToExpire(expireAt == null ? null : ChronoUnit.DAYS.between(now, expireAt));
        vo.setRemark(e.getRemark());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());
        return vo;
    }

    private static Boolean intToBool(Integer v) {
        return v != null && v == 1;
    }
}

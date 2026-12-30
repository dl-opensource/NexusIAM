package com.nexusiam.sso.federation.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

/**
 * 上游身份提供方详情。
 *
 * <p>{@code config} 里的凭据键一律以 {@code ******} 掩码返回，密文本身也不出这一层；
 * {@code secretFields} 单独告诉前端哪些凭据键已经有值，避免它把掩码当成「未配置」。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Schema(description = "上游身份提供方")
public class UpstreamIdpVO {

    private Long id;
    private Long tenantId;
    private String code;
    private String name;
    private String type;
    private String typeLabel;
    private String logo;
    private String icon;

    @Schema(description = "脱敏后的协议参数")
    private Map<String, Object> config;

    @Schema(description = "已配置了值的凭据键名列表")
    private List<String> secretFields;

    @Schema(description = "是否已配置任何凭据")
    private boolean secretConfigured;

    private Map<String, String> attributeMapping;
    private String accountLinkPolicy;
    private Boolean autoProvision;
    private Long targetOrgId;

    @Schema(description = "组织落地模式：OFF/FIRST_ONLY/FOLLOW/PRIMARY_ONLY", example = "FIRST_ONLY")
    private String orgLandingMode;

    @Schema(description = "部门标识按哪个身份源的 external_id 反查组织")
    private Long orgSourceId;

    @Schema(description = "上游返回体里部门标识的 claim 点路径；解不出组织时回落到 targetOrgId，"
            + "不会因此拒绝登录，所以这里没有开关可配")
    private String orgClaimPath;

    private List<String> defaultRoles;
    @Schema(description = "可信邮箱域名白名单，仅 AUTO_BY_EMAIL 下生效；以 . 开头表示含子域")
    private List<String> trustedEmailDomains;
    private Boolean jitEnabled;
    private Boolean showOnLoginPage;
    private Integer sortNo;
    private String buttonText;
    private String buttonColor;
    private String status;
    private LocalDateTime lastUsedAt;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;
    private String createdBy;

    @Schema(description = "管理员需要在上游应用登记的回调地址")
    private String redirectUri;

    @Schema(description = "发起联邦登录的地址")
    private String authorizeUrl;

    @Schema(description = "本平台的 SP entityID，仅 type=SAML 时有值；必须逐字填进上游 IdP 的 Audience/接收方", example = "https://iam.example.com/sso/upstream/corp/saml")
    private String spEntityId;

    @Schema(description = "本平台 SP 元数据的相对地址，仅 type=SAML 时有值；上游 IdP 导入该地址即可，无需手工填写 entityID 与 ACS", example = "/sso/upstream/corp/saml/metadata?tenant=acme")
    private String spMetadataUrl;

    @Schema(description = "已建立的账号关联数")
    private Long linkCount;
}

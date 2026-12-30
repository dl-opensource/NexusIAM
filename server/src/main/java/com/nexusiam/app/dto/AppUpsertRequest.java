package com.nexusiam.app.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.List;
import java.util.Map;

@Data
@Schema(description = "应用创建/更新请求")
public class AppUpsertRequest {

    @Schema(description = "归属租户 ID，<b>只在创建时生效</b>。留空 = 归当前租户；填 0 = 创建平台级应用 —— "
            + "平台级应用天然可以调用「目录同步」(`/open/v1/directory/**`)，不需要额外授权；"
            + "普通租户应用则需由平台管理员在「开放 API 授权」里按数据集勾上 directory:<数据集>:read"
            + "（通配 `*` 不包含它们）。"
            + "填其它租户 ID 需要平台管理员身份，否则回 3005；更新时忽略本字段（归属不随更新改变）",
            example = "0")
    private Long tenantId;

    @Schema(description = "应用编码，租户内唯一", example = "crm-web")
    @NotBlank
    @Size(max = 64)
    @Pattern(regexp = "^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$",
            message = "应用编码只能包含字母、数字、下划线与中划线，且以字母或数字开头")
    private String code;

    @Schema(description = "应用名称")
    @NotBlank
    @Size(max = 128)
    private String name;

    @Schema(description = "描述")
    @Size(max = 512)
    private String description;

    @Schema(description = "协议：OIDC/SAML2/CAS/JWT/PROXY/FORWARD_AUTH/OAUTH2_PROXY/API")
    @NotBlank
    @Size(max = 16)
    private String protocol;

    @Schema(description = "Logo 地址或资产 ID")
    @Size(max = 512)
    private String logo;

    @Schema(description = "应用主页，门户点击跳转")
    @Size(max = 512)
    private String homeUrl;

    @Size(max = 64)
    private String category;

    @Schema(description = "门户排序值，越小越靠前")
    private Integer sortNo;

    @Schema(description = "是否在门户展示")
    private Boolean visibleInPortal;

    @Schema(description = "自定义 client_id，留空则自动生成 nxi_ 前缀随机值")
    @Size(max = 128)
    @Pattern(regexp = "^[A-Za-z0-9._-]{0,128}$", message = "client_id 只能包含字母、数字、点、下划线与中划线")
    private String clientId;

    private Long samlSpId;

    private Long casServiceId;

    @Schema(description = "授权模式：EXPLICIT/POLICY/ALL")
    @Size(max = 16)
    private String authorizationMode;

    @Schema(description = "SSO 发起方：SP/IDP/BOTH")
    @Size(max = 16)
    private String ssoInitiation;

    private Long mfaPolicyId;

    private Boolean provisioningEnabled;

    @Schema(description = "SCIM 下游开通参数")
    private Map<String, Object> provisioningConfig;

    @Schema(description = "协议参数。只有 OIDC / OAUTH2_PROXY / API 会读它：grantTypes、scopes、"
            + "clientAuthenticationMethods、accessTokenTtlSeconds、refreshTokenTtlSeconds、"
            + "authorizationCodeTtlSeconds、deviceCodeTtlSeconds、requireProofKey、"
            + "requireAuthorizationConsent、idTokenExtraClaims、accessTokenExtraClaims、"
            + "redirectUris、postLogoutRedirectUris、backchannelLogoutUri、frontchannelLogoutUri、subSource；"
            + "SAML2 / CAS / JWT / PROXY / FORWARD_AUTH 存了不生效")
    private Map<String, Object> config;

    @Schema(description = "回调地址白名单。必须是完整的具体地址：授权服务器按完整字符串精确匹配，"
            + "*.example.com 形式的通配项在注册 OIDC 客户端时会被剔掉，"
            + "剔完为空又选了授权码模式则直接拒绝保存")
    private List<@NotBlank @Size(max = 512) String> redirectUris;

    @Schema(description = "登出后回跳地址白名单")
    private List<@NotBlank @Size(max = 512) String> postLogoutRedirectUris;

    @Schema(description = "后端通道登出端点（OIDC Back-Channel Logout 1.0）。平台向它 POST 一张签过名的"
            + "登出令牌，由应用服务端清掉本地会话；留空表示该应用不参与后端通道登出。"
            + "注意这不是 postLogoutRedirectUris：后者是登出完成后把浏览器送回哪儿的回跳白名单，"
            + "本项是「通知谁登出」的端点。不接受通配地址。传 null 表示保留已存值，传空串表示清空。")
    @Size(max = 512)
    private String backchannelLogoutUri;

    @Schema(description = "前端通道登出端点。平台让浏览器直接访问它，应用据此清掉本地会话；"
            + "留空时回落到应用主页并挂 nexusiam_logout=1，应用不认这个参数就什么也不会发生。"
            + "不接受通配地址。传 null 表示保留已存值，传空串表示清空。")
    @Size(max = 512)
    private String frontchannelLogoutUri;

    @Schema(description = "OIDC 令牌 sub 的取值来源：ID（数据库主键，默认）/ UUID / EMAIL。"
            + "只有 OIDC / OAUTH2_PROXY / API 生效，其余协议存了不生效也不会被保存。"
            + "选 EMAIL 时：没有邮箱的用户回落到 UUID，UUID 也没有再回落到数据库主键；"
            + "本租户存在重复邮箱则直接拒绝保存——两个用户共用一个 sub，"
            + "接入方按 sub 索引本地账号时会认错人。改动它会让接入方已有的账号关联失效。"
            + "传 null 表示保留已存值，传空串表示清空（即回到默认的 ID）。")
    @Size(max = 16)
    private String subSource;

    @Schema(description = "本应用协议端点的每分钟请求上限（令牌、内省、吊销、授权、设备码）。"
            + "0 表示不限；租户级配额仍然同时生效，两道是「与」的关系——先撞哪道就按哪道拒。"
            + "存在的意义是让异常接入方仅耗尽其自身额度，而不占用整个租户的 API 配额。"
            + "传 null 表示保留已存值，传 0 表示清空（回到不限）。", example = "600")
    @Min(0)
    @Max(1_000_000)
    private Integer rateLimitRpm;
}

package com.nexusiam.app.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.util.List;

/**
 * 应用侧接入指引：把「对面那个系统该怎么配」一次给全。
 *
 * <p><b>刻意不含 client_secret。</b>密钥只在创建与轮换的那一次响应里出现，服务端存的是哈希，
 * 之后任何接口都取不回明文。这里只给一个「有没有签发过密钥」的布尔位，让界面能区分
 * 「公共客户端本来就没有」与「机密客户端的密钥你已经关掉了那个弹窗」——两者的下一步动作不同。</p>
 */
@Data
@Schema(description = "应用接入指引：权威端点地址、已登记的协议参数、应用侧配置步骤与排查顺序")
public class AppOnboardingVO {

    private Long appId;
    private String code;
    private String name;
    private String protocol;

    @Schema(description = "OAuth2 客户端 ID；SAML2 / CAS / JWT / 代理类协议不注册客户端，此处为空")
    private String clientId;

    @Schema(description = "是否签发过客户端密钥。true 但明文已丢失时只能轮换，服务端取不回明文")
    private boolean secretIssued;

    @Schema(description = "是否为公共客户端（客户端认证方式只含 none）：没有密钥，安全性全靠 PKCE")
    private boolean publicClient;

    @Schema(description = "OIDC issuer；非 OIDC 家族为空")
    private String issuer;

    @Schema(description = "按协议给出的端点地址，顺序即接入时的阅读顺序")
    private List<Endpoint> endpoints;

    @Schema(description = "已登记的回调地址白名单，应用侧必须逐字一致")
    private List<String> redirectUris;

    @Schema(description = "已登记的登出回跳白名单")
    private List<String> postLogoutRedirectUris;

    private List<String> scopes;
    private List<String> grantTypes;
    private List<String> clientAuthenticationMethods;
    private Boolean requireProofKey;
    private Boolean requireAuthorizationConsent;

    @Schema(description = "应用侧配置步骤，按顺序执行")
    private List<Step> steps;

    @Schema(description = "已经配错时的排查顺序")
    private List<String> troubleshooting;

    @Schema(description = "可直接复制的接入片段；SAML / CAS / 代理类协议没有可复制的请求片段，此处为空")
    private List<Snippet> snippets;

    @Schema(description = "接入前还缺的前置条件，例如 SAML 应用还没绑定 SP 记录")
    private List<String> blockers;

    @Data
    @Schema(description = "一个端点地址")
    public static class Endpoint {
        private String label;
        private String url;

        @Schema(description = "这个地址是给谁用的、怎么用；没有说明的地址容易被填错位置")
        private String note;
    }

    @Data
    @Schema(description = "一条接入步骤")
    public static class Step {
        private String title;
        private String detail;
    }

    @Data
    @Schema(description = "一段可复制的接入代码")
    public static class Snippet {
        private String key;
        private String label;
        private String code;
    }
}
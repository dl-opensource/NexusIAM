package com.nexusiam.app.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * JWT 直发令牌。令牌只在这一刻返回一次，平台不留存它的明文（与客户端密钥同一条纪律）。
 *
 * <p>除 {@code token} 之外的字段都是<b>给接入方对账用的</b>：{@code keyId} 让对面去 JWKS 里找对那一把公钥，
 * {@code expiresIn} 让前端能显示倒计时而不必解析载荷，{@code jti} 是这条签发在审计里的句柄 ——
 * 报障时拿它比对日志，不必把令牌本身贴进工单。</p>
 */
@Data
@Schema(description = "JWT 直发令牌与验签所需的元数据")
public class JwtDirectTokenVO {

    @Schema(description = "签好的紧凑序列化 JWT（header.payload.signature）")
    private String token;

    @Schema(description = "令牌类型，恒为 JWT")
    private String tokenType;

    @Schema(description = "签发者，与发现文档里的 issuer 逐字相同")
    private String issuer;

    @Schema(description = "受众，取应用编码（不是 client_id：JWT 协议没有注册客户端）")
    private String audience;

    @Schema(description = "主体标识，取值档位由应用的 sub 来源配置决定")
    private String subject;

    @Schema(description = "签名密钥的 kid，接入方据此在 JWKS 里选公钥")
    private String keyId;

    @Schema(description = "签名算法：RS256 / ES256 / ES384 / SM2")
    private String algorithm;

    @Schema(description = "签发时刻")
    private LocalDateTime issuedAt;

    @Schema(description = "失效时刻")
    private LocalDateTime expiresAt;

    @Schema(description = "有效期（秒）")
    private long expiresIn;

    @Schema(description = "令牌唯一标识，同时写进审计明细")
    private String jti;
}

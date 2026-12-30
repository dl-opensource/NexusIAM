package com.nexusiam.sso.federation.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

/**
 * {@code FIRST_LOGIN_MANUAL} 策略下，用户用本平台口令证明身份后建立关联的请求。
 *
 * <p>{@code linkToken} 由回调流程签发，存 Redis、TTL 10 分钟、一次性消费，
 * 里面绑定了「是哪个上游、哪个外部标识」，因此攻击者无法用它把任意账号关到任意上游身份上。</p>
 */
@Data
@Schema(description = "联邦登录后的账号绑定请求")
public class LinkAccountRequest {

    @Schema(description = "本平台用户名或邮箱")
    @NotBlank(message = "用户名不能为空")
    private String username;

    @Schema(description = "本平台口令")
    @NotBlank(message = "口令不能为空")
    private String password;

    @Schema(description = "回调流程签发的一次性绑定令牌")
    @NotBlank(message = "linkToken 不能为空")
    private String linkToken;
}

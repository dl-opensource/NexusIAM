package com.nexusiam.auth.oidc.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Builder;
import lombok.Getter;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 令牌明文的<b>一次性</b>回显。
 *
 * <p>台账里只有 SHA-256（{@code nxi_oidc_token_record} 六个 {@code *_hash} 列，
 * DDL 上那条注释写的就是「令牌明文一律不落库」）。明文唯一的来源是 SAS 自己的
 * {@code oauth2_authorization}，它把令牌值明文存在 BLOB 列里——但清理任务默认 7 天就删它，
 * 台账留 180 天。<b>所以这个 VO 天生只能覆盖当前仍存活的那一小部分授权</b>，
 * 历史行的明文在物理上不可恢复，{@link #notice} 负责把这件事如实告诉调用方。</p>
 *
 * <p><b>刻意不加 {@code @Data}、不加 {@code @ToString}。</b>Lombok 生成的 {@code toString()}
 * 会把每一个字段拼进去，一旦有人 {@code log.info("{}", vo)} 或者异常消息里带上它，
 * 一批仍然有效的 Bearer 令牌就进了日志文件——那是比这个功能本身严重得多的事故。
 * 不生成 {@code toString} 的话，默认落到 {@code Object.toString()}，只打印类名和 identity hash。
 * 同理，本类的字段也<b>不得</b>被写进审计明细：审计里只放类型与指纹。</p>
 */
@Getter
@Builder
@Schema(description = "令牌明文的一次性回显；只包含授权服务器上仍然存在的令牌")
public class OidcTokenRevealVO {

    public static final String TYPE_ACCESS_TOKEN = "ACCESS_TOKEN";
    public static final String TYPE_REFRESH_TOKEN = "REFRESH_TOKEN";
    public static final String TYPE_ID_TOKEN = "ID_TOKEN";
    public static final String TYPE_AUTHORIZATION_CODE = "AUTHORIZATION_CODE";
    public static final String TYPE_DEVICE_CODE = "DEVICE_CODE";
    public static final String TYPE_USER_CODE = "USER_CODE";

    private final String authorizationId;
    private final String clientId;
    private final String appName;
    private final String principalName;
    private final String status;

    @Schema(description = "拿到的令牌；授权行已被清理时为空表，不是 null")
    private final List<RevealedToken> tokens;

    @Schema(description = "为什么有些（或全部）令牌拿不到。没有异常时为 null")
    private final String notice;

    /**
     * 一个被回显的令牌。
     *
     * <p>{@code invalidated} 与 {@code expired} 必须给出：SAS 里被作废的令牌<b>行还在、值也还在</b>，
     * 不加这两个标志，管理员会取得一个已失效的令牌却判定它可用，
     * 调用接口收到 401 后误判本功能异常。</p>
     */
    @Getter
    @Builder
    @Schema(description = "单个令牌的明文与其当前状态")
    public static class RevealedToken {

        @Schema(description = "令牌种类，取值见 OidcTokenRevealVO 的 TYPE_* 常量")
        private final String type;

        @Schema(description = "种类的中文名。由后端给出，前端不再维护一份映射，避免两侧不一致")
        private final String label;

        @Schema(description = "令牌明文。只在这一个响应里存在：不落库、不进缓存、不写日志、不进审计明细")
        private final String value;

        @Schema(description = "SHA-256 的前 16 位，与台账列表里的指纹同一段算法，用于核对是不是同一个令牌")
        private final String fingerprint;

        private final LocalDateTime issuedAt;
        private final LocalDateTime expiresAt;

        @Schema(description = "是否已被作废（吊销、授权码被消费、刷新时被轮换掉）")
        private final boolean invalidated;

        @Schema(description = "是否已过有效期")
        private final boolean expired;
    }
}

package com.nexusiam.auth.oidc.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * OIDC 令牌授权台账 {@code nxi_oidc_token_record}：一次授权一行，按 {@code authorization_id} UPSERT。
 *
 * <p>本表存在的原因是 {@code oauth2_authorization} 无法回答两个治理问题：「该用户当前持有哪些有效令牌」
 * 与「该应用名下还有哪些未过期」。那张表只有 {@code PRIMARY KEY (id)}，{@code principal_name} 无索引，
 * 六个令牌值都是不可索引的 BLOB，而 {@code OAuth2AuthorizationService} 只有
 * {@code save/remove/findById/findByToken} 四个方法，没有 {@code findByPrincipalName}。
 * 因此「按用户批量吊销」在结构上无法实现，本表提供缺失的索引。</p>
 *
 * <p>两个刻意的选择：</p>
 * <ul>
 *   <li><b>只存令牌的 SHA-256 哈希，绝不存明文值。</b>{@code oauth2_authorization} 存明文是因为 SAS 需要
 *       按值反查；这里只需要「按一个令牌值定位到一条记录」，哈希即可满足，且 {@code CHAR(64)} 可以建索引，
 *       BLOB 不能。</li>
 *   <li><b>{@code user_id} 是权威主体键，{@code principal_name} 只做展示。</b>SAS 用登录名填
 *       {@code principal_name}，而登录名可改、可复用（{@code SecurityConfig} 把 {@code sub} 改成数字主键
 *       正是这个原因）。按用户批量吊销与单点登出反查都必须走 {@code user_id}，否则用户改名后即静默失配。</li>
 * </ul>
 *
 * <p>表没有 {@code deleted} 列：它按保留期物理清理，不做软删，因此也不需要函数式唯一键。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_oidc_token_record")
public class OidcTokenRecordEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    /** 0 表示平台级：内置客户端（{@code nexusiam-console}）没有对应的应用行。 */
    private Long tenantId;

    /** {@code oauth2_authorization.id}，唯一键。 */
    private String authorizationId;

    /** {@code nxi_app.id}；内置客户端为 null。 */
    private Long appId;

    /** OAuth2 client_id。<b>不是</b> SAS 内部主键 {@code oauth2_registered_client.id}（那是一个 UUID）。 */
    private String clientId;

    /** 冗余应用名：应用被删后台账仍要可读，否则管控页面上只剩一串数字。 */
    private String appName;

    /** 权威主体键。{@code client_credentials} 没有用户，为 null。 */
    private Long userId;

    /**
     * SAS 的 {@code principal_name}，仅展示。
     *
     * <p>{@code client_credentials} 下它是 <b>client_id 而不是用户名</b>——SAS 拿客户端认证令牌的
     * {@code getName()} 填这一列。任何把它当用户名去查 {@code nxi_user} 的代码都会查错人。</p>
     */
    private String principalName;

    private String grantType;

    /** 授权同意的 scope，逗号连接。 */
    private String scopes;

    /** 签发时的 IAM 会话，把「登录」与「令牌」串起来。 */
    private String sessionId;

    private String ip;
    private String userAgent;

    /** 首跳的 {@code X-Trace-Id}。后续各跳各有各的 trace，全程靠 {@code authorizationId} 串。 */
    private String traceId;

    private String authorizationCodeHash;
    private String accessTokenHash;
    private String refreshTokenHash;
    private String idTokenHash;
    private String deviceCodeHash;
    private String userCodeHash;

    private LocalDateTime consentAt;
    private LocalDateTime codeIssuedAt;
    private LocalDateTime codeConsumedAt;
    private LocalDateTime tokenIssuedAt;
    private LocalDateTime lastRefreshedAt;

    /** 刷新次数。刷新是轮换不是吊销，因此单独计数，见 {@code OidcTokenPhases.TOKEN_REFRESHED}。 */
    private Integer refreshCount;

    private LocalDateTime revokedAt;
    private String revokedBy;
    private String revokedReason;

    /** 取值见 {@code OidcRevokeSource}。这一列决定 {@code /userinfo} 是否拦截。 */
    private String revokeSource;

    /** access 与 refresh 到期时间的较大者。 */
    private LocalDateTime expiresAt;

    /** 取值见 {@code OidcTokenStatus}。 */
    private String status;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
}

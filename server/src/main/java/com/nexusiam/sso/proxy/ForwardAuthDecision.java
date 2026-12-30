package com.nexusiam.sso.proxy;

import lombok.Builder;
import lombok.Data;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Forward Auth 判定结果。判定端点（{@code /forward-auth/verify}、{@code /oauth2/auth}）
 * 与离线试算端点（{@code POST /api/v1/proxy-routes/{id}/simulate}）共用同一个
 * {@link ForwardAuthEvaluator}，产出的都是本对象——这样试算结果与真实行为不可能漂移。
 */
@Data
@Builder(toBuilder = true)
public class ForwardAuthDecision {

    /** 判定通过 */
    public static final String ALLOWED = "ALLOWED";
    /** 会话有效、按 oauth2-proxy /oauth2/auth 语义放行（未匹配到路由时仅做登录态断言） */
    public static final String ALLOWED_NO_ROUTE = "ALLOWED_NO_ROUTE";
    /** 未认证（无会话或会话已失效） */
    public static final String NO_SESSION = "NO_SESSION";
    /** 未找到覆盖该 host + path 的启用路由，判定失败关闭（fail-closed） */
    public static final String NO_ROUTE = "NO_ROUTE";
    /** 无会话且跨租户命中多条路由，无法确定租户，拒绝猜测 */
    public static final String AMBIGUOUS_ROUTE = "AMBIGUOUS_ROUTE";
    /** 主体已被锁定 / 注销 */
    public static final String PRINCIPAL_DISABLED = "PRINCIPAL_DISABLED";
    /** 角色白名单未命中（任一命中即可，全部未命中才拒绝） */
    public static final String ROLE_REQUIRED = "ROLE_REQUIRED";
    /** scope / 权限白名单未命中 */
    public static final String SCOPE_REQUIRED = "SCOPE_REQUIRED";
    /**
     * 应用授权模式（{@code authorization_mode}）不允许该主体访问路由关联的应用。
     *
     * <p>与 {@link #ROLE_REQUIRED} / {@link #SCOPE_REQUIRED} 分开一个码：前两者是
     * 「这条路由要求什么」，这个是「这个人能不能进这个应用」，排查与处置完全不同——
     * 后者要去「应用授权」加一行，不是改路由的白名单。</p>
     */
    public static final String APP_NOT_GRANTED = "APP_NOT_GRANTED";

    private boolean allowed;

    /** 应该返回给网关的 HTTP 状态码：200（verify）/ 202（oauth2/auth）/ 401 / 403 */
    private int httpStatus;

    /** 机器可读原因码，见本类常量 */
    private String reasonCode;

    /** 人类可读原因，会同时写进 {@code X-Auth-Denied-Message} 与试算结果 */
    private String reasonMessage;

    /** 未认证时应该跳去的登录 URL，写进 {@code X-Auth-Request-Redirect} */
    private String loginRedirectUrl;

    /** 命中的路由，可能为 null（NO_ROUTE / AMBIGUOUS_ROUTE） */
    private ProxyRouteEntity route;

    /** 仅当 reasonCode = AMBIGUOUS_ROUTE 时非空：最高优先级上跨租户并列命中的路由 */
    @Builder.Default
    private List<ProxyRouteEntity> ambiguousCandidates = new ArrayList<>();

    /**
     * 判定通过时注入上游的头。
     * <b>只有 allowed == true 时才非空</b>——这些头是可信身份断言，绝不能在被拒时泄漏半个字段。
     */
    @Builder.Default
    private Map<String, String> headers = new LinkedHashMap<>();

    @Builder.Default
    private List<String> matchedRoles = new ArrayList<>();

    @Builder.Default
    private List<String> missingRoles = new ArrayList<>();

    @Builder.Default
    private List<String> matchedScopes = new ArrayList<>();

    @Builder.Default
    private List<String> missingScopes = new ArrayList<>();

    /** 判定明细，用于「为什么放行 / 为什么拒绝」的可解释性展示 */
    @Builder.Default
    private List<String> evaluationPath = new ArrayList<>();

    /** 租户来源：SESSION（会话主体）/ HOST_LOOKUP（无会话时按 host 全租户唯一命中）/ UNKNOWN */
    private String tenantResolution;

    private Long tenantId;

    /** 是否按 oauth2-proxy /oauth2/auth 的会话探测语义判定 */
    private boolean sessionProbeMode;

    public boolean isDenied() {
        return !allowed;
    }

    public boolean isUnauthenticated() {
        return NO_SESSION.equals(reasonCode);
    }
}

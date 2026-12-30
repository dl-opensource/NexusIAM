package com.nexusiam.common.tenant;

import java.util.Optional;

/**
 * 按 OAuth2/OIDC 的 {@code client_id} 反查应用所属租户。由 app 模块实现。
 *
 * <p>接口置于 common 而非 app：唯一消费方 {@code TenantResolveFilter} 是运行在 Spring Security 链
 * 之前的 servlet 过滤器，必须位于 common；common 反向 import app 会与 app 对 common 的依赖形成环。
 * 与 {@link TenantResolver}（接口在 common/tenant、实现在 identity/service）同一范式。
 *
 * <p>协议端点在 {@code TenantResolveFilter.isInternalPath} 里是 {@code tenantBypass = true}，
 * 租户由各自的认证机制决定：SAML 由 {@code SamlIdpService} 用 {@code app.getTenantId()} 查授权，
 * OIDC 则需要在 {@code /oauth2/authorize} 上按 {@code client_id} 反查应用租户，否则同一域名下不同
 * 租户的应用跳登录都会落到默认租户。</p>
 */
public interface AppTenantDirectory {

    /**
     * {@code client_id} 对应的应用属于哪个租户；查不到返回 empty。
     *
     * <p>empty <b>刻意</b>合并两种情形：client_id 未注册，以及应用存在但无归属租户。调用方处置相同
     * ——回落域名/默认租户，由 Spring Authorization Server 拒绝非法客户端。这与
     * {@code TenantResolveFilter.Resolution} 必须区分「没有租户信号」与「显式指名却解析不出来」相反：
     * 租户编码是面向用户的显式信号，静默降级会造成隔离漏洞；client_id 只是查表键，查不到交协议层报错。</p>
     */
    Optional<Long> tenantIdOfClient(String clientId);

    /**
     * {@code client_id} 对应的应用本身：归属租户 + 应用标识 + 授权模式。
     *
     * <p>一并返回授权模式：OIDC 授权端点的 {@code app_grant} 判定就在拿到 {@code client_id} 时发生
     * （{@code OidcTenantIsolationProvider}），只回租户 id 会让判定方再查一次应用，
     * 使「租户等值」与「授权模式」读到两个不同时刻的快照。</p>
     *
     * <p>查不到同样返回 empty，语义与 {@link #tenantIdOfClient} 一致。</p>
     */
    Optional<AppRef> appOfClient(String clientId);

    /**
     * 应用 id 对应的归属租户；查不到返回 empty。
     *
     * <p>与 {@link #tenantIdOfClient} 是同一个问题的两个键。会话登记拿到的是 {@code appId}
     * （{@code SessionPort.RegisterRequest} 里没有 client_id），而它要判断这次登录是不是
     * 跨租户联邦——没有这个方法就只能让 session 模块去 import app 的 mapper。</p>
     */
    Optional<Long> tenantIdOfApp(Long appId);

    /**
     * 应用在协议端点上的最小投影。
     *
     * @param tenantId          应用所属租户
     * @param appId             应用 id
     * @param code              应用编码；PDP 的资源名是 {@code app:<code>}，所以必须带上
     * @param authorizationMode {@code EXPLICIT} / {@code POLICY} / {@code ALL}，可能为空（按默认处理）
     */
    record AppRef(Long tenantId, Long appId, String code, String authorizationMode) {
    }
}

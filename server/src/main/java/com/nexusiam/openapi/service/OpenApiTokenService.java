package com.nexusiam.openapi.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.support.AppProtocol;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.service.TenantService;
import com.nexusiam.openapi.support.OpenApiPrincipal;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.stereotype.Service;

import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 开放 API 的令牌认证：将访问令牌解析为应用与租户。
 *
 * <p><b>不能复用 {@code MachineCredentialFilter}</b>：该通道校验的是 NHI 的 API Key
 * 与 Agent 断言，本平台签发的 OIDC 访问令牌在其中属于未知凭据。
 * 开放 API 使用的是后者：应用用 client_credentials（或授权码）换取 access_token，
 * 携带其调用接口，服务端据此反查应用与租户。</p>
 *
 * <p><b>租户不可由调用方声明</b>：{@code X-Tenant-Code} 仅表示调用方意图，
 * 令牌签名对应的 client_id 才是身份。此处用 client_id 反查 {@code nxi_app}，
 * 取 {@code nxi_app.tenant_id} 作为唯一租户来源；请求头与令牌中的 {@code tenant_id}
 * 仅用于一致性校验，不一致直接返回 403，否则任何应用都可凭一个请求头读取其他租户的数据。</p>
 *
 * <p>签名验证使用授权服务器自身的 {@code JWKSource}，因此密钥轮换与停用旧密钥自动生效；
 * 不缓存 decoded 结果：令牌本身无状态，缓存会将已过期状态保留在内存中。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class OpenApiTokenService {

    private static final String STATUS_ACTIVE = "ACTIVE";
    private static final String CLAIM_SCOPE = "scope";
    private static final String CLAIM_CLIENT_ID = "client_id";
    private static final String CLAIM_TENANT_ID = "tenant_id";

    private final ObjectProvider<JWKSource<SecurityContext>> jwkSourceProvider;
    private final AppMapper appMapper;
    private final JdbcTemplate jdbcTemplate;

    @Value("${nexusiam.issuer:}")
    private String configuredIssuer;

    @Value("${nexusiam.base-url:http://localhost:8080}")
    private String baseUrl;

    /**
     * 延迟解析的签名校验器。
     *
     * <p>JWKSource 由 {@code SecurityConfig} 生产，而本服务的过滤器又由 {@code SecurityConfig}
     * 注入，直接构造注入会形成启动即失败的循环依赖，因此使用 {@link ObjectProvider}，
     * 首次请求时才获取。此时容器已启动完毕，取得的是同一份密钥源。</p>
     */
    private volatile JwtDecoder decoder;

    public OpenApiPrincipal authenticate(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            throw new BizException(ErrorCode.UNAUTHENTICATED, "缺少访问令牌，请在 Authorization 头中携带 Bearer access_token");
        }
        Jwt jwt;
        try {
            jwt = decoder().decode(rawToken.trim());
        } catch (JwtException | IllegalArgumentException e) {
            // 不将底层异常文本返回调用方：其会暴露密钥 ID、算法等内部信息
            log.debug("open api token rejected: {}", e.getMessage());
            throw new BizException(ErrorCode.TOKEN_INVALID, "访问令牌无效或已过期");
        }
        Set<String> scopes = scopesOf(jwt);
        if (scopes.isEmpty()) {
            // id_token 与访问令牌同样由本平台签发、同样带 aud=client_id，唯一稳定的区别是 scope：
            // 不拦截该条时，id_token 可作为 API 凭据使用，而其用途仅为前端渲染用户信息。
            // scope 为空最常见的成因不是令牌类型错误，而是换令牌时未传 scope：
            // client_credentials 只把本次请求的 scope 写入令牌，不继承应用登记的值，
            // 因此错误文案需给出可直接使用的修正方式。
            throw new BizException(ErrorCode.TOKEN_INVALID,
                    "该令牌不是访问令牌（缺少 scope 声明）。请确认拿到的是 /oauth2/token 的 access_token，"
                            + "并在换令牌时显式传 scope 参数，例如 grant_type=client_credentials&scope=openid，"
                            + "取值必须是该应用登记过的");
        }
        String clientId = resolveClientId(jwt);
        if (clientId == null) {
            throw new BizException(ErrorCode.TOKEN_INVALID, "令牌中缺少可识别的 client_id");
        }
        AppEntity app = findApp(clientId);
        assertAppUsable(app, clientId);
        Long tenantId = app.getTenantId();
        if (tenantId == null) {
            throw new BizException(ErrorCode.TENANT_NOT_FOUND, "应用未绑定租户: " + clientId);
        }
        Object tokenTenant = jwt.getClaim(CLAIM_TENANT_ID);
        if (tokenTenant != null && !String.valueOf(tenantId).equals(String.valueOf(tokenTenant))) {
            // 用户令牌会带 tenant_id；其与应用所属租户不一致表明属于跨租户场景，
            // 放行即允许 A 租户的应用使用 B 租户用户的令牌读取 B 的数据
            throw new BizException(ErrorCode.TENANT_FORBIDDEN, "令牌所属租户与应用所属租户不一致");
        }
        String tenantCode = requireActiveTenantCode(tenantId);
        return new OpenApiPrincipal(tenantId, tenantCode, app.getId(), app.getCode(), app.getName(),
                app.getClientId(), app.getProtocol(), scopes);
    }

    private AppEntity findApp(String clientId) {
        return appMapper.selectOne(new LambdaQueryWrapper<AppEntity>()
                .eq(AppEntity::getClientId, clientId)
                .orderByDesc(AppEntity::getId)
                .last("LIMIT 1"));
    }

    private void assertAppUsable(AppEntity app, String clientId) {
        if (app == null) {
            throw new BizException(ErrorCode.CLIENT_NOT_FOUND, "client_id 未注册: " + clientId);
        }
        if (!STATUS_ACTIVE.equalsIgnoreCase(String.valueOf(app.getStatus()))) {
            throw new BizException(ErrorCode.FORBIDDEN, "应用已停用，无法调用开放 API: " + app.getCode());
        }
        AppProtocol protocol;
        try {
            protocol = AppProtocol.parse(app.getProtocol());
        } catch (RuntimeException e) {
            protocol = null;
        }
        if (protocol == null || !protocol.requiresClientCredential()) {
            // SAML2 / CAS / PROXY / FORWARD_AUTH 应用不签发也不携带可校验的客户端凭据，
            // 允许其调用开放 API 会使协议类型校验失效
            throw new BizException(ErrorCode.PROTOCOL_UNSUPPORTED,
                    "该应用协议不支持开放 API 调用，请使用 API / OIDC / OAUTH2_PROXY 应用");
        }
    }

    /**
     * 应用所属租户的编码与可用状态。
     *
     * <p>平台级（{@code tenant_id = 0}）必须在查表之前放行：{@code nxi_tenant} 中<b>没有</b>
     * 这一行（平台不是真实租户，见 {@code DataBootstrap}），按普通租户查询只会得到
     * {@code TENANT_NOT_FOUND}。平台级应用是目录同步的主准入路径（另一条是按数据集授予
     * {@code directory:<数据集>:read}），缺少该分支时平台级应用会在认证阶段被判定为租户不存在，
     * 整组接口不可达。</p>
     *
     * <p>平台级不参与停用与到期：没有可修改状态的租户行，其恒为可用。</p>
     *
     * <p><b>到期必须在此判定，不能只依赖 {@code TenantResolveFilter}。</b>过滤器解析租户的顺序是
     * {@code X-Tenant-Code} 头 → {@code /t/} 路径 → 协议端点的 {@code client_id} → 域名 → 默认租户，
     * 而开放 API 的正常用法是应用携带令牌访问平台域名、不带任何租户信号，因此过滤器判定的是
     * <b>默认租户</b>的到期，不是该令牌所属租户的到期。归属租户在本方法才确定。
     * 缺少此处判定时，到期对开放 API 仅间接生效：需等 {@code TenantExpiryTask}
     * 将状态改为已挂起（默认间隔一小时，扫描报错时更长），在此之前整组接口仍可用。</p>
     */
    private String requireActiveTenantCode(Long tenantId) {
        if (tenantId == TenantContext.PLATFORM_TENANT_ID) {
            return TenantService.PLATFORM_TENANT_CODE;
        }
        try {
            Map<String, Object> row = jdbcTemplate.queryForMap(
                    "SELECT code, status, expire_at FROM nxi_tenant WHERE id = ? AND deleted = 0", tenantId);
            /*
             * 到期排在状态之前，与 TenantResolveFilter 顺序一致、原因相同：
             * 到期会被任务自动置为已挂起，两个条件同时成立；先判状态时，
             * 全部到期都表现为租户已停用，而续期恢复与人工解封是两种不同的处置。
             */
            LocalDateTime expireAt = asLocalDateTime(row.get("expire_at"));
            if (expireAt != null && !expireAt.isAfter(LocalDateTime.now())) {
                throw new BizException(ErrorCode.TENANT_EXPIRED, "租户已到期: " + row.get("code"));
            }
            String status = String.valueOf(row.get("status"));
            if (!STATUS_ACTIVE.equalsIgnoreCase(status)) {
                throw new BizException(ErrorCode.TENANT_FORBIDDEN, "租户已停用: " + row.get("code"));
            }
            return String.valueOf(row.get("code"));
        } catch (EmptyResultDataAccessException e) {
            throw new BizException(ErrorCode.TENANT_NOT_FOUND, "租户不存在: " + tenantId);
        }
    }

    /**
     * JDBC 返回值到本地时间的适配。MySQL 驱动返回 {@code Timestamp}，而 {@code LocalDateTime}
     * 是单测与更换驱动时常见的形态，两种均接受；其余类型按没有到期处理而非已到期，
     * 驱动类型变更不应使整个平台的接口不可用，且该列缺失时语义本为不限期。
     */
    private static LocalDateTime asLocalDateTime(Object value) {
        if (value instanceof LocalDateTime time) {
            return time;
        }
        if (value instanceof Timestamp timestamp) {
            return timestamp.toLocalDateTime();
        }
        return null;
    }

    private String resolveClientId(Jwt jwt) {
        String fromClaim = jwt.getClaimAsString(CLAIM_CLIENT_ID);
        if (hasText(fromClaim)) {
            return fromClaim.trim();
        }
        List<String> audience = jwt.getAudience();
        if (audience != null && !audience.isEmpty() && hasText(audience.get(0))) {
            return audience.get(0).trim();
        }
        String subject = jwt.getSubject();
        return hasText(subject) ? subject.trim() : null;
    }

    private Set<String> scopesOf(Jwt jwt) {
        Object raw = jwt.getClaim(CLAIM_SCOPE);
        Set<String> scopes = new LinkedHashSet<>();
        if (raw instanceof Collection<?> collection) {
            collection.forEach(item -> {
                if (item != null && !String.valueOf(item).isBlank()) {
                    scopes.add(String.valueOf(item).trim());
                }
            });
        } else if (raw instanceof String text) {
            for (String item : text.split("[,\\s]+")) {
                if (!item.isBlank()) {
                    scopes.add(item.trim());
                }
            }
        }
        return scopes;
    }

    private JwtDecoder decoder() {
        JwtDecoder current = decoder;
        if (current != null) {
            return current;
        }
        synchronized (this) {
            if (decoder == null) {
                JWKSource<SecurityContext> jwkSource = jwkSourceProvider.getIfAvailable();
                if (jwkSource == null) {
                    throw new BizException(ErrorCode.INTERNAL_ERROR, "签名密钥尚未就绪");
                }
                NimbusJwtDecoder nimbus = (NimbusJwtDecoder)
                        OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
                String issuer = effectiveIssuer();
                if (issuer != null) {
                    OAuth2TokenValidator<Jwt> validator = JwtValidators.createDefaultWithIssuer(issuer);
                    nimbus.setJwtValidator(validator);
                }
                decoder = nimbus;
            }
            return decoder;
        }
    }

    /** 与 {@code SecurityConfig.effectiveIssuer()} 保持逐字一致，否则令牌中的 iss 校验失败。 */
    private String effectiveIssuer() {
        if (configuredIssuer != null && !configuredIssuer.isBlank()) {
            return configuredIssuer;
        }
        return baseUrl == null ? null : baseUrl.replaceAll("/+$", "");
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}

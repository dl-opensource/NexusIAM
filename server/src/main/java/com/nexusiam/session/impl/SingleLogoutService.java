package com.nexusiam.session.impl;

import com.nexusiam.app.support.AppProtocol;
import com.nexusiam.auth.oidc.OidcSubjectResolver;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * 单点登出（SLO）。
 *
 * <p>BACK_CHANNEL：按 OIDC Back-Channel Logout 1.0 为<b>每个收件客户端单独</b>签发一张 logout_token，
 * POST 到它自己登记的 backchannel_logout_uri；FRONT_CHANNEL：返回一组按应用协议推导出的浏览器
 * 登出地址，由前端逐个加载。会话登录过哪些应用来自 Redis 索引 {@code nexusiam:session:apps:<id>}，
 * 索引缺失时回落到令牌台账与 {@code oauth2_authorization} 反查。</p>
 *
 * <p>登出令牌用平台 JWKS 中的非对称签名密钥签发，与 id_token 同源，因此 RP 从
 * {@code /oauth2/jwks} 取公钥即可验签；对称签名要求把签名密钥交给每一个接入应用，
 * 而该密钥同时能伪造任意用户的登出令牌。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SingleLogoutService {

    public static final String MODE_BACK_CHANNEL = "BACK_CHANNEL";
    public static final String MODE_FRONT_CHANNEL = "FRONT_CHANNEL";
    /** 登出事件键。缺少该键时，RP 无法区分登出令牌与 id_token。 */
    private static final String EVENT_BACKCHANNEL = "http://schemas.openid.net/event/backchannel-logout";

    /** 注册客户端 client_settings 里可能出现的后端通道登出地址键名（OIDC 注册参数名与 SAS 内部写法）。 */
    private static final List<String> BACK_CHANNEL_URI_KEYS = List.of(
            "backchannel_logout_uri", "settings.client.backchannel-logout-uri", "backchannelLogoutUri");
    /** 同上，前端通道登出地址。 */
    private static final List<String> FRONT_CHANNEL_URI_KEYS = List.of(
            "frontchannel_logout_uri", "settings.client.frontchannel-logout-uri", "frontchannelLogoutUri");
    /** {@code nxi_app.jwt_config} 里的键名，与 {@code AppService} 的 CFG_* 命名风格一致。 */
    private static final String CFG_BACK_CHANNEL_URI = "backchannelLogoutUri";
    private static final String CFG_FRONT_CHANNEL_URI = "frontchannelLogoutUri";
    /** 该应用令牌里 {@code sub} 的取值来源；登出令牌的 {@code sub} 必须与之同值。 */
    private static final String CFG_SUB_SOURCE = "subSource";

    private final SessionProperties properties;
    private final SessionRedisStore redisStore;
    /** 与 {@code /oauth2/jwks} 同源：签名与验签使用同一份密钥，RP 取到的公钥必然匹配。 */
    private final JWKSource<SecurityContext> jwkSource;
    private final JdbcTemplate jdbcTemplate;
    private final OidcSubjectResolver subjectResolver;
    /** 开关与模式取自命中策略，不是全局配置——策略页上这两个字段必须能够关闭单点登出。 */
    private final SessionPolicyService policyService;

    @Value("${nexusiam.base-url:http://localhost:8080}")
    private String baseUrl;

    @Value("${nexusiam.issuer:}")
    private String issuer;

    private final HttpClient httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(3))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @Data
    @Builder
    public static class LogoutTarget {
        private Long appId;
        private String appName;
        /** 归一化后的协议名（{@link AppProtocol}），无法识别时保留库里的原值 */
        private String protocol;
        /** 收件方的 OAuth2 client_id；SAML / CAS 应用没有，因此不会收到 OIDC 登出令牌 */
        private String clientId;
        /** BACK_CHANNEL 回调地址 */
        private String backChannelUrl;
        /** FRONT_CHANNEL 页面地址 */
        private String frontChannelUrl;
        /**
         * 该应用配置的 sub 来源（已归一化，恒非 null）。
         *
         * <p>sub 按应用可配后，「一个 subject 字符串用于所有 target」不再成立：
         * 同一个用户可能同时登录过一个 ID 档应用和一个 UUID 档应用，两张登出令牌的 sub 必须
         * 各自与该应用签发的 id_token 同值，否则 RP 按 sub 索引本地会话时无法命中，
         * 单点登出静默失效，而通知结果仍显示为成功。</p>
         */
        private String subSource;
    }

    @Data
    @Builder
    public static class SloResult {
        private String mode;
        /** 成功通知到的应用数 */
        private int notifiedApps;
        private List<LogoutTarget> targets;
        private List<String> frontChannelUrls;
        /** 通知失败的应用。与成功计数分开记：一个 RP 不可达不能中断其余 RP 的通知。 */
        private List<String> failures;
        /** 有意跳过的应用：没有本协议可用的登出端点，或该协议根本不走 OIDC 登出令牌。 */
        private List<String> skipped;
    }

    public List<LogoutTarget> resolveTargets(long tenantId, String sessionId, String principalName) {
        Set<Long> appIds = new LinkedHashSet<>(redisStore.appsOf(sessionId));
        appIds.addAll(appIdsFromAuthorization(tenantId, sessionId, principalName));
        List<LogoutTarget> targets = new ArrayList<>();
        for (Long appId : appIds) {
            LogoutTarget target = buildTarget(tenantId, appId);
            if (target != null) {
                targets.add(target);
            }
        }
        return targets;
    }

    private LogoutTarget buildTarget(long tenantId, Long appId) {
        Map<String, Object> app = queryApp(tenantId, appId);
        if (app.isEmpty()) {
            return null;
        }
        String rawProtocol = stringOf(app.get("protocol"));
        AppProtocol protocol = protocolOrNull(rawProtocol);
        String name = stringOf(app.get("name"));
        String homeUrl = stringOf(app.get("home_url"));
        String clientId = stringOf(app.get("client_id"));
        Map<String, Object> protocolConfig = JsonUtils.toMap(stringOf(app.get("jwt_config")));
        String backChannel = null;
        String frontChannel = null;
        if (protocol == AppProtocol.SAML2) {
            Object spId = app.get("saml_sp_id");
            if (spId instanceof Number number) {
                Map<String, Object> sp = queryOne(
                        "SELECT name, slo_url, acs_url FROM nxi_saml_sp WHERE id = ? AND tenant_id = ? AND deleted = 0",
                        number.longValue(), tenantId);
                // SP 元数据里登记的 SingleLogoutService 地址就是 SAML 的登出端点，浏览器与服务端走同一个
                backChannel = stringOf(sp.get("slo_url"));
                frontChannel = backChannel;
                if (name == null) {
                    name = stringOf(sp.get("name"));
                }
            }
        } else if (protocol == AppProtocol.CAS) {
            Object serviceId = app.get("cas_service_id");
            if (serviceId instanceof Number number) {
                Map<String, Object> service = queryOne(
                        "SELECT name, logout_url FROM nxi_cas_service WHERE id = ? AND tenant_id = ? AND deleted = 0",
                        number.longValue(), tenantId);
                // CAS 的 /logout 本身即浏览器端点
                backChannel = stringOf(service.get("logout_url"));
                frontChannel = backChannel;
                if (name == null) {
                    name = stringOf(service.get("name"));
                }
            }
        } else {
            Map<String, Object> clientSettings = clientSettingsOf(clientId);
            backChannel = firstNonBlank(uriOf(clientSettings, BACK_CHANNEL_URI_KEYS),
                    stringOf(protocolConfig.get(CFG_BACK_CHANNEL_URI)));
            frontChannel = firstNonBlank(uriOf(clientSettings, FRONT_CHANNEL_URI_KEYS),
                    stringOf(protocolConfig.get(CFG_FRONT_CHANNEL_URI)));
        }
        if (isBlank(frontChannel)) {
            // home_url 是应用自身的门户主页（DDL 注释：用于门户点击跳转），协议中立，
            // 因此对任何协议都是合法兜底；附带标记参数，由应用自行决定是否清理本地会话
            frontChannel = isBlank(homeUrl) ? null : appendLogoutParam(homeUrl);
        }
        backChannel = isBlank(backChannel) ? null : backChannel;
        if (backChannel == null && frontChannel == null) {
            return null;
        }
        return LogoutTarget.builder()
                .appId(appId)
                .appName(name == null ? "app:" + appId : name)
                .protocol(protocol == null ? rawProtocol : protocol.name())
                .clientId(isBlank(clientId) ? null : clientId)
                .backChannelUrl(backChannel)
                .frontChannelUrl(frontChannel)
                // protocolConfig 在上面已无条件读取（两个登出端点也取自它），因此这一步不产生额外查询
                .subSource(OidcSubjectResolver.normalize(stringOf(protocolConfig.get(CFG_SUB_SOURCE))))
                .build();
    }

    /**
     * 注册客户端的 client_settings。
     *
     * <p><b>刻意不读 {@code post_logout_redirect_uris}。</b>那一列是 OIDC RP-Initiated Logout 的
     * 登出完成后浏览器回跳地址，不是登出端点：用作后端通道回调地址会把登出令牌
     * POST 到应用的登录回调页；用作前端通道地址会让 SAML / CAS 应用的浏览器访问一个
     * 它从未登记过的 OIDC 地址。内置客户端的这一列被 {@code DataBootstrap} 填成平台自身的
     * base-url，通知会发往平台自己。未登记登出端点即视为不存在，不得用其它列推断。</p>
     */
    private Map<String, Object> clientSettingsOf(String clientId) {
        if (isBlank(clientId)) {
            return Map.of();
        }
        Map<String, Object> row = queryOne(
                "SELECT client_settings FROM oauth2_registered_client WHERE client_id = ?", clientId);
        return JsonUtils.toMap(stringOf(row.get("client_settings")));
    }

    private static String uriOf(Map<String, Object> settings, List<String> keys) {
        for (String key : keys) {
            String value = stringOf(settings.get(key));
            if (!isBlank(value)) {
                return value.trim();
            }
        }
        return null;
    }

    /** 库里的 protocol 可能是历史写法（SAML）或非法值；无法识别时按「没有协议专属端点」处理。 */
    private static AppProtocol protocolOrNull(String raw) {
        try {
            return AppProtocol.parse(raw);
        } catch (BizException e) {
            log.debug("无法识别的应用协议，按通用规则处理: {}", raw);
            return null;
        }
    }

    private String appendLogoutParam(String url) {
        return url + (url.contains("?") ? "&" : "?") + "nexusiam_logout=1";
    }

    /**
     * Redis 的 {@code sessionApps} 索引缺失时，反查该用户授权过哪些应用。
     *
     * <p><b>台账优先，{@code oauth2_authorization} 兜底。</b>{@code nxi_oidc_token_record}
     * 按 {@code (tenant_id, user_id)} 建有索引，且 {@code user_id} 是不变的主键；
     * {@code oauth2_authorization.principal_name} <b>无索引</b>（每次查询都是全表扫描），
     * 且是<b>可改可复用的登录名</b>——{@code SecurityConfig} 将令牌的 {@code sub} 由登录名改为数字主键
     * 即出于该原因。用户改名后按登录名反查会静默失配，SLO 通知不到任何应用。</p>
     *
     * <p><b>兜底 SQL 必须经 {@code oauth2_registered_client} 两跳中转。</b>
     * {@code registered_client_id} 存的是 {@code oauth2_registered_client.id}，即
     * {@code OidcClientRegistrar} 用 {@code CodecUtils.uuid()} 生成的 SAS 内部主键，
     * 形如 {@code 5a19cea99cf1403eb0564c4c07bae62f}；而 {@code nxi_app.client_id} 是
     * {@code nexusiam-console} 这样的字符串。直接写
     * {@code JOIN nxi_app ON nxi_app.client_id = oauth2_authorization.registered_client_id}
     * 时两者永不相等，JOIN 命中数恒为 0，回落路径始终返回空集合，
     * 且该路径静默降级、不报错、不留日志，外部表现仅为部分应用收不到登出通知。</p>
     */
    private Set<Long> appIdsFromAuthorization(long tenantId, String sessionId, String principalName) {
        Set<Long> ids = new LinkedHashSet<>();
        ids.addAll(appIdsFromLedger(tenantId, sessionId));
        if (!ids.isEmpty()) {
            return ids;
        }
        if (principalName == null || principalName.isBlank()) {
            return ids;
        }
        try {
            List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                    "SELECT DISTINCT rc.client_id FROM oauth2_authorization a "
                            + "JOIN oauth2_registered_client rc ON rc.id = a.registered_client_id "
                            + "WHERE a.principal_name = ? LIMIT 200", principalName);
            for (Map<String, Object> row : rows) {
                Object clientId = row.get("client_id");
                if (clientId == null) {
                    continue;
                }
                Map<String, Object> app = queryOne(
                        "SELECT id FROM nxi_app WHERE tenant_id = ? AND client_id = ? AND deleted = 0",
                        tenantId, String.valueOf(clientId));
                Object appId = app.get("id");
                if (appId instanceof Number number) {
                    ids.add(number.longValue());
                }
            }
        } catch (Exception e) {
            log.debug("回退查询会话应用失败: {}", e.getMessage());
        }
        return ids;
    }

    /**
     * 从令牌台账反查该用户授权过的应用。
     *
     * <p>用 {@code jdbcTemplate} 而非注入台账的 mapper：本类对所有外部表
     * （{@code oauth2_registered_client}、{@code nxi_app}、{@code nxi_saml_sp}、{@code nxi_cas_service}）
     * 均为直连查询，且 {@code session} 包不依赖 {@code auth} 的任何类型，
     * 不应为一个回落查询新增模块依赖方向。</p>
     */
    private Set<Long> appIdsFromLedger(long tenantId, String sessionId) {
        Set<Long> ids = new LinkedHashSet<>();
        if (sessionId == null || sessionId.isBlank()) {
            return ids;
        }
        try {
            Map<String, Object> session = queryOne("SELECT user_id FROM nxi_session WHERE id = ?", sessionId);
            if (!(session.get("user_id") instanceof Number userId)) {
                return ids;
            }
            for (Map<String, Object> row : jdbcTemplate.queryForList(
                    "SELECT DISTINCT app_id FROM nxi_oidc_token_record "
                            + "WHERE tenant_id = ? AND user_id = ? AND app_id IS NOT NULL LIMIT 200",
                    tenantId, userId.longValue())) {
                if (row.get("app_id") instanceof Number appId) {
                    ids.add(appId.longValue());
                }
            }
        } catch (Exception e) {
            // 台账表可能尚未建立（升级中的库），或该查询本身无结果：由回落路径接手
            log.debug("从令牌台账反查会话应用失败: {}", e.getMessage());
        }
        return ids;
    }

    private Map<String, Object> queryApp(long tenantId, Long appId) {
        if (appId == null) {
            return Map.of();
        }
        return queryOne("SELECT id, name, protocol, home_url, client_id, jwt_config, saml_sp_id, cas_service_id "
                + "FROM nxi_app WHERE id = ? AND (tenant_id = ? OR tenant_id = 0) AND deleted = 0", appId, tenantId);
    }

    private Map<String, Object> queryOne(String sql, Object... args) {
        try {
            List<Map<String, Object>> rows = jdbcTemplate.queryForList(sql, args);
            return rows.isEmpty() ? Map.of() : rows.get(0);
        } catch (Exception e) {
            log.debug("SLO 元数据查询失败: {}", e.getMessage());
            return Map.of();
        }
    }

    // ==================== 登出令牌 ====================

    /**
     * 一张已签发的登出令牌。{@code jti} 单独携带，用于让通知日志与 RP 侧记录对应，
     * 而不必把令牌值写进日志——它是一张能登出该用户的凭据。
     */
    private record LogoutToken(String value, String jti) {
    }

    /**
     * 按 OIDC Back-Channel Logout 1.0 §2 签发一张登出令牌。
     *
     * <p><b>一个收件客户端一张。</b>{@code aud} 必须是该令牌收件 RP 的 client_id：
     * 全场共用一张（或把 aud 写成签发者、会话 id、应用主键）时，从任一 RP 获取的令牌都能
     * 重放到另一个 RP 并被接受，攻击者可任选应用、任选用户强制登出。</p>
     *
     * @param audienceClientId 收件方的 OAuth2 client_id，不能为空
     * @param subject          原样写进 {@code sub}，本方法不做任何解析。调用方必须给出与
     *                         <b>该应用</b>的 id_token 同值的 sub —— sub 来源按应用可配后，
     *                         它不再恒等于数字主键（生产路径由 {@link #subjectFor} 解析）
     */
    public String buildLogoutToken(long tenantId, String sessionId, String subject, String audienceClientId) {
        return mintLogoutToken(tenantId, sessionId, subject, audienceClientId).value();
    }

    private LogoutToken mintLogoutToken(long tenantId, String sessionId, String subject, String audienceClientId) {
        if (isBlank(audienceClientId)) {
            throw new IllegalArgumentException("登出令牌必须指定收件客户端的 client_id 作为 aud");
        }
        Instant now = Instant.now();
        String jti = CodecUtils.uuid();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(effectiveIssuer())
                .subject(subject)
                .audience(audienceClientId)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(Math.max(30, properties.getLogoutTokenTtlSeconds()))))
                .jwtID(jti)
                // sub 与 sid 同时给出：RP 按任一字段索引本地会话均可命中
                .claim("sid", sessionId)
                .claim("tenantId", tenantId)
                // events 是登出令牌区别于 id_token 的唯一标志，值必须是空 JSON 对象；
                // 刻意不放 nonce——登出令牌中出现 nonce 即构成 id_token 冒充
                .claim("events", Map.of(EVENT_BACKCHANNEL, Map.of()))
                .build();
        JWK signingKey = signingKey();
        JWSAlgorithm algorithm = algorithmOf(signingKey);
        JWSHeader header = new JWSHeader.Builder(algorithm)
                .keyID(signingKey.getKeyID())
                .type(JOSEObjectType.JWT)
                .build();
        SignedJWT jwt = new SignedJWT(header, claims);
        try {
            jwt.sign(signerOf(signingKey));
        } catch (JOSEException e) {
            throw new IllegalStateException("登出令牌签名失败: kid=" + signingKey.getKeyID()
                    + ", alg=" + algorithm, e);
        }
        log.debug("已签发登出令牌: aud={}, jti={}, kid={}", audienceClientId, jti, signingKey.getKeyID());
        return new LogoutToken(jwt.serialize(), jti);
    }

    /**
     * 平台 JWKS 里的签名密钥：只取带私钥、用途为签名（或未声明用途）的那一把非对称 JWK。
     * 与 {@code /oauth2/jwks} 发布的是同一个 {@link JWKSource}，因此 RP 必然能在其中找到验签公钥。
     */
    private JWK signingKey() {
        List<JWK> candidates;
        try {
            candidates = jwkSource.get(new JWKSelector(new JWKMatcher.Builder()
                    .keyUses(KeyUse.SIGNATURE, null)
                    .privateOnly(true)
                    .build()), null);
        } catch (JOSEException e) {
            throw new IllegalStateException("读取平台签名密钥失败: " + e.getMessage(), e);
        }
        for (JWK candidate : candidates) {
            if (algorithmOf(candidate) != null) {
                return candidate;
            }
        }
        throw new IllegalStateException("JWKS 里没有可用于签发登出令牌的非对称签名密钥，"
                + "请先生成并激活一把 RSA 或 EC 密钥");
    }

    /**
     * 该 JWK 对应的非对称签名算法；对称密钥（{@code kty=oct}）一律返回 {@code null}。
     *
     * <p>后端通道登出的安全前提：HS256 要求 RP 持有本服务的签名密钥才能验签，而该密钥同时可为任意
     * 用户伪造登出令牌。因此本次签名失败时记录一条失败并继续通知其余 RP，不退回对称签名。</p>
     */
    private static JWSAlgorithm algorithmOf(JWK jwk) {
        // JWK#getAlgorithm() 的静态类型是 nimbus 的基类 Algorithm，不能直接当 JWSAlgorithm 返回。
        // 平台 JWKS 的两个构造点（JwkSourceFactory#toNimbusJwk、SecurityConfig 的进程内回落密钥）
        // 放入的都是真正的 JWSAlgorithm，因此 instanceof 收窄即可；若某把密钥声明的不是签名算法，
        // 按「没声明」处理，回落到该密钥类型的默认签名算法。
        if (jwk instanceof RSAKey) {
            return jwk.getAlgorithm() instanceof JWSAlgorithm declared ? declared : JWSAlgorithm.RS256;
        }
        if (jwk instanceof ECKey ecKey) {
            if (jwk.getAlgorithm() instanceof JWSAlgorithm declared) {
                return declared;
            }
            Curve curve = ecKey.getCurve();
            if (Curve.P_256.equals(curve)) {
                return JWSAlgorithm.ES256;
            }
            if (Curve.P_384.equals(curve)) {
                return JWSAlgorithm.ES384;
            }
            if (Curve.P_521.equals(curve)) {
                return JWSAlgorithm.ES512;
            }
        }
        return null;
    }

    private static JWSSigner signerOf(JWK jwk) throws JOSEException {
        if (jwk instanceof RSAKey rsaKey) {
            return new RSASSASigner(rsaKey);
        }
        if (jwk instanceof ECKey ecKey) {
            return new ECDSASigner(ecKey);
        }
        throw new IllegalStateException("该 JWK 不能用于签名: kty=" + jwk.getKeyType());
    }

    /**
     * 应用侧校验：签名、iss、exp、aud、sub/sid、events 全部核对，任何一项不通过即返回空 map，
     * 由调用方判定令牌无效。不区分失败原因，避免将校验细节暴露为探测面。
     */
    public Map<String, Object> verifyLogoutToken(String token) {
        if (isBlank(token)) {
            return Map.of();
        }
        SignedJWT jwt;
        try {
            jwt = SignedJWT.parse(token.trim());
        } catch (ParseException e) {
            return Map.of();
        }
        JWSAlgorithm algorithm = jwt.getHeader().getAlgorithm();
        if (!isAsymmetric(algorithm) || !signatureVerifies(jwt, algorithm)) {
            return Map.of();
        }
        JWTClaimsSet claims;
        try {
            claims = jwt.getJWTClaimsSet();
        } catch (ParseException e) {
            return Map.of();
        }
        if (!Objects.equals(effectiveIssuer(), claims.getIssuer())) {
            return Map.of();
        }
        Date expiration = claims.getExpirationTime();
        if (expiration != null && expiration.toInstant().isBefore(Instant.now())) {
            return Map.of();
        }
        if (claims.getAudience() == null || claims.getAudience().isEmpty()) {
            return Map.of();
        }
        if (isBlank(claims.getSubject()) && isBlank(stringOf(claims.getClaim("sid")))) {
            return Map.of();
        }
        if (claims.getClaim("nonce") != null) {
            return Map.of();
        }
        if (!(claims.getClaim("events") instanceof Map<?, ?> events) || !events.containsKey(EVENT_BACKCHANNEL)) {
            return Map.of();
        }
        return claims.getClaims();
    }

    /** 只用公钥验签：这与 RP 取到 JWKS 后的行为一致，本类不因持有私钥而改用私钥路径。 */
    private boolean signatureVerifies(SignedJWT jwt, JWSAlgorithm algorithm) {
        String kid = jwt.getHeader().getKeyID();
        if (isBlank(kid)) {
            return false;
        }
        for (JWK jwk : keysByKid(kid)) {
            try {
                JWSVerifier verifier = verifierOf(jwk);
                if (verifier != null && jwt.verify(verifier)) {
                    return true;
                }
            } catch (JOSEException e) {
                log.debug("登出令牌验签异常: kid={}, alg={}, err={}", kid, algorithm, e.getMessage());
            }
        }
        log.warn("登出令牌验签失败: kid={}, alg={}", kid, algorithm);
        return false;
    }

    private List<JWK> keysByKid(String kid) {
        try {
            return jwkSource.get(new JWKSelector(new JWKMatcher.Builder().keyID(kid).build()), null);
        } catch (JOSEException e) {
            log.debug("按 kid 读取验签公钥失败: kid={}, err={}", kid, e.getMessage());
            return List.of();
        }
    }

    private static JWSVerifier verifierOf(JWK jwk) throws JOSEException {
        if (jwk instanceof RSAKey rsaKey) {
            return new RSASSAVerifier(rsaKey.toRSAPublicKey());
        }
        if (jwk instanceof ECKey ecKey) {
            return new ECDSAVerifier(ecKey.toECPublicKey());
        }
        return null;
    }

    /** 只接受 RS 系、PS 系与 ES 系；{@code alg=none} 与 HS 系一律拒绝——接受对称算法即构成以公钥为密钥的算法混淆绕过。 */
    private static boolean isAsymmetric(JWSAlgorithm algorithm) {
        if (algorithm == null) {
            return false;
        }
        String name = algorithm.getName();
        return name.startsWith("RS") || name.startsWith("PS") || name.startsWith("ES");
    }

    /**
     * 令牌的 {@code iss}。与 {@code SecurityConfig.authorizationServerSettings()} 里的 issuer 逐字一致
     * （已配置则直接取该值，未配置则取去掉尾部斜杠的 base-url），否则 RP 用发现文档里的 issuer 比对
     * 登出令牌会恒定失败，而 id_token 校验正常，形成难以定位的部分不一致。
     */
    private String effectiveIssuer() {
        if (!isBlank(issuer)) {
            return issuer;
        }
        return baseUrl == null ? null : baseUrl.replaceAll("/+$", "");
    }

    // ==================== 执行 ====================

    /**
     * 通知本次会话登录过的所有应用。
     *
     * <p>这是通知路径，不属于事务：一个 RP 不可达、一张令牌签发失败，都只在该 target 上
     * 记录一条失败并继续下一个，不中断整场登出——会话本身已终止，这是既成事实。</p>
     *
     * @param subject ID 档的 sub（由 {@code SessionService.subjectOf} 给出），
     *                同时充当机器会话（{@code userId == null}）的兜底取值
     * @param userId  本次会话的用户主键；机器会话为 null，此时每个 target 原样使用 {@code subject}
     */
    public SloResult logout(long tenantId, String sessionId, String subject, Long userId,
                            List<LogoutTarget> targets) {
        SessionPolicyService.EffectivePolicy policy = policyService.resolveForSession(
                tenantId, redisStore.appsOf(sessionId), userId);
        String mode = normalizeMode(policy.getSloMode());
        List<LogoutTarget> resolved = targets == null ? new ArrayList<>() : targets;
        if (!policy.isSloEnabled() || resolved.isEmpty()) {
            return SloResult.builder()
                    .mode(mode)
                    .notifiedApps(0)
                    .targets(resolved)
                    .frontChannelUrls(new ArrayList<>())
                    .failures(new ArrayList<>())
                    .skipped(new ArrayList<>())
                    .build();
        }
        List<String> failures = new ArrayList<>();
        List<String> skipped = new ArrayList<>();
        List<String> frontChannelUrls = new ArrayList<>();
        // 按 sub 来源缓存：同一个来源只解析一次。绝大多数部署所有 target 都是默认的 ID 档，
        // 而 ID 档在 OidcSubjectResolver 中立即返回，不查询目录
        Map<String, String> subjectBySource = new HashMap<>();
        int notified = 0;
        if (MODE_BACK_CHANNEL.equals(mode)) {
            for (LogoutTarget target : resolved) {
                try {
                    String skipReason = backChannelSkipReason(target);
                    if (skipReason != null) {
                        skipped.add(target.getAppName() + "(" + skipReason + ")");
                        continue;
                    }
                    LogoutToken token = mintLogoutToken(tenantId, sessionId,
                            subjectFor(target, tenantId, userId, subject, subjectBySource), target.getClientId());
                    if (notifyTarget(target, token)) {
                        notified++;
                    } else {
                        failures.add(target.getAppName() + "(" + target.getBackChannelUrl() + ")");
                    }
                } catch (RuntimeException e) {
                    log.warn("Back-Channel 登出通知未完成: app={}, aud={}, err={}",
                            target.getAppName(), target.getClientId(), e.getMessage());
                    failures.add(target.getAppName() + "(" + e.getClass().getSimpleName() + ")");
                }
            }
        } else {
            for (LogoutTarget target : resolved) {
                try {
                    if (isBlank(target.getFrontChannelUrl())) {
                        skipped.add(target.getAppName() + "(没有本协议可用的前端登出地址)");
                        continue;
                    }
                    frontChannelUrls.add(frontChannelLogoutUrl(target, tenantId, sessionId,
                            subjectFor(target, tenantId, userId, subject, subjectBySource)));
                    notified++;
                } catch (RuntimeException e) {
                    log.warn("Front-Channel 登出地址生成失败: app={}, err={}",
                            target.getAppName(), e.getMessage());
                    failures.add(target.getAppName() + "(" + e.getClass().getSimpleName() + ")");
                }
            }
        }
        return SloResult.builder()
                .mode(mode)
                .notifiedApps(notified)
                .targets(resolved)
                .frontChannelUrls(frontChannelUrls)
                .failures(failures)
                .skipped(skipped)
                .build();
    }

    /**
     * 该 target 的登出令牌应写入的 {@code sub}，同一来源只解析一次。
     *
     * <p>包可见而非 private：它是单点登出对非默认档应用是否生效的唯一决定点，
     * 必须可由同包测试并列覆盖三种来源。</p>
     */
    String subjectFor(LogoutTarget target, long tenantId, Long userId, String fallback,
                      Map<String, String> memo) {
        String source = OidcSubjectResolver.normalize(target == null ? null : target.getSubSource());
        String cached = memo.get(source);
        if (cached != null) {
            return cached;
        }
        String resolved = subjectResolver.resolve(tenantId, userId, source, fallback);
        memo.put(source, resolved);
        return resolved;
    }

    /** 该 target 不应接收 OIDC 登出令牌的原因；可以发送时返回 {@code null}。 */
    private static String backChannelSkipReason(LogoutTarget target) {
        if (isBlank(target.getClientId())) {
            // aud 只能是收件方的 OAuth2 client_id。SAML / CAS 应用没有 client_id，
            // 它们的单点登出由各自的协议模块用 LogoutRequest 报文完成；往它们的登出端点
            // POST 一张 OIDC 报文，对端既无法验签也不会接受，只产生一次虚假的「通知成功」。
            return target.getProtocol() + " 协议不走 OIDC 后端通道登出";
        }
        if (isBlank(target.getBackChannelUrl())) {
            return "未登记 backchannel_logout_uri";
        }
        return null;
    }

    /** 前端通道地址：有 client_id 的应用带上属于它自己的那张登出令牌，其余协议只给地址本身。 */
    private String frontChannelLogoutUrl(LogoutTarget target, long tenantId, String sessionId, String subject) {
        String url = target.getFrontChannelUrl();
        if (isBlank(target.getClientId())) {
            return url;
        }
        String token = mintLogoutToken(tenantId, sessionId, subject, target.getClientId()).value();
        return url + (url.contains("?") ? "&" : "?") + "logout_token=" + token;
    }

    private boolean notifyTarget(LogoutTarget target, LogoutToken token) {
        int status;
        try {
            status = sendLogoutToken(target.getBackChannelUrl(), "logout_token=" + token.value(),
                    Math.max(500, properties.getSloRequestTimeoutMillis()));
        } catch (Exception e) {
            // 令牌值刻意不写入日志：它是能登出该用户的凭据，jti 足以与 RP 侧对账
            log.warn("Back-Channel 登出通知未送达: app={}, aud={}, jti={}, err={}",
                    target.getAppName(), target.getClientId(), token.jti(), e.getMessage());
            return false;
        }
        if (status >= 200 && status < 300) {
            log.info("Back-Channel 登出通知成功: app={}, aud={}, jti={}, status={}",
                    target.getAppName(), target.getClientId(), token.jti(), status);
            return true;
        }
        log.warn("Back-Channel 登出通知被拒: app={}, aud={}, jti={}, status={}",
                target.getAppName(), target.getClientId(), token.jti(), status);
        return false;
    }

    /**
     * 发送一次 Back-Channel 通知，返回 HTTP 状态码。
     *
     * <p>单独抽成 protected 以支持单元测试：通知循环必须能在不开 socket 的前提下模拟
     * 单个 RP 返回 5xx，否则用例只能真实出网或只覆盖「全部失败」一种情形，
     * 而「一个 RP 失败不影响其余 RP」是这条路径最重要的性质。</p>
     */
    protected int sendLogoutToken(String url, String formBody, int timeoutMillis) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofMillis(Math.max(500, timeoutMillis)))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(formBody))
                .build();
        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        return response.statusCode();
    }

    public static String normalizeMode(String mode) {
        return MODE_FRONT_CHANNEL.equalsIgnoreCase(mode) ? MODE_FRONT_CHANNEL : MODE_BACK_CHANNEL;
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (!isBlank(value)) {
                return value;
            }
        }
        return null;
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private static String stringOf(Object value) {
        return value == null ? null : String.valueOf(value);
    }
}

package com.nexusiam.app.service;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.entity.SigningKeyEntity;
import com.nexusiam.app.key.Sm2JwsSigner;
import com.nexusiam.app.oidc.OidcClaimCatalog;
import com.nexusiam.app.support.AppProtocol;
import com.nexusiam.app.support.SigningAlgorithm;
import com.nexusiam.app.vo.JwtDirectTokenVO;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.auth.oidc.OidcSubjectResolver;
import com.nexusiam.auth.oidc.TokenClaimService;
import com.nexusiam.authz.support.AppAccessGuard;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantFederationDirectory;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.crypto.SmCryptoService;
import com.nexusiam.identity.principal.UserPrincipal;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.stereotype.Service;

import java.security.PrivateKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * JWT 直发：给「{@code protocol = JWT}」的应用用<b>当前会话</b>换一张令牌。
 *
 * <p><b>不复用 OIDC</b>：{@code access_token} 是有授权范围的凭据、{@code id_token} 是身份断言，
 * 两者同源同 {@code aud}。JWT 直发是第三种语义 —— <b>内部服务间调用的身份凭证</b>，
 * 非授权码产物、不携带 scope。故刻意不注册 OAuth2 客户端、不走 {@code /oauth2/token}、
 * 不下发 {@code scope} / {@code permissions} / profile 族，并写 {@code nxi_token_type = JWT_DIRECT}
 * 供接入方分辨。</p>
 *
 * <p><b>多租户边界四道，缺一不可：</b></p>
 * <ol>
 *   <li>按 {@link TenantContext#effectiveTenantId()} 查应用编码，其他租户的同名应用一律答「不存在」，
 *       使该端点不能用于探测其他租户的应用；</li>
 *   <li>{@link SecurityUtils#requireSameTenant} 再断言归属：切换租户期间视角与应用必须同租户；</li>
 *   <li>{@link AppAccessGuard} 判授权模式（{@code PEP_JWT}），与 SSO / CAS / Forward Auth 共用同一判定；</li>
 *   <li>主体必须与应用<b>同租户</b>（{@link #requirePrincipalOfAppTenant}）。前三道无法约束平台管理员：
 *       切到 B 后前两道放行，ALL / POLICY 下第三道不看租户，而 {@code tenant_id} / {@code tenant_code}
 *       取自会话主体，会签出「{@code aud} 是 B、租户是平台」的矛盾身份。OIDC 已同样拒绝
 *       （{@code OidcTenantIsolationProvider}），两协议必须同口径。SAML 断言入口刻意保留平台管理员代签
 *       （供代租户排障），其租户锚在 SP 注册行上；直发令牌被下游直接当身份凭据使用，
 *       {@code tenant_id} 指向发起人却发给另一租户的应用时接收方无从分辨。</li>
 * </ol>
 *
 * <p>签名密钥取<b>应用所属租户</b>那把（租户无密钥时回落平台级），接入方用该租户的
 * {@code /api/v1/keys/jwks} 即可验签，与 OIDC / SAML / CAS 同一份密钥材料。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class JwtDirectTokenService {

    private static final String TOKEN_TYPE = "JWT";

    private final AppService appService;
    private final AppAccessGuard appAccessGuard;
    private final SigningKeyService signingKeyService;
    private final OidcSubjectResolver subjectResolver;
    private final TokenClaimService tokenClaimService;
    private final SmCryptoService smCryptoService;
    private final AuditService auditService;
    private final AuthorizationServerSettings authorizationServerSettings;
    /** 跨租户联邦授权：租户等值断言唯一的例外来源，缺席时跨租户一律拒绝。 */
    private final ObjectProvider<TenantFederationDirectory> federationDirectory;

    /**
     * 为当前会话签发一张只代表该会话主体的 JWT。
     *
     * @param appCode  应用编码（URL 路径参数）
     * @param principal 当前会话主体；调用方已经从安全上下文取到
     * @param clientIp  客户端 IP，只用于审计与 POLICY 模式的策略求值
     */
    public JwtDirectTokenVO issue(String appCode, UserPrincipal principal, String clientIp) {
        if (principal == null || principal.getId() == null) {
            throw new BizException(ErrorCode.UNAUTHENTICATED, "未登录，无法签发 JWT");
        }
        AppEntity app = appService.findByAppCode(TenantContext.effectiveTenantId(), appCode);
        if (app == null) {
            throw new BizException(ErrorCode.APP_NOT_FOUND, "应用编码不存在: " + appCode);
        }
        SecurityUtils.requireSameTenant(app.getTenantId());
        requirePrincipalOfAppTenant(app, principal, clientIp);
        requireDirectTokenProtocol(app);
        requireActive(app);

        AppAccessGuard.Verdict verdict = appAccessGuard.check(app.getTenantId(), app.getId(), app.getCode(),
                app.getAuthorizationMode(), principal, clientIp, AppAccessGuard.PEP_JWT);
        if (!verdict.allowed()) {
            audit(app, principal, clientIp, AuditResult.DENIED, verdict.errorCode(), verdict.message(), null);
            throw new BizException(verdict.errorCode() == null ? ErrorCode.FORBIDDEN : verdict.errorCode(),
                    verdict.message());
        }

        String issuer = authorizationServerSettings.getIssuer();
        if (issuer == null || issuer.isBlank()) {
            // iss 是接入方校验令牌的第一道依据，缺 iss 的令牌对方无法判断
            throw new BizException(ErrorCode.CONFIG_NOT_FOUND,
                    "平台未配置对外地址（nexusiam.auth.issuer 或 nexusiam.auth.base-url），无法签发可校验的 JWT");
        }

        Map<String, Object> config = JsonUtils.toMap(app.getJwtConfig());
        String subSource = OidcSubjectResolver.normalize(str(config.get(AppService.CFG_SUB_SOURCE)));
        String subject = subjectResolver.resolve(principal, subSource);
        int ttlSeconds = appService.jwtTtlSeconds(app.getCode(), config);

        SigningKeyEntity key = signingKeyService.activeSigningKey(app.getTenantId());
        if (key == null) {
            throw new BizException(ErrorCode.CRYPTO_ERROR,
                    "未找到可用的签名密钥（租户 " + app.getTenantId() + " 与平台级都没有 ACTIVE 的 SIGNING 密钥），"
                            + "请先在「签名密钥」中生成并激活一把");
        }

        Instant issuedAt = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Instant expiresAt = issuedAt.plusSeconds(ttlSeconds);
        String jti = CodecUtils.uuid();
        SignedJWT jwt = sign(claimsOf(app, principal, issuer, subject, subSource, issuedAt, expiresAt, jti), key);

        Map<String, Object> detail = new LinkedHashMap<>();
        // 令牌值刻意不入审计也不入日志：它是一张能冒充该用户访问下游的凭据，jti 足够与接入方对账
        detail.put("jti", jti);
        detail.put("kid", key.getKid());
        detail.put("algorithm", key.getAlgorithm());
        detail.put("audience", app.getCode());
        detail.put("ttlSeconds", ttlSeconds);
        detail.put("expiresAt", expiresAt.toString());
        detail.put("subSource", subSource);
        audit(app, principal, clientIp, AuditResult.SUCCESS, null, null, detail);

        JwtDirectTokenVO vo = new JwtDirectTokenVO();
        vo.setToken(jwt.serialize());
        vo.setTokenType(TOKEN_TYPE);
        vo.setIssuer(issuer);
        vo.setAudience(app.getCode());
        vo.setSubject(subject);
        vo.setKeyId(key.getKid());
        vo.setAlgorithm(key.getAlgorithm());
        vo.setIssuedAt(LocalDateTime.ofInstant(issuedAt, ZoneId.systemDefault()));
        vo.setExpiresAt(LocalDateTime.ofInstant(expiresAt, ZoneId.systemDefault()));
        vo.setExpiresIn(ttlSeconds);
        vo.setJti(jti);
        return vo;
    }

    // ============================== 前置条件 ==============================

    /**
     * 第四道闸：会话主体必须与应用同租户。
     *
     * <p>{@link SecurityUtils#requireSameTenant} 对平台管理员<b>直接放行</b>（它防误操作落到其他租户，
     * 而管理员跨租户视角合法），故切到租户 B 后前两道闸都能过。但 {@code tenant_id} /
     * {@code tenant_code} 取自<b>会话主体</b>（与 OIDC 同源），会签出「{@code aud} = B 的应用编码、
     * {@code tenant_id} = 平台租户」的令牌，B 的下游据此归属或拒收都是错的。</p>
     *
     * <p>OIDC 已在授权端点拒绝该组合（{@code OidcTenantIsolationProvider#authorizeApp}），此处必须同口径，
     * 也与「平台管理员不豁免应用授权模式」同一立场：要以某租户身份出去，就得真的以该租户的人登录。</p>
     *
     * <p>取不到主体租户时一律拒绝（fail-closed）：无从断言主体归属时，令牌的 {@code sub}
     * 也没有任何租户可解释。</p>
     */
    private void requirePrincipalOfAppTenant(AppEntity app, UserPrincipal principal, String clientIp) {
        Long userTenant = principal.getTenantId();
        if (userTenant != null && userTenant.equals(app.getTenantId())) {
            return;
        }
        if (federatedAccessAllowed(userTenant, app)) {
            return;
        }
        String message = userTenant == null
                ? "会话主体没有租户信息，不能签发与应用同租户的 JWT"
                : "登录账号与应用不属于同一个租户，不能签发 JWT（主体租户 " + userTenant
                        + "、应用租户 " + app.getTenantId() + "）";
        audit(app, principal, clientIp, AuditResult.DENIED, ErrorCode.TENANT_FORBIDDEN, message, null);
        throw new BizException(ErrorCode.TENANT_FORBIDDEN, message);
    }

    /**
     * 跨租户联邦：与 OIDC 授权端点同口径的例外（{@code OidcTenantIsolationProvider#authorizeFederated}）。
     *
     * <p>三条件缺一不可：平台管理员建过该 ACTIVE 授权、guest 租户开着联邦开关、
     * 应用在 {@code allowed_app_ids} 里。目录缺席或查不到均返回 false，调用方按跨租户拒绝处理。
     * 放行后不再走 {@link AppAccessGuard}：联邦授权本身即那次判定，
     * guest 租户的 EXPLICIT 对外租户主体永远查不到授权行。</p>
     */
    private boolean federatedAccessAllowed(Long userTenant, AppEntity app) {
        TenantFederationDirectory directory = federationDirectory.getIfAvailable();
        if (directory == null || userTenant == null || app.getTenantId() == null) {
            return false;
        }
        TenantFederationDirectory.FederationRef federation =
                directory.active(userTenant, app.getTenantId()).orElse(null);
        return federation != null && federation.allowsApp(app.getId());
    }

    private void requireDirectTokenProtocol(AppEntity app) {
        AppProtocol protocol = AppProtocol.parse(app.getProtocol());
        if (protocol.issuesDirectTokens()) {
            return;
        }
        throw new BizException(ErrorCode.PROTOCOL_UNSUPPORTED,
                "应用 " + app.getCode() + " 的协议是 " + protocol + "，JWT 直发端点只服务于 JWT 协议的应用；"
                        + (protocol.requiresClientCredential()
                        ? "该应用的令牌请走 /oauth2/token 换取"
                        : "该协议按自己的入口下发断言 / 票据，没有可直发的 JWT"));
    }

    private void requireActive(AppEntity app) {
        if (AppService.STATUS_ACTIVE.equalsIgnoreCase(app.getStatus())) {
            return;
        }
        throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                "应用 " + app.getCode() + " 当前状态为 " + app.getStatus() + "，不能签发令牌");
    }

    // ============================== 断言与签名 ==============================

    /**
     * 直发令牌的声明集合。
     *
     * <p>与 OIDC 的 {@code access_token} 刻意不同：<b>不带 {@code scope} / {@code permissions} /
     * profile 族</b>，只回答「这是谁」（{@code sub} 及租户/主体类型/角色/组/组织）与
     * 「这是什么令牌」（{@code nxi_token_type}）。带 {@code scope} 会被当成有授权范围的访问令牌去判权，
     * 而这里没有授权服务器参与。</p>
     *
     * <p><b>携带的声明必须与 OIDC 逐项同源</b>：{@code sub} 用 {@link OidcSubjectResolver}，
     * {@code roles} 用 {@link TokenClaimService#appScopedRoleCodesByAppId}，{@code act} 用
     * {@link OidcSubjectResolver#actSubject}，否则同一主体在两个协议下表现为两种身份。</p>
     */
    private JWTClaimsSet claimsOf(AppEntity app, UserPrincipal principal, String issuer, String subject,
                                  String subSource, Instant issuedAt, Instant expiresAt, String jti) {
        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .subject(subject)
                // aud 取应用编码而不是 client_id：JWT 协议不注册客户端，编码才是接入方认得的那个名字
                .audience(app.getCode())
                .issueTime(Date.from(issuedAt))
                .expirationTime(Date.from(expiresAt))
                .jwtID(jti)
                .claim(OidcClaimCatalog.CLAIM_NXI_TOKEN_TYPE, OidcClaimCatalog.TOKEN_TYPE_JWT_DIRECT);
        if (principal.getUuid() != null) {
            claims.claim("uuid", principal.getUuid());
        }
        if (principal.getTenantId() != null) {
            claims.claim("tenant_id", principal.getTenantId());
        }
        if (principal.getTenantCode() != null) {
            claims.claim("tenant_code", principal.getTenantCode());
        }
        if (principal.getPrincipalType() != null) {
            claims.claim("principal_type", principal.getPrincipalType());
        }
        // roles 按本应用命名空间现查，与 OIDC 的 roles 声明同一份实现：
        // 整份端出去会让下游把 TENANT_ADMIN 当成自己应用里的角色
        claims.claim("roles", tokenClaimService.appScopedRoleCodesByAppId(app.getId(), principal));
        // 与 OIDC 同一份联邦标记：同一个主体在两个协议下必须拿到同样的归属说明
        tokenClaimService.federationClaimsByAppId(app.getId(), principal).forEach(claims::claim);
        List<String> groups = principal.getGroupCodes() == null ? List.of()
                : principal.getGroupCodes().stream().sorted().toList();
        if (!groups.isEmpty()) {
            claims.claim("groups", groups);
        }
        List<Long> orgIds = principal.getOrgIds() == null ? List.of()
                : principal.getOrgIds().stream().sorted().toList();
        if (!orgIds.isEmpty()) {
            claims.claim("org_ids", orgIds);
        }
        // 委派会话（RFC 8693）：缺该声明时下游会把代理人的调用记成被代理人本人所为，
        // 而审计里两边都是正常请求。与 OIDC 共用一份实现
        String actSubject = subjectResolver.actSubject(principal, subSource);
        if (actSubject != null) {
            Map<String, Object> act = new LinkedHashMap<>();
            act.put("sub", actSubject);
            act.put("delegation_id", principal.getDelegationId() == null ? "" : principal.getDelegationId());
            claims.claim("act", act);
        }
        return claims.build();
    }

    private SignedJWT sign(JWTClaimsSet claims, SigningKeyEntity key) {
        JWSAlgorithm algorithm = JWSAlgorithm.parse(key.getAlgorithm());
        JWSHeader header = new JWSHeader.Builder(algorithm)
                .keyID(key.getKid())
                .type(JOSEObjectType.JWT)
                .build();
        SignedJWT jwt = new SignedJWT(header, claims);
        try {
            jwt.sign(signerOf(key));
        } catch (JOSEException e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR,
                    "JWT 签名失败: kid=" + key.getKid() + ", alg=" + key.getAlgorithm() + ": " + e.getMessage(), e);
        }
        return jwt;
    }

    /** 按密钥类型挑 Nimbus 签名器；SM2 走自定义实现（见 {@link Sm2JwsSigner}）。 */
    private JWSSigner signerOf(SigningKeyEntity key) {
        PrivateKey privateKey = signingKeyService.loadPrivateKey(key);
        if (SigningAlgorithm.KEY_TYPE_SM2.equalsIgnoreCase(key.getKeyType())) {
            return new Sm2JwsSigner(smCryptoService, privateKey);
        }
        try {
            if (SigningAlgorithm.KEY_TYPE_EC.equalsIgnoreCase(key.getKeyType())) {
                if (privateKey instanceof ECPrivateKey ecPrivateKey) {
                    return new ECDSASigner(ecPrivateKey);
                }
            } else if (privateKey instanceof RSAPrivateKey rsaPrivateKey) {
                return new RSASSASigner(rsaPrivateKey);
            }
        } catch (JOSEException e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR,
                    "签名器初始化失败: kid=" + key.getKid() + ": " + e.getMessage(), e);
        }
        // 走到这里说明库里 key_type 与实际密钥材料不符，签出的令牌无法验签
        throw new BizException(ErrorCode.CRYPTO_ERROR,
                "签名密钥的密钥类型与私钥材料不一致: kid=" + key.getKid() + ", keyType=" + key.getKeyType());
    }

    // ============================== 审计 ==============================

    private void audit(AppEntity app, UserPrincipal principal, String clientIp,
                       AuditResult result, ErrorCode errorCode, String errorMessage,
                       Map<String, Object> detail) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(app.getTenantId())
                .category(AuditCategory.TOKEN)
                .eventType(AuditResult.SUCCESS.equals(result) ? "app.jwt_issued" : "app.jwt_denied")
                .action("issue_jwt")
                .result(result)
                .severity(AuditResult.SUCCESS.equals(result) ? AuditSeverity.INFO : AuditSeverity.WARN)
                .actorType(principal.getPrincipalType() == null
                        ? UserPrincipal.TYPE_USER : principal.getPrincipalType())
                .actorId(principal.getId() == null ? null : String.valueOf(principal.getId()))
                .actorName(principal.getUsername())
                .actorIp(clientIp)
                .targetType("APP")
                .targetId(app.getId() == null ? null : String.valueOf(app.getId()))
                .targetName(app.getCode())
                .appId(app.getId())
                .resource("app:" + app.getCode())
                .errorCode(errorCode == null ? null : String.valueOf(errorCode.getCode()))
                .errorMessage(errorMessage)
                .build();
        if (detail != null) {
            detail.forEach(event::addDetail);
        }
        auditService.record(event);
    }

    private static String str(Object value) {
        return value == null ? null : String.valueOf(value);
    }
}

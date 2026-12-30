package com.nexusiam.auth.oidc;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.oidc.entity.OidcTokenEventEntity;
import com.nexusiam.auth.oidc.entity.OidcTokenRecordEntity;
import com.nexusiam.auth.oidc.mapper.OidcTokenEventMapper;
import com.nexusiam.auth.oidc.mapper.OidcTokenRecordMapper;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.config.AsyncConfig;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.scheduling.annotation.Async;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2DeviceCode;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.OAuth2UserCode;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import static com.nexusiam.auth.oidc.OidcTokenPhaseClassifier.idTokenOf;

/**
 * OIDC 令牌台账与授权链路流水的写入方。
 *
 * <p>缺少本类时整条链路是<b>零观测</b>的：{@code IdentityEvents.TOKEN_ISSUED} 是零发布者的常量、
 * {@code AuditCategory} 里没有 TOKEN、没有任何代码读取令牌状态。SAS 1.3.3 也不发布任何
 * {@code ApplicationEvent}（已从 jar 字节码穷举确认），因此观测只能靠装饰
 * {@code OAuth2AuthorizationService}。本类是该装饰器背后的落库方。</p>
 *
 * <p>同时接通两处既有的空转：{@link #auditIssuedIfNeeded} 实际发布 {@code TOKEN_ISSUED}，
 * 使 {@code BaselineService} 中已实现、此前一直读到空集的那段基线逻辑无需改动即生效；
 * webhook 订阅方也获得一个「令牌已签发」的可订阅事件。</p>
 *
 * <p><b>分工：</b>{@link #observe} 服务装饰器（有授权对象，能推导阶段），
 * {@link #record} 服务端点过滤器与同意页控制器（只有请求与结果，没有授权对象——
 * 失败的请求什么都不持久化，装饰器永远看不到它们）。</p>
 *
 * <p><b>两条硬纪律：</b></p>
 * <ol>
 *   <li><b>观测绝不影响协议。</b>每个入口都包在 try/catch 里，写库失败只留日志。
 *       与 {@code MachineCredentialFilter} 的 finally 写法一致：用量与审计证据不得导致令牌签发失败。</li>
 *   <li><b>租户与操作人一律显式传。</b>{@code TenantResolveFilter} 在协议端点上按 {@code client_id}
 *       解析出的是<b>应用</b>的租户（查不到归属应用时才回落域名/默认租户，内置客户端就落在那一支），
 *       而 {@code AuditService.enrich} 在 tenantId 为空时正是从 {@code TenantContext} 兜底——
 *       不显式设，令牌审计就会记到应用租户、而不是这条授权真正归属的租户上。
 *       同理 {@code actorId}：{@code /oauth2/token} 上安全上下文里是客户端认证令牌，
 *       enrich 的 {@code SecurityUtils} 兜底取不到用户，{@code BaselineService} 按
 *       {@code actorType/actorId} 取累加器就会永远拿到 null。</li>
 * </ol>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class OidcTokenRecordService {

    /** 审计事件类型：用户态令牌签发。同时点亮 {@code BaselineService} 里早已写好却一直在读空的那条基线。 */
    public static final String EVENT_TOKEN_ISSUED = "token.issued";

    /** 台账 {@code detail} 与流水 {@code detail} 的长度上限，与 DDL 一致。 */
    private static final int DETECT_MAX = 2000;

    private final OidcTokenRecordMapper recordMapper;
    private final OidcTokenEventMapper eventMapper;
    private final AppMapper appMapper;
    private final UserMapper userMapper;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final OidcTokenProperties properties;
    private final ObjectMapper objectMapper;

    /**
     * SAS 的注册客户端仓库，仅用于 {@code client_id} 兜底解析。
     *
     * <p>用 {@code ObjectProvider} 是照 {@code OidcClientRegistrar} 的写法：本服务会被
     * {@code SecurityConfig} 的 {@code authorizationService} Bean 间接依赖，
     * 硬注入容易在 Bean 创建顺序上打结。</p>
     */
    private final ObjectProvider<RegisteredClientRepository> clientRepositoryProvider;

    // ================================================================== 同步侧：抽取快照

    /**
     * 从授权对象里抽出落库需要的一切。<b>必须在请求线程上同步做</b>——
     * 之后对象就交给异步线程了，而 {@code getAttributes()} 返回的是可变 Map，
     * 不能假设它在 save 返回后还保持原样。
     *
     * <p>令牌值在这里就地换成 SHA-256：明文绝不离开这个方法。
     * {@code oauth2_authorization} 存明文是因为 SAS 需要按值反查，
     * 台账只需要「拿一个令牌值定位到一条记录」，哈希就够，而且 {@code CHAR(64)} 能建索引、BLOB 不能。</p>
     */
    public static TokenSnapshot snapshotOf(OAuth2Authorization authorization) {
        if (authorization == null) {
            return null;
        }
        OAuth2Authorization.Token<OAuth2AuthorizationCode> code =
                authorization.getToken(OAuth2AuthorizationCode.class);
        OAuth2Authorization.Token<OAuth2AccessToken> access = authorization.getAccessToken();
        OAuth2Authorization.Token<OAuth2RefreshToken> refresh = authorization.getRefreshToken();
        OAuth2Authorization.Token<OidcIdToken> idToken = idTokenOf(authorization);
        OAuth2Authorization.Token<OAuth2DeviceCode> deviceCode = authorization.getToken(OAuth2DeviceCode.class);
        OAuth2Authorization.Token<OAuth2UserCode> userCode = authorization.getToken(OAuth2UserCode.class);

        LocalDateTime accessExpiry = expiryOf(access);
        LocalDateTime refreshExpiry = expiryOf(refresh);
        return new TokenSnapshot(
                authorization.getId(),
                authorization.getRegisteredClientId(),
                authorization.getPrincipalName(),
                authorization.getAuthorizationGrantType() == null
                        ? null : authorization.getAuthorizationGrantType().getValue(),
                authorization.getAuthorizedScopes(),
                hashOf(code), hashOf(access), hashOf(refresh), hashOf(idToken),
                hashOf(deviceCode), hashOf(userCode),
                issuedAtOf(code), issuedAtOf(access),
                laterOf(accessExpiry, refreshExpiry));
    }

    /**
     * 取授权背后的 IAM 主体。
     *
     * <p>用户态授权（authorization_code / refresh / device_code / token_exchange）都带着
     * {@code java.security.Principal} 属性，从中可以直接拿到租户、用户 id 与会话 id，<b>不需要查库</b>。
     * {@code client_credentials} 两个属性都不设——那是机器对机器，本来就没有用户，
     * 台账的 {@code user_id} 必须是 null，{@code principal_name} 此时是 <b>client_id 而不是用户名</b>，
     * 任何拿它去查 {@code nxi_user} 的代码都会查错人。</p>
     */
    public static UserPrincipal principalOf(OAuth2Authorization authorization) {
        if (authorization == null) {
            return null;
        }
        Object principal = authorization.getAttribute(java.security.Principal.class.getName());
        if (principal instanceof org.springframework.security.core.Authentication authentication
                && authentication.getPrincipal() instanceof UserPrincipal userPrincipal) {
            return userPrincipal;
        }
        if (principal instanceof UserPrincipal direct) {
            return direct;
        }
        return null;
    }

    /**
     * 授权对象快照。全是不可变的普通值，可以安全地交给异步线程。
     *
     * @param authorizationId   {@code oauth2_authorization.id}，台账的唯一键
     * @param registeredClientId SAS 内部主键（一个 UUID），<b>不是</b> OAuth2 client_id
     * @param principalName     SAS 填的登录名；{@code client_credentials} 下它是 client_id
     * @param grantType         授权对象上的授权类型。刷新时它仍是最初那一个，
     *                          所以判定刷新要靠请求参数，见 {@link OidcTokenPhaseClassifier#classifySave}
     */
    public record TokenSnapshot(String authorizationId, String registeredClientId, String principalName,
                                String grantType, Set<String> scopes,
                                String authorizationCodeHash, String accessTokenHash, String refreshTokenHash,
                                String idTokenHash, String deviceCodeHash, String userCodeHash,
                                LocalDateTime codeIssuedAt, LocalDateTime tokenIssuedAt,
                                LocalDateTime expiresAt) {
    }

    // ================================================================== 异步侧：落库

    /**
     * 同步读取台账旧行，供装饰器在请求线程上调用。
     *
     * <p>阶段推导需要知道「这条授权此前是否已经签出过令牌」——请求里的 {@code grant_type}
     * 是首选判据，台账里的 {@code token_issued_at} 是它缺失时的兜底。这一步必须同步做，
     * 否则推导就只能凭授权对象当前的形状猜。</p>
     *
     * <p>这一次读的是<b>本表的窄行</b>（三十来个标量列，没有 BLOB），而
     * {@code JdbcOAuth2AuthorizationService.save} 内部本来就要对 {@code oauth2_authorization}
     * 做一次全行 SELECT 加 {@code attributes} BLOB 的 Jackson 反序列化（整个 {@code UserPrincipal} 图）。
     * 两者不是一个量级，因此这里不构成热路径负担。总闸关闭时一次库都不查。</p>
     *
     * @return 台账旧行；不存在或总闸关闭时为 null
     */
    public OidcTokenRecordEntity loadExisting(String authorizationId) {
        if (!properties.isEnabled() || authorizationId == null || authorizationId.isBlank()) {
            return null;
        }
        try {
            return recordMapper.selectByAuthorizationId(authorizationId);
        } catch (RuntimeException e) {
            log.debug("读取 OIDC 令牌台账失败: authorizationId={}, err={}", authorizationId, e.getMessage());
            return null;
        }
    }

    /**
     * 装饰器入口：一次 {@code save} 或 {@code remove} 之后调用。
     *
     * @param existing  调用方在请求线程上通过 {@link #loadExisting} 读到的台账旧行，可为 null
     * @param snapshot  请求线程上抽好的授权快照
     * @param outcome   {@link OidcTokenPhaseClassifier} 的推导结果
     * @param principal 授权背后的 IAM 主体，{@code client_credentials} 下为 null
     */
    @Async(AsyncConfig.EXECUTOR_AUDIT)
    public void observe(OidcTokenRecordEntity existing, TokenSnapshot snapshot,
                        OidcTokenPhaseClassifier.SaveOutcome outcome,
                        OidcRequestContext context, UserPrincipal principal) {
        if (!properties.isEnabled() || snapshot == null || outcome == null) {
            return;
        }
        try {
            OidcRequestContext ctx = context == null ? OidcRequestContext.unknown() : context;
            Resolution resolution = resolve(snapshot.registeredClientId(), ctx.clientId(), principal,
                    snapshot.principalName(), false);
            LocalDateTime now = millis(LocalDateTime.now());
            OidcTokenRecordEntity merged = merge(existing, snapshot, outcome, resolution, ctx,
                    principal, now);
            if (existing == null) {
                recordMapper.insert(merged);
            } else {
                merged.setId(existing.getId());
                recordMapper.updateById(merged);
            }
            appendEvent(outcome.phase(), outcome.result(), snapshot.authorizationId(), resolution, ctx,
                    principal, null, null, null, detailOf(snapshot, outcome));
            auditIssuedIfNeeded(outcome, resolution, ctx, principal, snapshot);
        } catch (RuntimeException e) {
            // 丢掉一条令牌记录是可观测性事故，但绝不能因此让令牌签发失败
            log.warn("写入 OIDC 令牌台账失败: authorizationId={}, phase={}, err={}",
                    snapshot.authorizationId(), outcome.phase(), e.getMessage());
        }
    }

    /**
     * 端点过滤器与同意页控制器入口：只有请求与结果，没有授权对象。
     *
     * <p>失败的那一跳<b>只有这里能记</b>——{@code invalid_grant}、{@code invalid_client} 什么都不持久化，
     * 装饰器永远看不到它们。同意页的八种错误页更是一律返回 HTTP 200 的视图，
     * 连响应状态都判不出来，只能由 {@code OAuth2ConsentController} 自己记。</p>
     */
    @Async(AsyncConfig.EXECUTOR_AUDIT)
    public void record(EventDraft draft, OidcRequestContext context) {
        if (!properties.isEnabled() || draft == null) {
            return;
        }
        try {
            OidcRequestContext ctx = context == null ? OidcRequestContext.unknown() : context;
            Resolution resolution = resolve(draft.registeredClientId(),
                    draft.clientId() != null ? draft.clientId() : ctx.clientId(),
                    draft.principal(), draft.principalName(), draft.lookupUserByName());
            appendEvent(draft.phase(), draft.result(), draft.authorizationId(), resolution, ctx,
                    draft.principal(), draft.errorCode(), draft.errorMessage(), draft.durationMs(),
                    draft.detail());
            if (draft.auditEventType() != null) {
                AuditResult result = AuditResult.SUCCESS.name().equals(draft.result())
                        ? AuditResult.SUCCESS
                        : (AuditResult.DENIED.name().equals(draft.result())
                        ? AuditResult.DENIED : AuditResult.FAILURE);
                auditGovernance(new GovernanceAudit(resolution.tenantId(), resolution.appId(),
                        draft.auditEventType(), draft.authorizationId(), resolution.appName(),
                        draft.principal() == null ? null : draft.principal().getPrincipalType(),
                        resolution.userId() == null ? null : String.valueOf(resolution.userId()),
                        resolution.principalName(), ctx.ip(), result, draft.detail(),
                        draft.errorCode(), draft.errorMessage()));
            }
        } catch (RuntimeException e) {
            log.warn("写入 OIDC 链路流水失败: phase={}, err={}", draft.phase(), e.getMessage());
        }
    }

    /**
     * 一跳的原始素材。租户、应用、用户都由服务层解析，调用方不必自己查。
     *
     * @param registeredClientId 可空；有值时用于兜底解析 client_id
     * @param clientId           可空；调用方已经知道就直接给，省一次查询
     * @param lookupUserByName   没有主体对象时是否按 {@code principalName} 反查 {@code user_id}，
     *                           只有同意类事件该传 true，理由见 {@link #resolve}
     * @param auditEventType     非空时这一跳还要进审计哈希链。放在这里而不是让调用方自己再调一次
     *                           {@link #auditGovernance}，是因为租户与应用要在同一次归属解析里拿到——
     *                           过滤器自己解析一遍既浪费，又容易漏掉「协议端点上租户不可信」这条纪律
     */
    public record EventDraft(String phase, String result, String authorizationId, String registeredClientId,
                             String clientId, String principalName, UserPrincipal principal,
                             String errorCode, String errorMessage, Integer durationMs,
                             Map<String, Object> detail, boolean lookupUserByName, String auditEventType) {

        public static EventDraft of(String phase, String result) {
            return new EventDraft(phase, result, null, null, null, null, null, null, null, null, null,
                    false, null);
        }

        /**
         * 同意类事件。
         *
         * <p>{@code OAuth2AuthorizationConsent} 只有 {@code registeredClientId} 与 {@code principalName}，
         * 既没有授权 id 也没有主体对象，所以 {@code lookupUserByName} 必须为 true，
         * 否则该阶段无法归属到具体用户。</p>
         */
        public static EventDraft consentOf(String phase, String result, String registeredClientId,
                                          String principalName, Map<String, Object> detail) {
            return new EventDraft(phase, result, null, registeredClientId, null, principalName,
                    null, null, null, null, detail, true, null);
        }
    }

    // ================================================================== 台账合并

    /**
     * 把这一次 save 合并进台账。
     *
     * <p>合并规则中最易出错的是取值优先级：</p>
     * <ul>
     *   <li><b>首跳优先</b>：{@code traceId}、{@code sessionId}、{@code ip}、{@code userAgent}、
     *       {@code tokenIssuedAt}。授权端点上是用户浏览器与会话，令牌端点上是应用后端，
     *       记录后者会使授权发起方归属错误。</li>
     *   <li><b>末跳优先</b>：令牌哈希与 {@code expiresAt}。{@code /userinfo} 的吊销校验按当前访问令牌的哈希查，
     *       保留旧哈希就查不到刚轮换出的那一个。</li>
     *   <li><b>终态不回退</b>：{@code REVOKED} / {@code REMOVED} 一旦写下就不允许被合并回 {@code ACTIVE}。
     *       管理员先吊销、SAS 随后又 save 一次时，回退等于撤销该吊销记录。</li>
     *   <li><b>吊销来源以先写入者为准</b>：管控服务总是先写 {@code revoke_source=CONSOLE} 再调 {@code save}，
     *       装饰器随后到达时见到已有值即不修改，因此一次管理员吊销不会被重标成 RFC7009。</li>
     * </ul>
     */
    private OidcTokenRecordEntity merge(OidcTokenRecordEntity existing, TokenSnapshot snapshot,
                                        OidcTokenPhaseClassifier.SaveOutcome outcome, Resolution resolution,
                                        OidcRequestContext ctx, UserPrincipal principal, LocalDateTime now) {
        OidcTokenRecordEntity merged = new OidcTokenRecordEntity();
        merged.setTenantId(resolution.tenantId());
        merged.setAuthorizationId(snapshot.authorizationId());
        merged.setAppId(resolution.appId());
        merged.setClientId(firstNonBlank(resolution.clientId(), snapshot.registeredClientId()));
        merged.setAppName(resolution.appName());
        merged.setUserId(resolution.userId());
        merged.setPrincipalName(snapshot.principalName());
        merged.setGrantType(firstNonBlank(snapshot.grantType(), ctx.grantType()));
        merged.setScopes(joinScopes(snapshot.scopes()));

        if (existing == null) {
            merged.setSessionId(ctx.sessionId());
            merged.setIp(ctx.ip());
            merged.setUserAgent(ctx.userAgent());
            merged.setTraceId(ctx.traceId());
            merged.setRefreshCount(outcome.refreshIncrement());
            merged.setTokenIssuedAt(outcome.tokenIssued() ? snapshot.tokenIssuedAt() : null);
        } else {
            // 首跳赢：已有值一律保留
            merged.setSessionId(firstNonBlank(existing.getSessionId(), ctx.sessionId()));
            merged.setIp(firstNonBlank(existing.getIp(), ctx.ip()));
            merged.setUserAgent(firstNonBlank(existing.getUserAgent(), ctx.userAgent()));
            merged.setTraceId(firstNonBlank(existing.getTraceId(), ctx.traceId()));
            merged.setClientId(firstNonBlank(existing.getClientId(), merged.getClientId()));
            merged.setAppName(firstNonBlank(existing.getAppName(), merged.getAppName()));
            merged.setAppId(existing.getAppId() != null ? existing.getAppId() : merged.getAppId());
            merged.setUserId(existing.getUserId() != null ? existing.getUserId() : merged.getUserId());
            merged.setTenantId(existing.getTenantId() != null ? existing.getTenantId() : merged.getTenantId());
            merged.setRefreshCount(nvl(existing.getRefreshCount()) + outcome.refreshIncrement());
            merged.setTokenIssuedAt(existing.getTokenIssuedAt() != null
                    ? existing.getTokenIssuedAt()
                    : (outcome.tokenIssued() ? snapshot.tokenIssuedAt() : null));
        }

        // 末跳赢：令牌轮换之后必须能按新值定位到这一行
        merged.setAuthorizationCodeHash(firstNonBlank(snapshot.authorizationCodeHash(),
                existing == null ? null : existing.getAuthorizationCodeHash()));
        merged.setAccessTokenHash(firstNonBlank(snapshot.accessTokenHash(),
                existing == null ? null : existing.getAccessTokenHash()));
        merged.setRefreshTokenHash(firstNonBlank(snapshot.refreshTokenHash(),
                existing == null ? null : existing.getRefreshTokenHash()));
        merged.setIdTokenHash(firstNonBlank(snapshot.idTokenHash(),
                existing == null ? null : existing.getIdTokenHash()));
        merged.setDeviceCodeHash(firstNonBlank(snapshot.deviceCodeHash(),
                existing == null ? null : existing.getDeviceCodeHash()));
        merged.setUserCodeHash(firstNonBlank(snapshot.userCodeHash(),
                existing == null ? null : existing.getUserCodeHash()));
        merged.setExpiresAt(snapshot.expiresAt() != null ? snapshot.expiresAt()
                : (existing == null ? null : existing.getExpiresAt()));

        merged.setCodeIssuedAt(snapshot.codeIssuedAt() != null ? snapshot.codeIssuedAt()
                : (existing == null ? null : existing.getCodeIssuedAt()));
        merged.setCodeConsumedAt(existing != null && existing.getCodeConsumedAt() != null
                ? existing.getCodeConsumedAt()
                : (outcome.codeConsumed() ? now : null));
        merged.setLastRefreshedAt(outcome.refreshIncrement() > 0 ? now
                : (existing == null ? null : existing.getLastRefreshedAt()));
        // 需要用户同意的客户端，授权码是在同意之后那一次 save 里签出来的：
        // 「上一状态是待同意、这一跳签出了码」就等价于「同意刚刚发生」。
        // 不需要同意的客户端第一次 save 就带着码，existing 为 null，consent_at 保持空——那是对的。
        merged.setConsentAt(consentMoment(existing, outcome, now));

        merged.setRevokedAt(existing != null && existing.getRevokedAt() != null
                ? existing.getRevokedAt()
                : (outcome.revokeSource() == null ? null : now));
        merged.setRevokedBy(existing != null ? existing.getRevokedBy() : null);
        merged.setRevokedReason(existing != null ? existing.getRevokedReason() : null);
        merged.setRevokeSource(existing != null && existing.getRevokeSource() != null
                ? existing.getRevokeSource() : outcome.revokeSource());
        merged.setStatus(resolveStatus(existing, outcome));
        return merged;
    }

    private static LocalDateTime consentMoment(OidcTokenRecordEntity existing,
                                               OidcTokenPhaseClassifier.SaveOutcome outcome, LocalDateTime now) {
        if (existing != null && existing.getConsentAt() != null) {
            return existing.getConsentAt();
        }
        boolean consentJustHappened = existing != null
                && OidcTokenStatus.PENDING_CONSENT.equals(existing.getStatus())
                && OidcTokenPhases.CODE_ISSUED.equals(outcome.phase());
        return consentJustHappened ? now : null;
    }

    /** 终态不回退；推导结果为 null 表示「这一跳不该动状态」。 */
    private static String resolveStatus(OidcTokenRecordEntity existing,
                                        OidcTokenPhaseClassifier.SaveOutcome outcome) {
        String current = existing == null ? null : existing.getStatus();
        if (OidcTokenStatus.isTerminal(current)) {
            return current;
        }
        if (outcome.status() != null) {
            return outcome.status();
        }
        return current == null ? OidcTokenStatus.PENDING_CONSENT : current;
    }

    // ================================================================== 归属解析

    /**
     * 解析一条授权属于哪个租户、哪个应用、哪个用户。
     *
     * <p>协议端点上 {@code TenantContext} 装的是 {@code TenantResolveFilter} 按 {@code client_id}
     * 解析出的<b>应用</b>租户，取不到 {@code client_id} 或其归属应用时才回落域名/默认租户。
     * 那是「应用属于谁」，不是「这条授权属于谁」，所以租户只能从令牌主体或应用反推：</p>
     * <ol>
     *   <li>有 IAM 主体 → 主体自带租户与用户 id，<b>不查库</b>；</li>
     *   <li>没有主体（{@code client_credentials}）→ 用 client_id 找 {@code nxi_app}，取应用的租户；</li>
     *   <li>连应用都没有（内置的 {@code nexusiam-console} 由
     *       {@code DataBootstrap} 直接写进注册客户端表，没有 {@code nxi_app} 行）→ 落到平台租户 0。</li>
     * </ol>
     *
     * <p>刻意不做缓存：{@code save} 的频率与授权生命周期同量级（一次授权几跳），
     * 而 SAS 自己每次 save 也要做一遍全行 SELECT 加 BLOB 反序列化，多两次带索引的窄查询不是瓶颈；
     * 换来的是应用改名、换租户、被删之后台账立刻跟上，不会有一份需要失效策略的影子数据。</p>
     *
     * @param lookupUserByName 没有 IAM 主体时，是否按 {@code principal_name} 在租户内反查 {@code user_id}。
     *                         <b>只有同意类事件能传 true</b>：那里 {@code principal_name} 一定是登录名。
     *                         {@code client_credentials} 的 {@code principal_name} 是 client_id，
     *                         反查会在两者同名时将机器授权归属到真实用户，因此那条路一律传 false。
     */
    private Resolution resolve(String registeredClientId, String clientIdHint,
                               UserPrincipal principal, String principalName, boolean lookupUserByName) {
        String clientId = firstNonBlank(clientIdHint, lookupClientId(registeredClientId));
        Long tenantId = principal == null ? null : principal.getTenantId();
        Long userId = principal == null ? null : principal.getId();
        Long appId = null;
        String appName = null;
        if (clientId != null) {
            AppEntity app = findApp(clientId);
            if (app != null) {
                appId = app.getId();
                appName = app.getName();
                if (tenantId == null) {
                    tenantId = app.getTenantId();
                }
            }
        }
        if (userId == null && lookupUserByName && tenantId != null) {
            userId = findUserId(tenantId, principalName);
        }
        return new Resolution(tenantId == null ? 0L : tenantId, appId, appName, clientId, userId,
                principal == null ? principalName : principal.getUsername());
    }

    /** 在指定租户内按登录名找用户主键；找不到或出错一律返回 null，不抛——这是一条观测路径。 */
    private Long findUserId(Long tenantId, String username) {
        if (username == null || username.isBlank()) {
            return null;
        }
        try {
            UserEntity user = userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                    .eq(UserEntity::getTenantId, tenantId)
                    .eq(UserEntity::getUsername, username)
                    .last("LIMIT 1"));
            return user == null ? null : user.getId();
        } catch (RuntimeException e) {
            log.debug("按登录名反查用户失败: tenantId={}, err={}", tenantId, e.getMessage());
            return null;
        }
    }

    private String lookupClientId(String registeredClientId) {
        if (registeredClientId == null || registeredClientId.isBlank()) {
            return null;
        }
        RegisteredClientRepository repository = clientRepositoryProvider.getIfAvailable();
        if (repository == null) {
            return null;
        }
        try {
            RegisteredClient client = repository.findById(registeredClientId);
            return client == null ? null : client.getClientId();
        } catch (RuntimeException e) {
            log.debug("按注册客户端主键反查 client_id 失败: {}", e.getMessage());
            return null;
        }
    }

    private AppEntity findApp(String clientId) {
        try {
            // client_id 全局唯一（AppService 在分配时校验），而此处正是在求租户，
            // 因此不能按租户过滤——先有鸡先有蛋
            return appMapper.selectOne(new LambdaQueryWrapper<AppEntity>()
                    .eq(AppEntity::getClientId, clientId)
                    .last("LIMIT 1"));
        } catch (RuntimeException e) {
            log.debug("按 client_id 查应用失败: clientId={}, err={}", clientId, e.getMessage());
            return null;
        }
    }

    /** 一条授权的归属。{@code tenantId} 永不为 null，取不到就是平台租户 0。 */
    record Resolution(Long tenantId, Long appId, String appName, String clientId, Long userId,
                      String principalName) {
    }

    // ================================================================== 流水与审计

    private void appendEvent(String phase, String result, String authorizationId, Resolution resolution,
                             OidcRequestContext ctx, UserPrincipal principal, String errorCode,
                             String errorMessage, Integer durationMs, Map<String, Object> detail) {
        OidcTokenEventEntity event = OidcTokenEventEntity.builder()
                .tenantId(resolution.tenantId())
                .authorizationId(authorizationId)
                .appId(resolution.appId())
                .clientId(firstNonBlank(resolution.clientId(), ctx.clientId()))
                .userId(resolution.userId())
                .principalName(resolution.principalName())
                .endpoint(ctx.endpoint())
                .phase(phase)
                .result(result == null ? AuditResult.SUCCESS.name() : result)
                .traceId(ctx.traceId())
                .sessionId(principal != null && principal.getSessionId() != null
                        ? principal.getSessionId() : ctx.sessionId())
                .ip(ctx.ip())
                .userAgent(ctx.userAgent())
                .durationMs(durationMs)
                .detail(toJson(detail))
                .errorCode(errorCode)
                .errorMessage(truncate(errorMessage, 1024))
                .createdAt(millis(LocalDateTime.now()))
                .build();
        eventMapper.insert(event);
    }

    /**
     * 用户态令牌签发进审计哈希链。
     *
     * <p><b>只有带着 IAM 主体的签发才进</b>：{@code client_credentials} 与不带主体的
     * {@code token_exchange} 只落流水表。理由是量——{@code AuditService} 是每租户一把
     * {@code ReentrantLock} 加一次 {@code SELECT MAX(seq_no)} 的哈希链，高频 M2M 会在锁上排队；
     * 这样切分之后哈希链的量与人工登录成正比，而 UEBA 的行为基线本来就只对人有意义。</p>
     *
     * <p>同时接通一段既有空转逻辑：{@code BaselineService} 已按 {@code token.issued} 读审计记录，
     * 但该事件类型此前零发布者，基线一直读到空集。</p>
     */
    private void auditIssuedIfNeeded(OidcTokenPhaseClassifier.SaveOutcome outcome, Resolution resolution,
                                     OidcRequestContext ctx, UserPrincipal principal, TokenSnapshot snapshot) {
        if (!outcome.tokenIssued() || principal == null || principal.getId() == null) {
            return;
        }
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("grantType", snapshot.grantType());
        detail.put("phase", outcome.phase());
        detail.put("scopes", joinScopes(snapshot.scopes()));
        detail.put("clientId", resolution.clientId());
        detail.put("authorizationId", snapshot.authorizationId());
        AuditEvent event = AuditEvent.builder()
                // 租户与操作人一律显式给：协议端点上 TenantContext 是默认租户，
                // 安全上下文里是客户端认证令牌，交给 enrich 兜底会记错租户、记不到人
                .tenantId(resolution.tenantId())
                .category(AuditCategory.TOKEN)
                .eventType(EVENT_TOKEN_ISSUED)
                .action(EVENT_TOKEN_ISSUED)
                .result(AuditResult.SUCCESS)
                .severity(AuditSeverity.INFO)
                .actorType(principal.getPrincipalType())
                // actor_id 是 VARCHAR(64)，数字主键要转成字符串
                .actorId(String.valueOf(principal.getId()))
                .actorName(principal.getUsername())
                .actorIp(ctx.ip())
                .actorUserAgent(ctx.userAgent())
                .appId(resolution.appId())
                .targetType("OIDC_TOKEN")
                .targetId(snapshot.authorizationId())
                .targetName(resolution.appName())
                .resource("oidc_token:" + snapshot.authorizationId())
                .detail(detail)
                .build();
        try {
            auditService.record(event);
            eventPublisher.publish(IdentityEvents.TOKEN_ISSUED, resolution.tenantId());
        } catch (RuntimeException e) {
            log.warn("记录令牌签发审计失败: authorizationId={}, err={}", snapshot.authorizationId(), e.getMessage());
        }
    }

    // ================================================================== 同意

    /** 同意授予：进审计哈希链。 */
    public static final String EVENT_CONSENT_GRANTED = "token.consent_granted";

    /** 同意被撤回：进审计哈希链。撤回之后下次登录该应用会重新弹同意页。 */
    public static final String EVENT_CONSENT_WITHDRAWN = "token.consent_withdrawn";

    /**
     * 同意类事件的专用入口：一次解析归属，同时写流水与审计。
     *
     * <p>{@code OAuth2AuthorizationConsent} 只有 {@code registeredClientId} 与 {@code principalName}——
     * 既没有授权 id，也没有主体对象，所以流水行的 {@code authorization_id} 为空、
     * 只能按 {@code (client_id, principal_name)} 归档；用户主键也必须在这里按登录名反查。
     * 这与 {@link #observe} 那条路刻意不同：那里的 {@code principal_name} 在
     * {@code client_credentials} 下是 client_id，反查会张冠李戴，而同意只可能由真人给出。</p>
     *
     * <p>同意的<b>写入完全发生在 SAS 内部</b>（{@code OAuth2AuthorizationCodeRequestAuthenticationProvider}），
     * 我方代码从不主动 save 它，所以想审计「用户同意了哪些 scope」只能装饰那个 Bean。</p>
     *
     * @param granted true 表示授予，false 表示撤回
     */
    @Async(AsyncConfig.EXECUTOR_AUDIT)
    public void observeConsent(String registeredClientId, String principalName, Set<String> scopes,
                              boolean granted, OidcRequestContext context) {
        if (!properties.isEnabled()) {
            return;
        }
        try {
            OidcRequestContext ctx = context == null ? OidcRequestContext.unknown() : context;
            Resolution resolution = resolve(registeredClientId, ctx.clientId(), null, principalName, true);
            String scopeText = scopes == null || scopes.isEmpty() ? null : truncate(String.join(",", scopes), 1000);
            Map<String, Object> detail = new LinkedHashMap<>();
            detail.put("scopes", scopeText);
            detail.put("granted", granted);
            String phase = granted ? OidcTokenPhases.CONSENT_GRANTED : OidcTokenPhases.CONSENT_WITHDRAWN;
            appendEvent(phase, AuditResult.SUCCESS.name(), null, resolution, ctx, null,
                    null, null, null, detail);
            auditGovernance(new GovernanceAudit(resolution.tenantId(), resolution.appId(),
                    granted ? EVENT_CONSENT_GRANTED : EVENT_CONSENT_WITHDRAWN, null,
                    resolution.appName(), UserPrincipal.TYPE_USER,
                    resolution.userId() == null ? null : String.valueOf(resolution.userId()),
                    principalName, ctx.ip(), AuditResult.SUCCESS, detail, null, null));
        } catch (RuntimeException e) {
            log.warn("记录 OIDC 授权同意失败: principalName={}, granted={}, err={}",
                    principalName, granted, e.getMessage());
        }
    }

    // ================================================================== 吊销判定与治理审计

    /**
     * 取出这个访问令牌对应的、已吊销且参与拦截的台账行——{@code /userinfo} 的拦截判据，同步执行。
     *
     * <p>按令牌值的 SHA-256 走 {@code idx_oidc_token_at_hash} 索引查一次台账。
     * <b>绝不能改走 {@code OAuth2AuthorizationService.findByToken}</b>：SAS 把令牌明文存在
     * {@code access_token_value} 这个 BLOB 列里，BLOB 不能建索引，那是每次 {@code /userinfo}
     * 调用一遍 {@code oauth2_authorization} 全表扫。</p>
     *
     * <p>两个刻意的设计：</p>
     * <ul>
     *   <li><b>查不到台账行 ⇒ 返回 false（放行）。</b>令牌早于本功能签发，此时仍然由 decoder
     *       校验签名与有效期，不能因为台账里没有就把它当成已吊销。</li>
     *   <li><b>只有 {@code status=REVOKED} 且来源参与拦截才算数。</b>{@code PROVIDER_DEFENSE}
     *       不在其列——那是从令牌形状推导出来的判断，而其余几种来源都是本项目自己的代码显式写下的，
     *       推导万一出错，最坏是展示层标签不准，不会误杀一个活令牌。</li>
     * </ul>
     *
     * <p><b>已知边界</b：{@code redirect_uri} 不匹配触发毒码保护之后，SAS 已经把该授权下全部令牌作废、
     * introspection 会立刻报 {@code active:false}，但这里因为来源是 {@code PROVIDER_DEFENSE} 而不拦，
     * {@code /userinfo} 在令牌自然过期前仍会应答。要收紧只需把 {@code PROVIDER_DEFENSE}
     * 加进 {@link OidcRevokeSource#ENFORCING}，一行的事。</p>
     *
     * @return 命中且确属「已吊销并参与拦截」时返回台账行，否则 null。
     *         返回整行而不是布尔值，是因为拒绝这一跳要挂回正确的链路，需要 authorization_id 与应用归属。
     * @throws RuntimeException 查库失败时原样抛出，由调用方决定 fail open 还是 fail closed
     */
    public OidcTokenRecordEntity revokedRecordOf(String tokenValue) {
        if (tokenValue == null || tokenValue.isBlank()) {
            return null;
        }
        OidcTokenRecordEntity record = recordMapper.selectByAccessTokenHash(CodecUtils.sha256Hex(tokenValue));
        if (record == null
                || !OidcTokenStatus.REVOKED.equals(record.getStatus())
                || !OidcRevokeSource.enforcesUserinfoDenial(record.getRevokeSource())) {
            return null;
        }
        return record;
    }

    /**
     * TOKEN 类审计的统一入口。
     *
     * <p>不让各调用方自行 {@code auditService.record(...)} 的原因：协议端点上
     * {@code TenantContext} 是 {@code TenantResolveFilter} 按 {@code client_id} 解析出的<b>应用</b>租户
     * （解析不到才回落域名/默认租户），它不是这条授权归属的租户；
     * 安全上下文里是客户端认证令牌，而 {@code AuditService.enrich} 会从这两处兜底。
     * 交给 enrich 时，令牌审计会记到应用的租户上、且 {@code actor_id} 恒为空，
     * 后者使 {@code BaselineService} 按 {@code actorType/actorId} 取累加器时永远拿到 null。
     * 把「租户与操作人必须显式传入」这条约束收敛在一个方法签名里，比分散在四处注释里可靠。</p>
     */
    @Async(AsyncConfig.EXECUTOR_AUDIT)
    public void auditGovernance(GovernanceAudit audit) {
        if (!properties.isEnabled() || audit == null) {
            return;
        }
        try {
            AuditResult result = audit.result() == null ? AuditResult.SUCCESS : audit.result();
            AuditEvent event = AuditEvent.builder()
                    .tenantId(audit.tenantId() == null ? 0L : audit.tenantId())
                    .category(AuditCategory.TOKEN)
                    .eventType(audit.eventType())
                    .action(audit.eventType())
                    .result(result)
                    .severity(result == AuditResult.SUCCESS ? AuditSeverity.INFO : AuditSeverity.WARN)
                    .actorType(audit.actorType())
                    .actorId(audit.actorId())
                    .actorName(audit.actorName())
                    .actorIp(audit.actorIp())
                    .appId(audit.appId())
                    .targetType("OIDC_TOKEN")
                    .targetId(audit.authorizationId())
                    .targetName(audit.targetName())
                    .resource(audit.authorizationId() == null
                            ? "oidc_token:" + audit.eventType()
                            : "oidc_token:" + audit.authorizationId())
                    .detail(audit.detail())
                    .errorCode(audit.errorCode())
                    .errorMessage(audit.errorMessage())
                    .build();
            auditService.record(event);
        } catch (RuntimeException e) {
            log.warn("记录 OIDC 令牌审计失败: eventType={}, err={}", audit.eventType(), e.getMessage());
        }
    }

    /**
     * 一条治理级审计的素材。
     *
     * @param actorType USER / SERVICE_ACCOUNT / AGENT / ADMIN，显式给，不要让 enrich 去猜
     * @param actorId   字符串形式的主键——{@code nxi_audit_log.actor_id} 是 {@code VARCHAR(64)}
     */
    public record GovernanceAudit(Long tenantId, Long appId, String eventType, String authorizationId,
                                  String targetName, String actorType, String actorId, String actorName,
                                  String actorIp, AuditResult result, Map<String, Object> detail,
                                  String errorCode, String errorMessage) {
    }

    private Map<String, Object> detailOf(TokenSnapshot snapshot, OidcTokenPhaseClassifier.SaveOutcome outcome) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("grantType", snapshot.grantType());
        detail.put("scopes", joinScopes(snapshot.scopes()));
        if (outcome.refreshIncrement() > 0) {
            detail.put("refresh", true);
        }
        if (outcome.codeConsumed()) {
            detail.put("codeConsumed", true);
        }
        return detail;
    }

    /**
     * 明细转 JSON。
     *
     * <p>失败就退回 null，不抛——明细只是辅助信息，为它放弃整条流水是本末倒置。
     * 内容里<b>只有协议元数据</b>：scope、grant_type、错误码。令牌值与声明值一律不进，
     * 声明里是用户 PII，落进流水等于把 PII 又复制了一份。</p>
     */
    private String toJson(Map<String, Object> detail) {
        if (detail == null || detail.isEmpty()) {
            return null;
        }
        try {
            return truncate(objectMapper.writeValueAsString(detail), DETECT_MAX);
        } catch (RuntimeException | com.fasterxml.jackson.core.JsonProcessingException e) {
            log.debug("序列化链路明细失败: {}", e.getMessage());
            return null;
        }
    }

    // ================================================================== 取值辅助

    /** 令牌值就地哈希；空值返回 null，不返回空串：空串会与另一个空串的哈希相同。 */
    private static String hashOf(OAuth2Authorization.Token<?> token) {
        if (token == null || token.getToken() == null) {
            return null;
        }
        String value = token.getToken().getTokenValue();
        return value == null || value.isBlank() ? null : CodecUtils.sha256Hex(value);
    }

    private static LocalDateTime expiryOf(OAuth2Authorization.Token<?> token) {
        return token == null || token.getToken() == null ? null : at(token.getToken().getExpiresAt());
    }

    private static LocalDateTime issuedAtOf(OAuth2Authorization.Token<?> token) {
        return token == null || token.getToken() == null ? null : at(token.getToken().getIssuedAt());
    }

    /**
     * SAS 的令牌时间是 {@code Instant}，台账用 {@code LocalDateTime}，按系统时区换算。
     *
     * <p>包可见而非私有：同包的 {@link OidcTokenGovernanceService} 回显令牌明文时要显示签发与到期时间，
     * 两处必须走同一条换算规则（含 {@link #millis} 的毫秒截断），
     * 否则同一令牌在详情抽屉与明文弹窗里会显示相差一毫秒的时间，而管理员正是据此核对是否同一令牌。</p>
     */
    static LocalDateTime at(Instant instant) {
        return instant == null ? null : millis(LocalDateTime.ofInstant(instant, ZoneId.systemDefault()));
    }

    /**
     * 截到毫秒。列是 {@code DATETIME(3)}，而 {@code LocalDateTime.now()} 带微秒，
     * MySQL 会四舍五入掉——{@code AuditService} 因为要拿写进去的值重算哈希才必须截断，
     * 这里没有哈希链，但同一套写法能让「日志里看到的」和「库里存的」一致。
     */
    private static LocalDateTime millis(LocalDateTime value) {
        return value == null ? null : value.truncatedTo(ChronoUnit.MILLIS);
    }

    private static LocalDateTime laterOf(LocalDateTime a, LocalDateTime b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        return a.isAfter(b) ? a : b;
    }

    private static String joinScopes(Set<String> scopes) {
        return scopes == null || scopes.isEmpty() ? null : truncate(String.join(",", scopes), 1000);
    }

    private static String firstNonBlank(String preferred, String fallback) {
        return preferred != null && !preferred.isBlank() ? preferred : fallback;
    }

    private static int nvl(Integer value) {
        return value == null ? 0 : value;
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}

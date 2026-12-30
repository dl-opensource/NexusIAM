package com.nexusiam.auth.oidc;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.auth.oidc.dto.OidcTokenQuery;
import com.nexusiam.auth.oidc.entity.OidcTokenEventEntity;
import com.nexusiam.auth.oidc.entity.OidcTokenRecordEntity;
import com.nexusiam.auth.oidc.mapper.OidcTokenEventMapper;
import com.nexusiam.auth.oidc.mapper.OidcTokenRecordMapper;
import com.nexusiam.auth.oidc.vo.OidcAuthorizedAppVO;
import com.nexusiam.auth.oidc.vo.OidcTokenRecordVO;
import com.nexusiam.auth.oidc.vo.OidcTokenRevealVO;
import com.nexusiam.auth.oidc.vo.OidcTokenStatVO;
import com.nexusiam.auth.oidc.vo.OidcTokenStatsVO;
import com.nexusiam.auth.oidc.vo.OidcTokenTraceVO;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.util.CodecUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.oauth2.core.OAuth2DeviceCode;
import org.springframework.security.oauth2.core.OAuth2UserCode;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * OIDC 令牌管控：查询、吊销、撤回同意。
 *
 * <p><b>这套能力今天完全不存在。</b>全仓枚举过每一个 {@code revoke*} 签名：会话、API Key、
 * 服务账号、委派、签名密钥都有吊销，OIDC 令牌一个都没有。{@code SessionService.revokeAllOfUser}
 * 看着像，但它只动 {@code nxi_session}——应用手里的 refresh token 可以继续无限续期。
 * {@code /oauth2/revoke} 虽然早就启用了，但那是给应用自己调的，控制台没有任何入口。</p>
 *
 * <p><b>台账就是那个缺失的索引。</b>{@code OAuth2AuthorizationService} 只有
 * {@code save/remove/findById/findByToken} 四个方法，没有 {@code findByPrincipalName}、没有 {@code findAll}，
 * 而 {@code oauth2_authorization.principal_name} 无索引、令牌值是<b>不可索引的 BLOB</b>。
 * 所以「某用户的全部令牌」在 SAS 的 API 上根本枚举不出来，{@code nxi_oidc_token_record}
 * 就是为此而建的。</p>
 *
 * <p><b>吊销顺序是刻意的：先写台账，再调 {@code save}。</b>那次 save 会经过
 * {@link ObservingOAuth2AuthorizationService}，而它看到的对象形状（access token 被作废、
 * 没有新的签出来）与 {@code redirect_uri} 不匹配触发的毒码保护一模一样，请求路径又不是
 * {@code /oauth2/revoke}——没有 {@link OidcRevocationScope} 这个标记就会被推导成 SAS 自我保护，
 * 一次管理员吊销在链路上会变成一条 {@code CODE_POISONED}。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class OidcTokenGovernanceService {

    /** 单条吊销进审计哈希链。 */
    public static final String EVENT_REVOKED = "token.revoked";

    /** 批量吊销进审计哈希链。一次批量只写一条，不是一条授权一条。 */
    public static final String EVENT_REVOKED_BULK = "token.revoked_bulk";

    /**
     * 令牌明文被回显进审计哈希链。
     *
     * <p>必须进哈希链、不能只写流水：这是全平台唯一一处向外输出仍然有效凭据的操作，
     * 事后要能回答「谁、什么时候、以什么理由、看到了哪个令牌」，而流水表按保留期物理清理、
     * 也不参与哈希校验。<b>明细里只放类型与指纹，绝不放令牌值</b>——审计日志是明文存储且可导出的，
     * 把 Bearer 令牌写进去等于在日志文件里又复制了一份凭据。</p>
     */
    public static final String EVENT_PLAINTEXT_REVEALED = "token.plaintext_revealed";

    /** 详情里最多带多少跳链路。一次授权正常只有几跳，取到这个量级说明有人在爆破。 */
    private static final int TRACE_LIMIT = 500;

    /** 批量吊销单次最多处理多少条授权，防止一次点下去把协议线程占满。 */
    private static final int MAX_BULK = 5000;

    /** 自助视图一次最多读多少条台账。正常用户的授权数不会达到该上限，达到即属异常；截断优于页面阻塞。 */
    private static final int MAX_SELF_SERVICE_ROWS = 2000;

    private final OidcTokenRecordMapper recordMapper;
    private final OidcTokenEventMapper eventMapper;
    private final OidcTokenRecordService recordService;
    // @RequiredArgsConstructor 按字段声明顺序生成构造器，新增依赖会改变参数表：
    // 单元测试是手工 new 出来的，加字段时必须同步改 OidcTokenGovernanceTest.setUp
    private final OidcTokenProperties properties;
    private final AppMapper appMapper;
    private final OAuth2AuthorizationService authorizationService;
    private final OAuth2AuthorizationConsentService consentService;
    private final ObjectProvider<RegisteredClientRepository> clientRepositoryProvider;

    // ================================================================== 查询

    public PageResult<OidcTokenRecordVO> page(Long tenantId, OidcTokenQuery query) {
        LambdaQueryWrapper<OidcTokenRecordEntity> wrapper = new LambdaQueryWrapper<OidcTokenRecordEntity>()
                // 项目没有 MyBatis-Plus 租户拦截器，租户条件必须自己写
                .eq(OidcTokenRecordEntity::getTenantId, tenantId)
                .eq(query.getAppId() != null, OidcTokenRecordEntity::getAppId, query.getAppId())
                .eq(query.getUserId() != null, OidcTokenRecordEntity::getUserId, query.getUserId())
                .eq(hasText(query.getClientId()), OidcTokenRecordEntity::getClientId, trim(query.getClientId()))
                .eq(hasText(query.getGrantType()), OidcTokenRecordEntity::getGrantType, trim(query.getGrantType()))
                .eq(hasText(query.getStatus()), OidcTokenRecordEntity::getStatus, trim(query.getStatus()))
                .eq(hasText(query.getRevokeSource()), OidcTokenRecordEntity::getRevokeSource,
                        trim(query.getRevokeSource()))
                .eq(hasText(query.getPrincipalName()), OidcTokenRecordEntity::getPrincipalName,
                        trim(query.getPrincipalName()))
                .ge(query.getFrom() != null, OidcTokenRecordEntity::getCreatedAt, query.getFrom())
                .lt(query.getTo() != null, OidcTokenRecordEntity::getCreatedAt, query.getTo());
        if (Boolean.TRUE.equals(query.getLiveOnly())) {
            wrapper.in(OidcTokenRecordEntity::getStatus, OidcTokenStatus.PENDING_CONSENT,
                    OidcTokenStatus.CODE_ISSUED, OidcTokenStatus.ACTIVE);
        }
        String keyword = query.getKeyword();
        if (keyword != null) {
            // 管理员掌握的是姓名或系统名等描述性信息，而非主键
            wrapper.and(w -> w.like(OidcTokenRecordEntity::getPrincipalName, keyword)
                    .or().like(OidcTokenRecordEntity::getAppName, keyword)
                    .or().like(OidcTokenRecordEntity::getClientId, keyword));
        }
        wrapper.orderByDesc(OidcTokenRecordEntity::getId);
        Page<OidcTokenRecordEntity> page = recordMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()), wrapper);
        LocalDateTime now = LocalDateTime.now();
        List<OidcTokenRecordVO> records = page.getRecords().stream()
                .map(entity -> OidcTokenRecordVO.of(entity, now))
                .toList();
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public OidcTokenTraceVO detail(Long tenantId, Long id) {
        OidcTokenRecordEntity record = requireOwned(tenantId, id);
        List<OidcTokenEventEntity> events =
                eventMapper.listByAuthorizationId(tenantId, record.getAuthorizationId(), TRACE_LIMIT);
        List<OidcTokenEventEntity> consentHistory = record.getClientId() == null || record.getPrincipalName() == null
                ? List.of()
                : eventMapper.listConsentHistory(tenantId, record.getClientId(), record.getPrincipalName(), 50);
        return OidcTokenTraceVO.builder()
                .record(OidcTokenRecordVO.of(record, LocalDateTime.now()))
                .events(events)
                .consentHistory(consentHistory)
                .build();
    }

    /**
     * 按令牌值定位台账行。
     *
     * <p><b>令牌值只在这一个方法里存在一瞬间</b>：进来就地哈希，之后所有日志、异常消息、
     * 返回值里都不再出现原值。台账存的也是哈希，明文从来不落库。</p>
     *
     * @return 命中则返回台账；没命中返回 null——调用方要如实告诉管理员「查不到」，
     *         而不是编一条记录出来
     */
    public OidcTokenRecordVO locate(Long tenantId, String tokenValue) {
        if (!hasText(tokenValue)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "请粘贴要定位的令牌值");
        }
        OidcTokenRecordEntity record =
                recordMapper.selectByAccessTokenHash(CodecUtils.sha256Hex(tokenValue.trim()));
        if (record == null) {
            return null;
        }
        if (!tenantId.equals(record.getTenantId())) {
            // 跨租户探测：不能因为「查到了但不是你租户的」就暴露存在性，一律当成没查到
            log.warn("按令牌定位命中了其它租户的记录，已按未命中处理: tenantId={}, ownerTenantId={}",
                    tenantId, record.getTenantId());
            return null;
        }
        return OidcTokenRecordVO.of(record, LocalDateTime.now());
    }

    public OidcTokenStatsVO stats(Long tenantId, LocalDateTime from, LocalDateTime to) {
        LocalDateTime end = to == null ? LocalDateTime.now() : to;
        LocalDateTime start = from == null ? end.minusDays(30) : from;
        List<OidcTokenStatVO> byStatus = recordMapper.countByStatus(tenantId, start, end);
        List<OidcTokenStatVO> byPhase = eventMapper.countByPhase(tenantId, start, end);
        return OidcTokenStatsVO.builder()
                .from(start)
                .to(end)
                .totalRecords(sum(byStatus, OidcTokenStatVO::getTotal))
                .liveRecords(sum(byStatus, OidcTokenStatVO::getActiveTotal))
                .revokedRecords(sum(byStatus, OidcTokenStatVO::getRevokedTotal))
                .totalEvents(sum(byPhase, OidcTokenStatVO::getTotal))
                .failedEvents(sum(byPhase, OidcTokenStatVO::getFailureTotal))
                .byStatus(byStatus)
                .byGrantType(recordMapper.countByGrantType(tenantId, start, end))
                .dailyRecords(recordMapper.dailySeries(tenantId, start, end))
                .byPhase(byPhase)
                .dailyEvents(eventMapper.dailySeries(tenantId, start, end))
                .build();
    }

    // ================================================================== 吊销

    /**
     * 吊销结果。
     *
     * @param requested 台账里符合条件的授权条数
     * @param revoked   真的在授权服务器上作废了令牌的条数
     * @param missing   台账有、但 {@code oauth2_authorization} 里已经没有的条数。
     *                  这不是错误：SAS 那边可能已被清理任务或应用删除清掉，
     *                  此时台账被标成 {@code REMOVED}，返回可读说明而不是 500
     */
    public record RevokeResult(int requested, int revoked, int missing, String revokeSource) {
    }

    /** 管理员吊销单条授权，理由必填。 */
    public RevokeResult revoke(Long tenantId, Long id, String reason, String actor) {
        OidcTokenRecordEntity record = requireOwned(tenantId, id);
        requireReason(reason);
        if (!OidcTokenStatus.isLive(record.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "该授权当前状态是 " + record.getStatus() + "，没有可吊销的令牌");
        }
        boolean revoked = revokeOne(record, OidcRevokeSource.CONSOLE, reason.trim(), actor);
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("revokeSource", OidcRevokeSource.CONSOLE);
        detail.put("reason", reason.trim());
        detail.put("clientId", record.getClientId());
        detail.put("grantType", record.getGrantType());
        detail.put("scopes", record.getScopes());
        detail.put("principalName", record.getPrincipalName());
        recordService.auditGovernance(new OidcTokenRecordService.GovernanceAudit(
                tenantId, record.getAppId(), EVENT_REVOKED, record.getAuthorizationId(),
                record.getAppName(), null, null, actor, null,
                revoked ? AuditResult.SUCCESS : AuditResult.FAILURE, detail,
                revoked ? null : ErrorCode.NOT_FOUND.name(),
                revoked ? null : "授权服务器上已无此授权，台账已标记为 REMOVED"));
        return new RevokeResult(1, revoked ? 1 : 0, revoked ? 0 : 1, OidcRevokeSource.CONSOLE);
    }

    /** 按用户批量吊销，理由必填。一次批量只写一条审计。 */
    public RevokeResult revokeByUser(Long tenantId, Long userId, String reason, String actor) {
        if (userId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "缺少用户 ID");
        }
        requireReason(reason);
        List<OidcTokenRecordEntity> rows = liveRows(new LambdaQueryWrapper<OidcTokenRecordEntity>()
                .eq(OidcTokenRecordEntity::getTenantId, tenantId)
                .eq(OidcTokenRecordEntity::getUserId, userId));
        return revokeAll(rows, OidcRevokeSource.CONSOLE, reason.trim(), actor, tenantId, null,
                "userId=" + userId);
    }

    /** 按应用批量吊销，理由必填。一次批量只写一条审计。 */
    public RevokeResult revokeByApp(Long tenantId, Long appId, String reason, String actor) {
        if (appId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "缺少应用 ID");
        }
        requireReason(reason);
        List<OidcTokenRecordEntity> rows = liveRows(new LambdaQueryWrapper<OidcTokenRecordEntity>()
                .eq(OidcTokenRecordEntity::getTenantId, tenantId)
                .eq(OidcTokenRecordEntity::getAppId, appId));
        return revokeAll(rows, OidcRevokeSource.CONSOLE, reason.trim(), actor, tenantId, appId,
                "appId=" + appId);
    }

    /**
     * 会话处置联动：管理员强制下线、按用户批量下线、告警自动处置、账号停用离职。
     *
     * <p><b>用户自助登出不走这里。</b>控制台自身就是一个 OIDC 客户端（{@code nexusiam-console}，PKCE），
     * 自助登出联动会一并吊销它自己的令牌；且对只需退出某一个应用的用户而言，
     * 吊销其全部应用的令牌范围过大。</p>
     *
     * <p>失败一律 swallow-and-log，<b>绝不因为令牌吊销失败而让会话吊销回滚</b>：
     * 会话已经终止，这是既成事实，令牌侧尽可能吊销，未吊销的留在台账上等待下一次处置。</p>
     *
     * @return 实际吊销的授权条数
     */
    public int revokeForDisposal(Long tenantId, Long userId, String revokeSource, String reason, String actor) {
        if (tenantId == null || userId == null) {
            return 0;
        }
        try {
            List<OidcTokenRecordEntity> rows = liveRows(new LambdaQueryWrapper<OidcTokenRecordEntity>()
                    .eq(OidcTokenRecordEntity::getTenantId, tenantId)
                    .eq(OidcTokenRecordEntity::getUserId, userId));
            if (rows.isEmpty()) {
                return 0;
            }
            RevokeResult result = revokeAll(rows, revokeSource, reason, actor, tenantId, null,
                    "userId=" + userId);
            log.info("会话处置联动吊销 OIDC 令牌: tenantId={}, userId={}, source={}, revoked={}/{}",
                    tenantId, userId, revokeSource, result.revoked(), result.requested());
            return result.revoked();
        } catch (RuntimeException e) {
            log.warn("会话处置联动吊销 OIDC 令牌失败，会话吊销不受影响: tenantId={}, userId={}, err={}",
                    tenantId, userId, e.getMessage());
            return 0;
        }
    }

    /**
     * 应用被删除、或其 OIDC 注册客户端被注销时，按 {@code app_id} 同步台账。
     *
     * <p><b>为什么必须补这一步</b>：{@code OidcClientRegistrar.remove} 是用 {@code jdbcTemplate}
     * 硬删三张 SAS 表的，<b>完全绕过装饰器</b>。不补这一步台账里就会留下大量 {@code status=ACTIVE}
     * 的失效行：管控页面仍列出它们、{@code /userinfo} 继续放行它们，
     * 而 {@code APP_DELETED} 这个吊销来源永远不可达。</p>
     *
     * <p>这里只改台账、不作废 SAS 的令牌：那些行随后即被硬删，作废是冗余步骤。</p>
     *
     * <p>用 {@code app_id} 而不是 {@code client_id} 作键：应用删除事件带的就是 app_id，
     * 而此时 {@code nxi_app} 已被逻辑删除，按 client_id 反查应用反而查不到。</p>
     */
    public int markRevokedByAppId(Long appId, String reason) {
        if (appId == null) {
            return 0;
        }
        try {
            int marked = recordMapper.markRevokedByAppId(appId, OidcTokenStatus.REVOKED,
                    OidcRevokeSource.APP_DELETED, LocalDateTime.now().truncatedTo(ChronoUnit.MILLIS),
                    null, truncate(reason, 512));
            if (marked > 0) {
                log.info("应用删除，台账同步吊销 {} 条 OIDC 授权: appId={}", marked, appId);
            }
            return marked;
        } catch (RuntimeException e) {
            log.warn("应用删除时同步 OIDC 令牌台账失败: appId={}, err={}", appId, e.getMessage());
            return 0;
        }
    }

    /**
     * 这个应用的 OIDC 注册客户端是否已经不存在了。
     *
     * <p>{@code OidcClientRegistrar.sync} 在三种情况下会把注册客户端删掉：协议换成 SAML2 / CAS / JWT、
     * 应用被停用或归档、client_id 被换掉。这三种都只发 {@code app.updated} 事件，
     * 仅凭事件类型无法区分，但「注册客户端还在不在」这一个判据把它们全覆盖了。</p>
     *
     * <p>对本来就不是 OIDC 的应用（SAML / CAS），这个判据恒为 true，而它们在台账里根本没有行，
     * 标记是一次空操作，因此不需要先判协议。</p>
     */
    public boolean appOidcClientMissing(Long appId) {
        if (appId == null) {
            return false;
        }
        try {
            AppEntity app = appMapper.selectById(appId);
            if (app == null || app.getClientId() == null || app.getClientId().isBlank()) {
                // 应用行已经没了（逻辑删除）或从来就没有 client_id
                return true;
            }
            RegisteredClientRepository repository = clientRepositoryProvider.getIfAvailable();
            if (repository == null) {
                // 仓库没装配时不能断言「客户端不存在」，否则一次启动时序问题就会误杀整个应用的令牌
                return false;
            }
            return repository.findByClientId(app.getClientId()) == null;
        } catch (RuntimeException e) {
            log.debug("检查应用的 OIDC 注册客户端失败，按仍存在处理: appId={}, err={}", appId, e.getMessage());
            return false;
        }
    }

    private RevokeResult revokeAll(List<OidcTokenRecordEntity> rows, String revokeSource, String reason,
                                   String actor, Long tenantId, Long appId, String targetLabel) {
        if (rows.isEmpty()) {
            return new RevokeResult(0, 0, 0, revokeSource);
        }
        // counters[0] = 真的作废了令牌的条数，counters[1] = 授权服务器上已经查不到的条数
        int[] counters = new int[2];
        for (OidcTokenRecordEntity row : rows) {
            if (revokeOne(row, revokeSource, reason, actor)) {
                counters[0]++;
            } else {
                counters[1]++;
            }
        }
        int revoked = counters[0];
        int missing = counters[1];
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("revokeSource", revokeSource);
        detail.put("reason", reason);
        detail.put("target", targetLabel);
        detail.put("requested", rows.size());
        detail.put("revoked", revoked);
        detail.put("missing", missing);
        recordService.auditGovernance(new OidcTokenRecordService.GovernanceAudit(
                tenantId, appId, EVENT_REVOKED_BULK, null, targetLabel, null, null, actor, null,
                AuditResult.SUCCESS, detail, null, null));
        return new RevokeResult(rows.size(), revoked, missing, revokeSource);
    }

    /**
     * 吊销一条授权下的全部令牌。
     *
     * <p>对 access / refresh / id_token / 授权码 / 设备码 / 用户码<b>逐项</b>置
     * {@code metadata.token.invalidated}，比 SAS 自身的级联更彻底：SAS 只在吊销 refresh token 时
     * 一并作废 access token 与授权码，吊销 access token 时不连带任何其它令牌。</p>
     *
     * @return true 表示已在授权服务器上作废令牌；false 表示 SAS 侧已不存在这条授权
     */
    private boolean revokeOne(OidcTokenRecordEntity record, String revokeSource, String reason, String actor) {
        // 标记必须挂在所有吊销路径共同的收口上：单条吊销、按用户/按应用批量、会话处置联动、
        // 撤回同意都经过这里。只覆盖批量路径时，详情页的单条吊销在装饰器看来是一次无主的作废，
        // 形状与毒码保护相同，链路上会多出一条 CODE_POISONED
        Boolean outcome = OidcRevocationScope.call(new OidcRevocationScope.Source(revokeSource, reason, actor),
                () -> doRevokeOne(record, revokeSource, reason, actor));
        return Boolean.TRUE.equals(outcome);
    }

    private boolean doRevokeOne(OidcTokenRecordEntity record, String revokeSource, String reason, String actor) {
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.MILLIS);
        OAuth2Authorization authorization = null;
        try {
            authorization = authorizationService.findById(record.getAuthorizationId());
        } catch (RuntimeException e) {
            log.warn("读取授权失败，仅更新台账: authorizationId={}, err={}",
                    record.getAuthorizationId(), e.getMessage());
        }
        if (authorization == null) {
            // 台账有、SAS 那边没有：可能已被清理任务或应用删除清掉。
            // 这不是错误，标成 REMOVED 让页面如实反映，绝不能抛 500
            markTerminal(record.getId(), OidcTokenStatus.REMOVED, revokeSource, reason, actor, now);
            return false;
        }
        // 台账先写：装饰器随后到达时看见 revoke_source 已有值就不会覆盖，
        // 于是这次吊销不会被重标成 RFC7009
        markTerminal(record.getId(), OidcTokenStatus.REVOKED, revokeSource, reason, actor, now);
        authorizationService.save(invalidateAll(authorization));
        return true;
    }

    private void markTerminal(Long id, String status, String revokeSource, String reason,
                              String actor, LocalDateTime now) {
        OidcTokenRecordEntity update = new OidcTokenRecordEntity();
        update.setId(id);
        update.setStatus(status);
        update.setRevokeSource(revokeSource);
        update.setRevokedAt(now);
        update.setRevokedBy(truncate(actor, 64));
        update.setRevokedReason(truncate(reason, 512));
        // update-strategy 是 not_null，null 字段整体被忽略，因此这里只会写上面这六列
        recordMapper.updateById(update);
    }

    /**
     * 把一条授权下的全部令牌置为已作废。
     *
     * <p>{@code OAuth2Authorization.Builder} 的 tokens 是按<b>令牌类</b>做键的，
     * 所以 {@code token(t, metadataConsumer)} 对已存在的类型是「同一个值、换一份元数据」，
     * 不会重复叠加。这也是刷新时旧 refresh token 不再出现在授权对象中的原因。</p>
     */
    static OAuth2Authorization invalidateAll(OAuth2Authorization authorization) {
        OAuth2Authorization.Builder builder = OAuth2Authorization.from(authorization);
        invalidate(builder, authorization.getAccessToken());
        invalidate(builder, authorization.getRefreshToken());
        invalidate(builder, authorization.getToken(OidcIdToken.class));
        invalidate(builder, authorization.getToken(OAuth2AuthorizationCode.class));
        invalidate(builder, authorization.getToken(OAuth2DeviceCode.class));
        invalidate(builder, authorization.getToken(OAuth2UserCode.class));
        return builder.build();
    }

    private static void invalidate(OAuth2Authorization.Builder builder,
                                   OAuth2Authorization.Token<?> token) {
        if (token != null && token.getToken() != null && !token.isInvalidated()) {
            builder.token(token.getToken(),
                    metadata -> metadata.put(OAuth2Authorization.Token.INVALIDATED_METADATA_NAME, true));
        }
    }

    // ================================================================== 明文回显

    /**
     * 按需回显一条授权下<b>当前仍存在于授权服务器上</b>的令牌明文。
     *
     * <p>三个事实决定了这个方法的形状：</p>
     * <ol>
     *   <li><b>明文只有一个来源。</b>台账存的是 SHA-256（{@code 02_protocol_app.sql} 那六列的注释
     *       写的就是「令牌明文一律不落库」），哈希不可逆；明文只在 SAS 自己的
     *       {@code oauth2_authorization} 里，而清理任务默认 7 天就删它、台账留 180 天。
     *       因此本方法<b>只能覆盖当前仍存活的那一部分授权</b>：历史行无法取得明文，
     *       由 {@code notice} 如实说明，不返回空值使管理员误判「该令牌没有明文」。</li>
     *   <li><b>只回显、不落地。</b>返回值是一次性的：不写库、不进缓存、不写日志、不进审计明细，
     *       载体 {@link OidcTokenRevealVO} 也刻意不生成 {@code toString()}——
     *       否则一句 {@code log.info("{}", vo)} 就能把一批活凭据写进日志文件。</li>
     *   <li><b>被作废的令牌仍然回显，但必须标注。</b>SAS 的作废只是置一个元数据位，行与值都还在。
     *       取证时需要用它比对已泄漏的令牌；若不给 {@code invalidated}/{@code expired}，
     *       管理员会判定取得的是有效凭据，调用接口收到 401 后误判本功能异常。</li>
     * </ol>
     *
     * <p><b>不写链路流水。</b>本类的吊销与撤回同意之所以在流水里留痕，是因为它们都会触发一次 SAS 的
     * {@code save}/{@code remove}，装饰器一并记下了那一跳；回显明文不改变任何协议状态，没有对应的装饰器调用。
     * 而且流水行的租户需按 {@code client_id} 反查应用确定，两个内置客户端没有 {@code nxi_app} 行、
     * 会落到租户 0，那条流水在详情抽屉里无法查出，审计哈希链才是它唯一可靠的痕迹，
     * 这也符合流水表「协议链路上的一跳」的定位。</p>
     */
    public OidcTokenRevealVO reveal(Long tenantId, Long id, String reason, String actor) {
        if (!properties.isTokenRevealEnabled()) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "本平台已关闭令牌明文回显（nexusiam.oidc.token-reveal-enabled=false）");
        }
        OidcTokenRecordEntity record = requireOwned(tenantId, id);
        if (!hasText(reason)) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "查看令牌明文必须填写理由，理由会写进审计明细");
        }
        LocalDateTime now = LocalDateTime.now();
        List<OidcTokenRevealVO.RevealedToken> tokens = new ArrayList<>();
        String notice = null;
        String errorCode = null;
        OAuth2Authorization authorization = null;
        try {
            authorization = authorizationService.findById(record.getAuthorizationId());
        } catch (RuntimeException e) {
            // 异常消息可能带 SQL 片段，不进返回值；对外只给可读说明，细节留给日志
            log.warn("回显令牌明文时读取授权失败: authorizationId={}, err={}",
                    record.getAuthorizationId(), e.getMessage());
            notice = "读取授权服务器失败，请稍后重试或检查数据库连接";
            errorCode = ErrorCode.INTERNAL_ERROR.name();
        }
        if (errorCode == null && authorization == null) {
            notice = "授权服务器上已经没有这条授权（保留期清理与应用删除都会移除它），令牌明文不可恢复。"
                    + "台账里的指纹仍在，可用于与持有的令牌比对。";
            errorCode = ErrorCode.NOT_FOUND.name();
        }
        if (authorization != null) {
            // 与 invalidateAll 同一份六种令牌的清单：那边逐项作废，这边逐项回显，
            // 两处必须一致，否则管理员会以为「作废了六个、只看到四个」是功能坏了
            collectToken(tokens, OidcTokenRevealVO.TYPE_ACCESS_TOKEN, "访问令牌",
                    authorization.getAccessToken(), now);
            collectToken(tokens, OidcTokenRevealVO.TYPE_REFRESH_TOKEN, "刷新令牌",
                    authorization.getRefreshToken(), now);
            collectToken(tokens, OidcTokenRevealVO.TYPE_ID_TOKEN, "id_token",
                    authorization.getToken(OidcIdToken.class), now);
            collectToken(tokens, OidcTokenRevealVO.TYPE_AUTHORIZATION_CODE, "授权码",
                    authorization.getToken(OAuth2AuthorizationCode.class), now);
            collectToken(tokens, OidcTokenRevealVO.TYPE_DEVICE_CODE, "设备码",
                    authorization.getToken(OAuth2DeviceCode.class), now);
            collectToken(tokens, OidcTokenRevealVO.TYPE_USER_CODE, "用户码",
                    authorization.getToken(OAuth2UserCode.class), now);
            if (tokens.isEmpty() && notice == null) {
                notice = "这条授权在授权服务器上还在，但没有任何令牌值"
                        + "（例如只保存了同意态、尚未签发令牌）。";
            }
        }

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("reason", reason.trim());
        detail.put("clientId", record.getClientId());
        detail.put("grantType", record.getGrantType());
        detail.put("scopes", record.getScopes());
        detail.put("principalName", record.getPrincipalName());
        detail.put("recordStatus", record.getStatus());
        // 只放类型与指纹。审计日志是明文存储且可导出的，令牌值进去就等于在日志里又存了一份凭据
        detail.put("revealedCount", tokens.size());
        detail.put("revealedTypes", tokens.stream()
                .map(OidcTokenRevealVO.RevealedToken::getType).toList());
        detail.put("revealedFingerprints", tokens.stream()
                .map(OidcTokenRevealVO.RevealedToken::getFingerprint).toList());
        recordService.auditGovernance(new OidcTokenRecordService.GovernanceAudit(
                tenantId, record.getAppId(), EVENT_PLAINTEXT_REVEALED, record.getAuthorizationId(),
                record.getAppName(), null, null, actor, null,
                tokens.isEmpty() ? AuditResult.FAILURE : AuditResult.SUCCESS, detail,
                errorCode, notice));

        return OidcTokenRevealVO.builder()
                .authorizationId(record.getAuthorizationId())
                .clientId(record.getClientId())
                .appName(record.getAppName())
                .principalName(record.getPrincipalName())
                .status(record.getStatus())
                .tokens(tokens)
                .notice(notice)
                .build();
    }

    /**
     * 把一个令牌收进回显列表；值为空的直接跳过。
     *
     * <p>指纹与台账列表用同一段算法（{@link OidcTokenRecordVO#fingerprint}）：
     * 管理员靠这段短标识核对弹窗里的令牌是否对应列表上那一行，截断规则必须只有一份。</p>
     */
    private static void collectToken(List<OidcTokenRevealVO.RevealedToken> out, String type, String label,
                                     OAuth2Authorization.Token<?> token, LocalDateTime now) {
        if (token == null || token.getToken() == null) {
            return;
        }
        String value = token.getToken().getTokenValue();
        if (value == null || value.isBlank()) {
            return;
        }
        LocalDateTime expiresAt = OidcTokenRecordService.at(token.getToken().getExpiresAt());
        out.add(OidcTokenRevealVO.RevealedToken.builder()
                .type(type)
                .label(label)
                .value(value)
                .fingerprint(OidcTokenRecordVO.fingerprint(CodecUtils.sha256Hex(value)))
                .issuedAt(OidcTokenRecordService.at(token.getToken().getIssuedAt()))
                .expiresAt(expiresAt)
                .invalidated(token.isInvalidated())
                .expired(expiresAt != null && expiresAt.isBefore(now))
                .build());
    }

    // ================================================================== 撤回同意

    /**
     * 管理员撤回某条授权对应的同意：删掉 {@code oauth2_authorization_consent} 里的那一行，
     * 并吊销该用户在该应用下的全部活令牌。
     *
     * <p>两件事必须一起做：只删同意行的话，应用手里的 refresh token 还能继续续期，
     * 用户下次登录才会重新看到同意页；只吊销令牌的话，同意还在，用户下次登录不会重新被问一次。
     * 「撤回授权」在用户心里的意思就是这两件都发生。</p>
     */
    public RevokeResult withdrawConsent(Long tenantId, Long id, String actor) {
        OidcTokenRecordEntity record = requireOwned(tenantId, id);
        boolean removed = removeConsentRow(record.getClientId(), record.getPrincipalName());
        List<OidcTokenRecordEntity> rows = liveRows(new LambdaQueryWrapper<OidcTokenRecordEntity>()
                .eq(OidcTokenRecordEntity::getTenantId, tenantId)
                .eq(OidcTokenRecordEntity::getUserId, record.getUserId())
                .eq(OidcTokenRecordEntity::getClientId, record.getClientId()));
        String reason = removed ? "管理员撤回授权同意" : "管理员撤回授权（该应用未记录同意，仅吊销令牌）";
        RevokeResult result = revokeAll(rows, OidcRevokeSource.CONSENT_WITHDRAWN, reason, actor,
                tenantId, record.getAppId(), "clientId=" + record.getClientId());
        if (!removed) {
            log.info("撤回授权时未找到同意记录，仅吊销令牌: clientId={}, principalName={}",
                    record.getClientId(), record.getPrincipalName());
        }
        return result;
    }

    /**
     * 自助：我授权过的应用。
     *
     * <p>从台账按 {@code (user_id, client_id)} 聚合，而不是从 {@code oauth2_authorization_consent} 取——
     * 后者只有 {@code principal_name}，而登录名<b>可改可复用</b>，用户改个名就对不上号了。</p>
     */
    public List<OidcAuthorizedAppVO> myAuthorizedApps(Long tenantId, Long userId) {
        List<OidcTokenRecordEntity> rows = recordMapper.selectList(new LambdaQueryWrapper<OidcTokenRecordEntity>()
                .eq(OidcTokenRecordEntity::getTenantId, tenantId)
                .eq(OidcTokenRecordEntity::getUserId, userId)
                .isNotNull(OidcTokenRecordEntity::getClientId)
                .orderByDesc(OidcTokenRecordEntity::getId)
                .last("LIMIT " + MAX_SELF_SERVICE_ROWS));
        Map<String, List<OidcTokenRecordEntity>> byClient = new LinkedHashMap<>();
        for (OidcTokenRecordEntity row : rows) {
            byClient.computeIfAbsent(row.getClientId(), key -> new ArrayList<>()).add(row);
        }
        List<OidcAuthorizedAppVO> result = new ArrayList<>();
        for (Map.Entry<String, List<OidcTokenRecordEntity>> entry : byClient.entrySet()) {
            List<OidcTokenRecordEntity> group = entry.getValue();
            OidcTokenRecordEntity latest = group.get(0);
            List<Long> ids = new ArrayList<>();
            int live = 0;
            LocalDateTime first = null;
            LocalDateTime last = null;
            LocalDateTime consentAt = null;
            for (OidcTokenRecordEntity row : group) {
                ids.add(row.getId());
                if (OidcTokenStatus.isLive(row.getStatus())) {
                    live++;
                }
                if (row.getTokenIssuedAt() != null) {
                    first = first == null || row.getTokenIssuedAt().isBefore(first) ? row.getTokenIssuedAt() : first;
                    last = last == null || row.getTokenIssuedAt().isAfter(last) ? row.getTokenIssuedAt() : last;
                }
                if (row.getConsentAt() != null
                        && (consentAt == null || row.getConsentAt().isAfter(consentAt))) {
                    consentAt = row.getConsentAt();
                }
            }
            result.add(OidcAuthorizedAppVO.builder()
                    .appId(latest.getAppId())
                    .appName(latest.getAppName())
                    .clientId(entry.getKey())
                    .scopes(latest.getScopes())
                    .liveTokens(live)
                    .totalTokens(group.size())
                    .firstIssuedAt(first)
                    .lastIssuedAt(last)
                    .consentAt(consentAt)
                    .recordIds(ids)
                    .build());
        }
        return result;
    }

    /**
     * 自助撤回：删掉我对某个应用的同意，并吊销该应用名下我的全部活令牌。
     *
     * @param userId 必须来自安全上下文，<b>绝不能来自请求体</b>——否则就是替别人撤回授权
     */
    public RevokeResult withdrawMyConsent(Long tenantId, Long userId, Long appId) {
        if (appId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "缺少应用 ID");
        }
        List<OidcTokenRecordEntity> rows = recordMapper.selectList(new LambdaQueryWrapper<OidcTokenRecordEntity>()
                .eq(OidcTokenRecordEntity::getTenantId, tenantId)
                .eq(OidcTokenRecordEntity::getUserId, userId)
                .eq(OidcTokenRecordEntity::getAppId, appId));
        if (rows.isEmpty()) {
            throw new BizException(ErrorCode.NOT_FOUND, "没有你对该应用的授权记录");
        }
        OidcTokenRecordEntity sample = rows.get(0);
        boolean removed = removeConsentRow(sample.getClientId(), sample.getPrincipalName());
        List<OidcTokenRecordEntity> live = rows.stream()
                .filter(row -> OidcTokenStatus.isLive(row.getStatus()))
                .toList();
        // 自助操作不进审计哈希链的操作人字段留空是没意义的：这里的操作人就是本人，显式写上
        RevokeResult result = revokeAll(live, OidcRevokeSource.CONSENT_WITHDRAWN,
                "用户自助撤回授权", String.valueOf(userId), tenantId, appId, "clientId=" + sample.getClientId());
        if (!removed) {
            log.debug("自助撤回时未找到同意记录，仅吊销令牌: clientId={}", sample.getClientId());
        }
        return result;
    }

    /**
     * 删掉一行 {@code oauth2_authorization_consent}。
     *
     * <p>必须先把 OAuth2 client_id 换成 SAS 内部主键：{@code OidcClientRegistrar} 把
     * {@code RegisteredClient.id} 设成一个 UUID，与 OAuth2 的 {@code client_id} 不是一回事
     * （{@code SingleLogoutService} 里那个反查 BUG 正是把两者混为一谈）。</p>
     *
     * @return 是否真的删掉了一行
     */
    private boolean removeConsentRow(String clientId, String principalName) {
        if (!hasText(clientId) || !hasText(principalName)) {
            return false;
        }
        RegisteredClientRepository repository = clientRepositoryProvider.getIfAvailable();
        if (repository == null) {
            log.warn("RegisteredClientRepository 未就绪，无法撤回授权同意: clientId={}", clientId);
            return false;
        }
        try {
            RegisteredClient client = repository.findByClientId(clientId);
            if (client == null) {
                return false;
            }
            OAuth2AuthorizationConsent consent = consentService.findById(client.getId(), principalName);
            if (consent == null) {
                return false;
            }
            consentService.remove(consent);
            return true;
        } catch (RuntimeException e) {
            log.warn("撤回授权同意失败: clientId={}, err={}", clientId, e.getMessage());
            return false;
        }
    }

    // ================================================================== 辅助

    private List<OidcTokenRecordEntity> liveRows(LambdaQueryWrapper<OidcTokenRecordEntity> wrapper) {
        wrapper.in(OidcTokenRecordEntity::getStatus, OidcTokenStatus.PENDING_CONSENT,
                        OidcTokenStatus.CODE_ISSUED, OidcTokenStatus.ACTIVE)
                .orderByAsc(OidcTokenRecordEntity::getId)
                .last("LIMIT " + MAX_BULK);
        return recordMapper.selectList(wrapper);
    }

    private OidcTokenRecordEntity requireOwned(Long tenantId, Long id) {
        if (id == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "缺少台账 ID");
        }
        OidcTokenRecordEntity record = recordMapper.selectById(id);
        if (record == null || !tenantId.equals(record.getTenantId())) {
            // 跨租户一律报「不存在」，不报「无权」：后者等于告诉调用方这条记录确实存在
            throw new BizException(ErrorCode.NOT_FOUND, "令牌授权记录不存在");
        }
        return record;
    }

    private static void requireReason(String reason) {
        if (!hasText(reason)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "吊销令牌必须填写理由，理由会写进审计明细");
        }
    }

    private static long sum(List<OidcTokenStatVO> rows, java.util.function.Function<OidcTokenStatVO, Long> getter) {
        long total = 0;
        for (OidcTokenStatVO row : rows) {
            Long value = getter.apply(row);
            total += value == null ? 0 : value;
        }
        return total;
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static String trim(String value) {
        return value == null ? null : value.trim();
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}

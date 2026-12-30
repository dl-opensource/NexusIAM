package com.nexusiam.app.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.app.dto.AppQuery;
import com.nexusiam.app.dto.AppSecretRotateRequest;
import com.nexusiam.app.dto.AppStatusRequest;
import com.nexusiam.app.dto.AppUpsertRequest;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.provisioning.ProvisioningConfig;
import com.nexusiam.app.support.AppProtocol;
import com.nexusiam.app.support.SecretMasking;
import com.nexusiam.app.vo.AppDetailVO;
import com.nexusiam.app.vo.AppListVO;
import com.nexusiam.app.vo.AppSecretVO;
import com.nexusiam.app.vo.AppUsageVO;
import com.nexusiam.app.vo.AppVO;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.oidc.OidcSubjectResolver;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.service.TenantQuotaService;
import com.nexusiam.sso.cas.entity.CasServiceRecord;
import com.nexusiam.sso.cas.mapper.CasServiceMapper;
import com.nexusiam.sso.saml.SamlSpEntity;
import com.nexusiam.sso.saml.SamlSpMapper;
import com.nexusiam.sync.service.SourceConfigSecrets;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.net.URISyntaxException;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * 应用注册与凭据管理。
 *
 * <p>租户隔离：MyBatis-Plus 租户拦截器已刻意关闭，本类所有查询显式带上 tenant_id 条件；
 * client_id 是唯一的全局标识（协议层按 client_id 反查租户），因此 clientId 相关查询不带租户条件。</p>
 *
 * <p>凭据存放：DDL 未提供独立密钥列，密钥密文/哈希/宽限期以保留键 {@code _credential}
 * 存于 jwt_config JSON 中，任何 VO、日志、审计明细都只出现脱敏指纹。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AppService {

    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_DISABLED = "DISABLED";
    public static final String STATUS_ARCHIVED = "ARCHIVED";

    /** 协议参数 JSON 中存放凭据材料的保留键，对外一律剔除 */
    public static final String CREDENTIAL_KEY = "_credential";
    public static final String CFG_REDIRECT_URIS = "redirectUris";
    public static final String CFG_POST_LOGOUT_URIS = "postLogoutRedirectUris";

    /**
     * 后端通道登出端点（OIDC Back-Channel Logout 1.0）。平台向它 POST 一张签过名的登出令牌，
     * 由应用服务端自己清掉本地会话。
     *
     * <p>与 {@link #CFG_POST_LOGOUT_URIS} 不同：后者是 RP-Initiated Logout 完成后的浏览器回跳
     * 白名单，本项是登出通知的接收端点。用回跳地址作登出端点会把登出令牌 POST 到登录回调页。</p>
     */
    public static final String CFG_BACKCHANNEL_LOGOUT_URI = "backchannelLogoutUri";

    /**
     * 前端通道登出端点。平台让浏览器直接访问它（隐藏 iframe 或跳转），应用据此清本地会话。
     *
     * <p>留空时 {@code SingleLogoutService} 回落到 {@code nxi_app.home_url} 并附加
     * {@code nexusiam_logout=1}。这是协议中立的兜底推断，应用不识别该参数则不会清除会话。</p>
     */
    public static final String CFG_FRONTCHANNEL_LOGOUT_URI = "frontchannelLogoutUri";

    /**
     * OIDC 令牌 {@code sub} 的取值来源：{@code ID}（数据库主键，默认）/ {@code UUID} / {@code EMAIL}。
     *
     * <p>词表归 {@link OidcSubjectResolver#SOURCES} 所有，这里只声明键名；取值含义、回落级联
     * 与解析都在那边，本类负责保存期的归一化与校验。</p>
     *
     * <p><b>只有 {@link AppProtocol#supportsSubjectSource()} 的协议写这个键</b>
     * （OIDC / OAUTH2_PROXY / API 与 JWT 直发），因为只有它们签发的令牌含 {@code sub}。
     * SAML2 / CAS 的标识符是 NameID / CAS principal，PROXY / FORWARD_AUTH 不发令牌，
     * 存进去不生效，因此一律不存。</p>
     */
    public static final String CFG_SUB_SOURCE = "subSource";

    /**
     * JWT 直发令牌的有效期（秒）。仅 {@link AppProtocol#JWT} 应用会写这个键。
     *
     * <p>与 OIDC 的 access_token TTL 分开：后者在 {@code OidcClientRegistrar} 里随注册客户端保存，
     * 而 JWT 协议不注册客户端。</p>
     *
     * <p>默认 3600 秒、下限 60 秒、上限 86400 秒。下限 60 秒用于容纳机器间时钟偏差，
     * 过短的有效期会让令牌恒定过期且只表现为验签失败；上限 24 小时把泄露暴露窗口限制在一天内 ——
     * 直发令牌没有刷新机制，有效期即全部暴露窗口。</p>
     */
    public static final String CFG_JWT_TTL_SECONDS = "jwtTtlSeconds";

    public static final int JWT_TTL_DEFAULT_SECONDS = 3600;
    public static final int JWT_TTL_MIN_SECONDS = 60;
    public static final int JWT_TTL_MAX_SECONDS = 86400;

    /**
     * 本应用协议端点的每分钟请求上限。0 / 缺键都表示不限。
     *
     * <p>挂在协议参数 JSON 里而不是给 {@code nxi_app} 加列：本工程没有运行期迁移器，
     * 新列不会出现在存量库上。这个键与 {@code jwtTtlSeconds} 一样按协议各自取键、互不重叠，
     * 消费者是 {@code TenantQuotaService}。</p>
     */
    public static final String CFG_RATE_LIMIT_RPM = "rateLimitRpm";

    /** 与 {@code AppUpsertRequest.rateLimitRpm} 的 {@code @Max} 同值：保存期与运行期用同一道边界。 */
    public static final int RATE_LIMIT_RPM_MAX = 1_000_000;

    /** 用量统计的默认窗口天数，与审计统计看板一致。 */
    public static final int USAGE_DAYS_DEFAULT = 7;
    /**
     * 用量统计窗口上限。{@code nxi_audit_log} 只有 {@code (tenant_id, created_at)} 一类索引，
     * app_id 无独立索引，窗口越长扫描越多；365 天的跨月聚合足以拖慢库并影响协议端点。
     */
    public static final int USAGE_DAYS_MAX = 90;

    private static final String C_SECRET_CIPHER = "secretCipher";
    private static final String C_SECRET_HASH = "secretHash";
    private static final String C_SECRET_FINGERPRINT = "secretFingerprint";
    private static final String C_SECRET_UPDATED_AT = "secretUpdatedAt";
    private static final String C_PREVIOUS_HASH = "previousSecretHash";
    private static final String C_PREVIOUS_FINGERPRINT = "previousSecretFingerprint";
    private static final String C_PREVIOUS_EXPIRE_AT = "previousSecretExpireAt";

    private static final Set<String> STATUSES = Set.of(STATUS_ACTIVE, STATUS_DISABLED, STATUS_ARCHIVED);
    private static final Map<String, Set<String>> TRANSITIONS = Map.of(
            STATUS_ACTIVE, Set.of(STATUS_DISABLED, STATUS_ARCHIVED),
            STATUS_DISABLED, Set.of(STATUS_ACTIVE, STATUS_ARCHIVED),
            STATUS_ARCHIVED, Set.of());
    private static final Set<String> AUTHORIZATION_MODES = Set.of("EXPLICIT", "POLICY", "ALL");
    private static final Set<String> SSO_INITIATIONS = Set.of("SP", "IDP", "BOTH");

    private static final String CLIENT_ID_PREFIX = "nxi_";
    private static final int CLIENT_ID_RANDOM_LENGTH = 24;
    private static final int SECRET_LENGTH = 48;

    private final AppMapper appMapper;
    private final DataCryptoService dataCryptoService;
    private final SourceConfigSecrets configSecrets;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final OidcClientRegistrar oidcClientRegistrar;
    /**
     * 只用于 {@link #validateSubSource} 的重复邮箱计数。走裸 SQL 而不注入 {@code UserMapper}：
     * {@code nxi_user} 属身份模块，一个计数查询不值得把用户 mapper 引入应用注册链路
     * （{@code DataBootstrap} 与 {@code SingleLogoutService} 同样直接注入 {@code JdbcTemplate}）。
     */
    private final JdbcTemplate jdbcTemplate;
    /** 应用数配额。跨模块服务依赖与 {@code sync} / {@code ueba} 引身份服务的做法一致。 */
    private final TenantQuotaService tenantQuotaService;
    /**
     * 归属校验只读 {@code tenant_id} 一列，故直接注入 mapper 而非 {@code SamlSpService} /
     * {@code CasServiceRegistry}：后者还挂着签名密钥、字段目录与协议桥接，不值得为一次归属判定
     * 引入整条写链路（同 {@code UpstreamIdpService} 引 {@code IdSourceMapper}）。
     */
    private final SamlSpMapper samlSpMapper;
    private final CasServiceMapper casServiceMapper;

    /** 密钥轮换后旧密钥的宽限天数，避免在途客户端立刻失败 */
    @Value("${nexusiam.app.secret-grace-days:7}")
    private int secretGraceDays = 7;

    // ============================== 查询 ==============================

    public PageResult<AppListVO> page(AppQuery query) {
        AppQuery condition = query == null ? new AppQuery() : query;
        long tenantId = resolveTenantScope(condition.getTenantId());
        String keyword = condition.getKeyword();
        LambdaQueryWrapper<AppEntity> wrapper = new LambdaQueryWrapper<AppEntity>()
                .eq(AppEntity::getTenantId, tenantId)
                .eq(hasText(condition.getProtocol()), AppEntity::getProtocol, upper(condition.getProtocol()))
                .eq(hasText(condition.getStatus()), AppEntity::getStatus, upper(condition.getStatus()))
                .eq(hasText(condition.getCategory()), AppEntity::getCategory, trimOrNull(condition.getCategory()))
                .eq(hasText(condition.getAuthorizationMode()),
                        AppEntity::getAuthorizationMode, upper(condition.getAuthorizationMode()))
                .eq(condition.getVisibleInPortal() != null, AppEntity::getVisibleInPortal,
                        Boolean.TRUE.equals(condition.getVisibleInPortal()) ? 1 : 0)
                .and(keyword != null, w -> w.like(AppEntity::getName, keyword)
                        .or().like(AppEntity::getCode, keyword)
                        .or().like(AppEntity::getClientId, keyword)
                        .or().like(AppEntity::getDescription, keyword))
                .orderByAsc(AppEntity::getSortNo)
                .orderByDesc(AppEntity::getId);
        IPage<AppEntity> page = appMapper.selectPage(
                Page.of(condition.getPageNum(), condition.getPageSize()), wrapper);
        return PageResult.of(page.getRecords().stream().map(AppListVO::from).toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    public AppDetailVO detail(Long id) {
        return toDetailVO(require(id));
    }

    public AppVO view(Long id) {
        return AppVO.from(require(id));
    }

    /**
     * 单个应用的用量快照：限流额度与当前窗口计数 + 窗口内归属本应用的审计事件聚合。
     *
     * <p>窗口按<b>自然日</b>对齐（今天往前数 days 天的 00:00）而非「此刻减 days×24 小时」，
     * 否则按天聚合的首个区间只覆盖半天。</p>
     */
    public AppUsageVO usage(Long id, Integer days) {
        AppEntity app = require(id);
        int window = days == null ? USAGE_DAYS_DEFAULT : Math.min(Math.max(1, days), USAGE_DAYS_MAX);
        LocalDate today = LocalDate.now();
        LocalDate firstDay = today.minusDays(window - 1L);
        LocalDateTime from = firstDay.atStartOfDay();
        AuditService.AppUsage aggregated = auditService.appUsage(app.getTenantId(), app.getId(), from);
        long[] rate = tenantQuotaService.appRateSnapshot(app.getClientId());

        AppUsageVO vo = new AppUsageVO();
        vo.setAppId(app.getId());
        vo.setCode(app.getCode());
        vo.setName(app.getName());
        vo.setClientId(app.getClientId());
        vo.setProtocol(app.getProtocol());
        vo.setDays(window);
        vo.setFrom(from.toString());
        vo.setRateLimitRpm((int) rate[0]);
        vo.setRateLimitUsed(rate[1]);
        vo.setTotalEvents(aggregated.total());
        vo.setByEventType(aggregated.byEventType());
        vo.setByResult(aggregated.byResult());
        List<AppUsageVO.DailyPoint> daily = new ArrayList<>(window);
        for (LocalDate day = firstDay; !day.isAfter(today); day = day.plusDays(1)) {
            AppUsageVO.DailyPoint point = new AppUsageVO.DailyPoint();
            point.setDate(day.toString());
            point.setCount(aggregated.byDay().getOrDefault(day.toString(), 0L));
            daily.add(point);
        }
        vo.setDaily(daily);
        return vo;
    }

    public AppEntity require(Long id) {
        AppEntity app = id == null ? null : appMapper.selectById(id);
        if (app == null) {
            throw new BizException(ErrorCode.APP_NOT_FOUND, "应用不存在: " + id);
        }
        SecurityUtils.requireSameTenant(app.getTenantId());
        return app;
    }

    /** 协议层入口：client_id 全局唯一，跨租户查找。 */
    public AppEntity findByClientId(String clientId) {
        if (!hasText(clientId)) {
            return null;
        }
        return appMapper.selectOne(new LambdaQueryWrapper<AppEntity>()
                .eq(AppEntity::getClientId, clientId.trim())
                .orderByDesc(AppEntity::getId)
                .last("LIMIT 1"));
    }

    public AppEntity requireByClientId(String clientId) {
        AppEntity app = findByClientId(clientId);
        if (app == null) {
            throw new BizException(ErrorCode.CLIENT_NOT_FOUND, "client_id 未注册: " + clientId);
        }
        return app;
    }

    /**
     * SAML SP 反查它被哪个应用引用。
     *
     * <p>方向与 {@code AppEntity.samlSpId} 相反：SP-Initiated 的 AuthnRequest 只带 issuer（SP entityId），
     * 查到 {@code nxi_saml_sp} 行后还需确定对应应用，否则授权模式配置在这条路径上无人读取。</p>
     *
     * <p>DDL 未对 SP 加唯一约束，同一 SP 可被多个应用引用。多行时取 id 最小的一行，与
     * {@link #findByClientId} 的「取最新」相反：这里要求稳定可预测，不随新建复制体漂移。</p>
     *
     * <p><b>必须按 SP 所属租户收窄</b>：{@code nxi_app.saml_sp_id} 是无外键约束的裸列，
     * 其他租户的应用可填入同一 id（保存期现已拒绝，存量脏行仍在）。缺该谓词时 {@code LIMIT 1}
     * 稳定命中 id 最小的跨租户应用，使 SP 所属租户的 SP-Initiated 登录永久失败。</p>
     *
     * @param tenantId SP 注册行上的 {@code tenant_id}，不是当前请求上下文里的租户
     */
    public AppEntity findBySamlSpId(Long tenantId, Long samlSpId) {
        if (tenantId == null || samlSpId == null) {
            return null;
        }
        return appMapper.selectOne(new LambdaQueryWrapper<AppEntity>()
                .eq(AppEntity::getTenantId, tenantId)
                .eq(AppEntity::getSamlSpId, samlSpId)
                .orderByAsc(AppEntity::getId)
                .last("LIMIT 1"));
    }

    /**
     * 协议层入口：按主键取应用，<b>不做租户断言</b>，查不到返回 {@code null}。
     *
     * <p>与 {@link #require} 的区别在失败方式：后者抛异常（管理 API 用错租户应当 403）。
     * 协议判定没有可用的租户上下文 —— Forward Auth 的路由先于会话命中，取不到只说明路由指向
     * 已不存在的应用，应由调用方按 fail-closed 处理，而不是抛出会把网关子请求变成 500 的异常。</p>
     */
    public AppEntity findById(Long id) {
        return id == null ? null : appMapper.selectById(id);
    }

    public AppEntity findByAppCode(Long tenantId, String code) {
        if (!hasText(code)) {
            return null;
        }
        long tenant = tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
        return appMapper.selectOne(new LambdaQueryWrapper<AppEntity>()
                .eq(AppEntity::getTenantId, tenant)
                .eq(AppEntity::getCode, code.trim())
                .orderByDesc(AppEntity::getId)
                .last("LIMIT 1"));
    }

    public AppEntity requireByAppCode(Long tenantId, String code) {
        AppEntity app = findByAppCode(tenantId, code);
        if (app == null) {
            throw new BizException(ErrorCode.APP_NOT_FOUND, "应用编码不存在: " + code);
        }
        return app;
    }

    // ============================== 变更 ==============================

    @Transactional(rollbackFor = Exception.class)
    public AppDetailVO create(AppUpsertRequest request) {
        // 平台级应用（tenant_id = 0）只能由平台管理员显式指定；不传就落在当前租户。
        // 归属只在创建时确定一次，之后的更新不会改变它（update 不读这个字段）
        long tenantId = resolveTenantScope(request.getTenantId());
        /*
         * 配额先于查重：配额已满时任何编码都建不出来，先报扩容需求更贴近实际处置动作。
         * 判的是经 resolveTenantScope 后将要落库的 tenantId，平台管理员代建计入目标租户额度。
         * 平台级应用（tenant_id = 0）不受限，配额服务在 nxi_tenant 里找不到该行。
         */
        tenantQuotaService.checkAppQuota(tenantId);
        AppProtocol protocol = AppProtocol.parse(request.getProtocol());
        String code = request.getCode().trim();
        if (findByAppCode(tenantId, code) != null) {
            throw new BizException(ErrorCode.CONFLICT, "应用编码已存在: " + code);
        }
        AppEntity entity = new AppEntity();
        entity.setTenantId(tenantId);
        entity.setCode(code);
        entity.setStatus(STATUS_ACTIVE);
        applyRequest(entity, request, protocol);

        String plainSecret = null;
        if (protocol.requiresClientCredential()) {
            entity.setClientId(resolveClientId(request.getClientId(), null));
            if (!isPublicClient(entity)) {
                plainSecret = CodecUtils.randomToken(SECRET_LENGTH);
                writeCredential(entity, plainSecret, 0);
            }
        }
        writeAppRow(() -> appMapper.insert(entity));
        syncOidcClient(entity, plainSecret);

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("code", entity.getCode());
        detail.put("protocol", entity.getProtocol());
        detail.put("clientId", entity.getClientId());
        detail.put("tenantId", entity.getTenantId());
        detail.put("publicClient", isPublicClient(entity));
        audit("app.created", entity, detail);
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.APP_CREATED, entity.getTenantId())
                .with("appId", entity.getId())
                .with("code", entity.getCode())
                .with("protocol", entity.getProtocol())
                .with("clientId", entity.getClientId()));

        AppDetailVO vo = toDetailVO(entity);
        vo.setClientSecret(plainSecret);
        return vo;
    }

    @Transactional(rollbackFor = Exception.class)
    public AppDetailVO update(Long id, AppUpsertRequest request) {
        AppEntity entity = require(id);
        AppProtocol protocol = AppProtocol.parse(request.getProtocol());
        String code = request.getCode().trim();
        if (!code.equals(entity.getCode())) {
            AppEntity duplicated = findByAppCode(entity.getTenantId(), code);
            if (duplicated != null && !Objects.equals(duplicated.getId(), entity.getId())) {
                throw new BizException(ErrorCode.CONFLICT, "应用编码已存在: " + code);
            }
        }
        boolean hadCredential = !readCredential(entity).isEmpty();
        String previousClientId = entity.getClientId();
        applyRequest(entity, request, protocol);
        entity.setCode(code);

        if (hasText(request.getClientId()) && !request.getClientId().trim().equals(entity.getClientId())) {
            entity.setClientId(resolveClientId(request.getClientId(), entity.getId()));
        } else if (protocol.requiresClientCredential() && !hasText(entity.getClientId())) {
            entity.setClientId(resolveClientId(null, entity.getId()));
        }

        String plainSecret = null;
        if (protocol.requiresClientCredential() && !hadCredential && !isPublicClient(entity)) {
            plainSecret = CodecUtils.randomToken(SECRET_LENGTH);
            writeCredential(entity, plainSecret, 0);
        }
        writeAppRow(() -> appMapper.updateById(entity));
        syncOidcClient(entity, plainSecret);
        if (previousClientId != null && !Objects.equals(previousClientId, entity.getClientId())) {
            oidcClientRegistrar.remove(previousClientId);
        }
        // 新旧 client_id 都要清：改名后旧名下的缓存条目仍指向本应用，
        // 不清则新上限对旧名有最长一分钟的宽限
        tenantQuotaService.evictAppQuota(previousClientId);
        tenantQuotaService.evictAppQuota(entity.getClientId());

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("code", entity.getCode());
        detail.put("protocol", entity.getProtocol());
        detail.put("clientId", entity.getClientId());
        detail.put("secretIssued", plainSecret != null);
        audit("app.updated", entity, detail);
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.APP_UPDATED, entity.getTenantId())
                .with("appId", entity.getId())
                .with("code", entity.getCode())
                .with("protocol", entity.getProtocol()));

        AppDetailVO vo = toDetailVO(entity);
        vo.setClientSecret(plainSecret);
        return vo;
    }

    @Transactional(rollbackFor = Exception.class)
    public void changeStatus(Long id, AppStatusRequest request) {
        AppEntity entity = require(id);
        String target = request == null ? null : upper(request.getStatus());
        if (target == null || !STATUSES.contains(target)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "非法的应用状态: " + (request == null ? null : request.getStatus()));
        }
        String current = entity.getStatus() == null ? STATUS_ACTIVE : entity.getStatus();
        if (!current.equals(target) && !TRANSITIONS.getOrDefault(current, Set.of()).contains(target)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "应用状态不允许从 " + current + " 变更为 " + target);
        }
        entity.setStatus(target);
        appMapper.updateById(entity);
        // 停用/归档的应用不该还能换取令牌：注册客户端随之撤销，重新启用时再注册回来
        syncOidcClient(entity, null);

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("from", current);
        detail.put("to", target);
        detail.put("reason", request.getReason());
        audit("app.status_changed", entity, detail);
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.APP_UPDATED, entity.getTenantId())
                .with("appId", entity.getId())
                .with("code", entity.getCode())
                .with("from", current)
                .with("to", target)
                .with("reason", request.getReason()));
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(Long id) {
        AppEntity entity = require(id);
        appMapper.deleteById(entity.getId());
        // nxi_app 是逻辑删除，行还在；oauth2_registered_client 没有 deleted 标记，
        // 不显式撤掉就是一个已删除的应用仍能换取令牌
        oidcClientRegistrar.remove(entity.getClientId());
        tenantQuotaService.evictAppQuota(entity.getClientId());

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("code", entity.getCode());
        detail.put("protocol", entity.getProtocol());
        detail.put("clientId", entity.getClientId());
        audit("app.deleted", entity, detail);
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.APP_DELETED, entity.getTenantId())
                .with("appId", entity.getId())
                .with("code", entity.getCode())
                .with("protocol", entity.getProtocol()));
    }

    /** 轮换客户端密钥：明文只在返回值中出现一次，旧密钥进入宽限期。 */
    @Transactional(rollbackFor = Exception.class)
    public AppSecretVO rotateSecret(Long appId, AppSecretRotateRequest request) {
        AppEntity entity = require(appId);
        AppProtocol protocol = AppProtocol.parse(entity.getProtocol());
        if (isPublicClient(entity)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "公共客户端（认证方式为 none）不使用 client_secret，无需轮换");
        }
        Map<String, Object> credential = readCredential(entity);
        if (credential.isEmpty() && !protocol.requiresClientCredential()) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "协议 " + protocol.name() + " 不使用客户端密钥，无需轮换");
        }
        int graceDays = request != null && request.getGraceDays() != null ? request.getGraceDays() : secretGraceDays;
        String plainSecret = CodecUtils.randomToken(SECRET_LENGTH);
        // 轮换前的当前密钥即成为宽限期内的"上一版"密钥
        String previousFingerprint = str(credential.get(C_SECRET_FINGERPRINT));
        writeCredential(entity, plainSecret, graceDays);
        if (!hasText(entity.getClientId())) {
            entity.setClientId(resolveClientId(null, entity.getId()));
        }
        appMapper.updateById(entity);
        // writeCredential 已把旧密钥挪进 previousSecretHash / previousSecretExpireAt，
        // 注册客户端照此写入宽限期，旧密钥在到期前仍能在令牌端点换到令牌
        syncOidcClient(entity, plainSecret);

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("clientId", entity.getClientId());
        detail.put("secretFingerprint", SecretMasking.mask(plainSecret));
        detail.put("previousSecretFingerprint", str(credential.get(C_SECRET_FINGERPRINT)));
        detail.put("graceDays", graceDays);
        detail.put("reason", request == null ? null : request.getReason());
        audit("app.secret_rotated", entity, detail);
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.APP_UPDATED, entity.getTenantId())
                .with("appId", entity.getId())
                .with("code", entity.getCode())
                .with("secretRotated", true)
                .with("graceDays", graceDays));
        log.info("app client secret rotated: appId={}, clientId={}, graceDays={}",
                entity.getId(), entity.getClientId(), graceDays);

        Map<String, Object> persisted = readCredential(entity);
        AppSecretVO vo = new AppSecretVO();
        vo.setAppId(entity.getId());
        vo.setCode(entity.getCode());
        vo.setClientId(entity.getClientId());
        vo.setClientSecret(plainSecret);
        vo.setSecretFingerprint(str(persisted.get(C_SECRET_FINGERPRINT)));
        vo.setPreviousSecretFingerprint(previousFingerprint);
        vo.setPreviousSecretExpireAt(time(persisted.get(C_PREVIOUS_EXPIRE_AT)));
        vo.setRotatedAt(time(persisted.get(C_SECRET_UPDATED_AT)));
        return vo;
    }

    /**
     * 解出客户端密钥明文，仅限服务端内部使用。唯一调用方是 {@link #syncOidcClient}，
     * 它用明文重算 {@code oauth2_registered_client.client_secret} 的口令哈希。
     * 严禁写入日志、审计明细或任何 VO。
     *
     * <p>密钥校验不在这里：令牌端点走 {@link com.nexusiam.app.support.AppClientSecretEncoder}，
     * 比对写进 {@code oauth2_registered_client.client_secret} 的含宽限期材料的值。
     * 宽限期规则只实现一份，本类不提供第二套校验。</p>
     */
    public String decryptSecret(AppEntity app) {
        if (app == null) {
            return null;
        }
        String cipher = str(readCredential(app).get(C_SECRET_CIPHER));
        return cipher == null ? null : dataCryptoService.decrypt(cipher);
    }

    // ============================== 回调地址校验 ==============================

    /**
     * 回调地址白名单校验规则：
     * <ol>
     *   <li>含 fragment（#）一律拒绝；</li>
     *   <li>非 localhost / 127.0.0.1 / [::1] 必须使用 https；</li>
     *   <li>登记项以 "*." 开头时按主机后缀通配（点边界，防 evil-example.com 绕过）；</li>
     *   <li>登记项形如 https://*.example.com/sso 时，scheme/path 必须一致，仅主机通配；</li>
     *   <li>其余情况按 scheme + host + port + path + query 精确匹配。</li>
     * </ol>
     *
     * <p><b>当前没有生产调用方。</b>OIDC 授权码流程的回跳校验由 Spring Authorization Server 完成，
     * 它按 {@code RegisteredClient.redirectUris} 做完整字符串比对，而
     * {@code OidcClientRegistrar.concreteUris} 在注册时已剔除通配项，因此第 3、4 条的通配能力
     * 在协议路径上不生效，白名单里的通配地址匹配不上。登出回跳同理
     * （{@code OidcLogoutAuthenticationProvider} 也是精确比对）。</p>
     *
     * <p>保留通配匹配是为原生应用的动态端口场景预留。是否把它接入协议路径、
     * 接入后与授权服务器精确匹配的关系如何界定，仍是待定的设计决策。</p>
     */
    public boolean validateRedirectUri(AppEntity app, String uri) {
        if (app == null || !hasText(uri)) {
            return false;
        }
        List<String> registered = redirectUris(app);
        if (registered.isEmpty()) {
            return false;
        }
        String target = uri.trim();
        if (target.contains("#")) {
            return false;
        }
        URI parsed = parseUri(target);
        if (parsed == null || parsed.getFragment() != null) {
            return false;
        }
        String scheme = parsed.getScheme() == null ? null : parsed.getScheme().toLowerCase();
        String host = parsed.getHost() == null ? null : parsed.getHost().toLowerCase();
        if (scheme == null || host == null || (!"https".equals(scheme) && !"http".equals(scheme))) {
            return false;
        }
        if ("http".equals(scheme) && !isLoopbackHost(host)) {
            return false;
        }
        for (String entry : registered) {
            if (matchesRegisteredUri(entry, parsed, scheme, host)) {
                return true;
            }
        }
        return false;
    }

    public void requireValidRedirectUri(AppEntity app, String uri) {
        if (!validateRedirectUri(app, uri)) {
            throw new BizException(ErrorCode.REDIRECT_URI_MISMATCH, "回调地址未在白名单内或不安全: " + uri);
        }
    }

    public boolean validatePostLogoutRedirectUri(AppEntity app, String uri) {
        if (app == null || !hasText(uri)) {
            return false;
        }
        List<String> registered = asStringList(readConfig(app).get(CFG_POST_LOGOUT_URIS));
        return registered.contains(uri.trim());
    }

    public List<String> redirectUris(AppEntity app) {
        return asStringList(readConfig(app).get(CFG_REDIRECT_URIS));
    }

    private boolean matchesRegisteredUri(String entry, URI uri, String scheme, String host) {
        if (!hasText(entry)) {
            return false;
        }
        String registered = entry.trim();
        if (registered.equals(uri.toString())) {
            return true;
        }
        if (registered.startsWith("*.")) {
            return hostMatchesSuffix(host, registered.substring(2).toLowerCase());
        }
        // 含通配主机的登记项（https://*.example.com/sso）无法被 java.net.URI 解析出 host，这里手工拆解
        int schemeEnd = registered.indexOf("://");
        if (schemeEnd <= 0 || !registered.substring(0, schemeEnd).equalsIgnoreCase(scheme)) {
            return false;
        }
        int authorityStart = schemeEnd + 3;
        int authorityEnd = authorityStart;
        while (authorityEnd < registered.length() && "/?#".indexOf(registered.charAt(authorityEnd)) < 0) {
            authorityEnd++;
        }
        String authority = registered.substring(authorityStart, authorityEnd);
        String patternHost = authority;
        int patternPort = -1;
        int portIndex = authority.lastIndexOf(':');
        // IPv6 字面量形如 [::1]:8080，冒号在方括号内时不作为端口分隔符
        if (portIndex > 0 && !(authority.startsWith("[") && authority.indexOf(']') > portIndex)) {
            patternHost = authority.substring(0, portIndex);
            try {
                patternPort = Integer.parseInt(authority.substring(portIndex + 1));
            } catch (NumberFormatException e) {
                return false;
            }
        }
        patternHost = patternHost.toLowerCase();
        if (patternHost.startsWith("*.")) {
            if (!hostMatchesSuffix(host, patternHost.substring(2))) {
                return false;
            }
        } else if (!patternHost.equals(host)) {
            return false;
        }
        if (patternPort != uri.getPort()) {
            return false;
        }

        String remainder = registered.substring(authorityEnd);
        String patternPath = remainder;
        String patternQuery = null;
        int queryIndex = remainder.indexOf('?');
        if (queryIndex >= 0) {
            patternPath = remainder.substring(0, queryIndex);
            patternQuery = remainder.substring(queryIndex + 1);
        }
        if (patternPath.contains("#")) {
            // 登记项本身带 fragment，属于非法配置
            return false;
        }
        if (!Objects.equals(normalizePath(patternPath), normalizePath(uri.getPath()))) {
            return false;
        }
        return Objects.equals(emptyToNull(patternQuery), emptyToNull(uri.getQuery()));
    }

    private boolean hostMatchesSuffix(String host, String suffix) {
        if (!hasText(suffix)) {
            return false;
        }
        return host.equals(suffix) || host.endsWith("." + suffix);
    }

    private boolean isLoopbackHost(String host) {
        return "localhost".equals(host) || host.endsWith(".localhost")
                || "127.0.0.1".equals(host) || "[::1]".equals(host) || "::1".equals(host);
    }

    private String normalizePath(String path) {
        return path == null || path.isEmpty() ? "/" : path;
    }

    private URI parseUri(String value) {
        try {
            return new URI(value);
        } catch (URISyntaxException e) {
            return null;
        }
    }

    // ============================== 视图转换 ==============================

    public AppDetailVO toDetailVO(AppEntity entity) {
        AppDetailVO vo = new AppDetailVO();
        AppVO.copy(entity, vo);
        Map<String, Object> config = readConfig(entity);
        Map<String, Object> credential = new LinkedHashMap<>(JsonUtils.toMap(config.remove(CREDENTIAL_KEY)));
        vo.setConfig(config);
        vo.setRedirectUris(asStringList(config.get(CFG_REDIRECT_URIS)));
        vo.setPostLogoutRedirectUris(asStringList(config.get(CFG_POST_LOGOUT_URIS)));
        // provisioning_config 里的 bearerToken 是下游 SCIM 端点的静态凭据，落库已加密，
        // 出参必须脱敏：持有 app:read 的人（例如审计员）不该拿到它
        vo.setProvisioningConfig(configSecrets.maskTree(JsonUtils.toMap(entity.getProvisioningConfig())));
        vo.setSecretFingerprint(str(credential.get(C_SECRET_FINGERPRINT)));
        vo.setSecretUpdatedAt(time(credential.get(C_SECRET_UPDATED_AT)));
        vo.setPreviousSecretFingerprint(str(credential.get(C_PREVIOUS_FINGERPRINT)));
        vo.setPreviousSecretExpireAt(time(credential.get(C_PREVIOUS_EXPIRE_AT)));
        return vo;
    }

    // ============================== 内部方法 ==============================

    private void applyRequest(AppEntity entity, AppUpsertRequest request, AppProtocol protocol) {
        entity.setName(request.getName().trim());
        entity.setDescription(emptyIfBlank(request.getDescription()));
        entity.setProtocol(protocol.name());
        entity.setLogo(emptyIfBlank(request.getLogo()));
        entity.setHomeUrl(emptyIfBlank(request.getHomeUrl()));
        entity.setCategory(emptyIfBlank(request.getCategory()));
        entity.setSortNo(request.getSortNo() == null ? orDefault(entity.getSortNo(), 0) : request.getSortNo());
        entity.setVisibleInPortal(request.getVisibleInPortal() == null
                ? orDefault(entity.getVisibleInPortal(), 1)
                : (request.getVisibleInPortal() ? 1 : 0));
        entity.setSamlSpId(requireSamlSpOfTenant(entity.getTenantId(), request.getSamlSpId()));
        entity.setCasServiceId(requireCasServiceOfTenant(entity.getTenantId(), request.getCasServiceId()));
        entity.setAuthorizationMode(normalizeEnum(request.getAuthorizationMode(), AUTHORIZATION_MODES,
                "EXPLICIT", entity.getAuthorizationMode(), "授权模式"));
        entity.setSsoInitiation(normalizeEnum(request.getSsoInitiation(), SSO_INITIATIONS,
                "SP", entity.getSsoInitiation(), "SSO 发起方"));
        entity.setMfaPolicyId(request.getMfaPolicyId());
        entity.setProvisioningEnabled(request.getProvisioningEnabled() == null
                ? orDefault(entity.getProvisioningEnabled(), 0)
                : (request.getProvisioningEnabled() ? 1 : 0));
        if (request.getProvisioningConfig() != null) {
            // 必须在覆盖 entity.provisioningConfig 之前读旧值：读接口把凭据打成了 ******，
            // 回传的 ****** 意思是「这一项不改」，要照着库里存的密文补回去
            Map<String, Object> merged = configSecrets.mergeSecrets(request.getProvisioningConfig(),
                    JsonUtils.toMap(entity.getProvisioningConfig()));
            entity.setProvisioningConfig(merged.isEmpty() ? null
                    : JsonUtils.toJson(configSecrets.encryptTree(entity.getTenantId(), merged)));
        }
        validateProvisioning(entity);
        entity.setJwtConfig(JsonUtils.toJson(buildConfig(entity, request, protocol)));
    }

    /**
     * 应用引用的 SAML SP 必须属于应用自己的租户；不存在与跨租户返回同一错误，不泄露其他租户是否有该行。
     *
     * <p>运行期两条链路都以租户等值为闸门（{@code SamlIdpService.requireSpOfApp} 与
     * {@code requireAppEntitled}），跨租户引用入库的后果不是保存时报错，而是 SP 所属租户的
     * 单点登录永久失败。平台管理员可绕过 {@code requireSameTenant}，故这道校验在此自行完成。</p>
     */
    private Long requireSamlSpOfTenant(Long tenantId, Long samlSpId) {
        if (samlSpId == null) {
            return null;
        }
        SamlSpEntity sp = samlSpMapper.selectOne(new LambdaQueryWrapper<SamlSpEntity>()
                .eq(SamlSpEntity::getId, samlSpId)
                .eq(SamlSpEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (sp == null) {
            throw new BizException(ErrorCode.NOT_FOUND,
                    "SAML 服务方不存在或不属于本租户: " + samlSpId + "；请在「SAML 服务方」里选本租户注册的 SP");
        }
        return samlSpId;
    }

    /** 与 {@link #requireSamlSpOfTenant} 同一条不变量：{@code cas_service_id} 也只许指向本租户的 CAS 服务。 */
    private Long requireCasServiceOfTenant(Long tenantId, Long casServiceId) {
        if (casServiceId == null) {
            return null;
        }
        CasServiceRecord record = casServiceMapper.selectOne(new LambdaQueryWrapper<CasServiceRecord>()
                .eq(CasServiceRecord::getId, casServiceId)
                .eq(CasServiceRecord::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (record == null) {
            throw new BizException(ErrorCode.NOT_FOUND,
                    "CAS 服务配置不存在或不属于本租户: " + casServiceId + "；请在「CAS 服务」里选本租户登记的记录");
        }
        return casServiceId;
    }

    /**
     * 开启「账号同步」却未配下游端点时推送不会发生，且界面上无异常可见，故直接拒绝保存。
     */
    private void validateProvisioning(AppEntity entity) {
        if (!Integer.valueOf(1).equals(entity.getProvisioningEnabled())) {
            return;
        }
        Map<String, Object> config = JsonUtils.toMap(entity.getProvisioningConfig());
        String endpoint = str(config.get(ProvisioningConfig.ENDPOINT));
        if (endpoint == null) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "开启账号同步必须填写 SCIM 开通参数里的 " + ProvisioningConfig.ENDPOINT);
        }
        if (!endpoint.startsWith("https://") && !endpoint.startsWith("http://")) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    ProvisioningConfig.ENDPOINT + " 必须是 http/https 绝对地址: " + endpoint);
        }
    }

    /** 组装协议参数 JSON，始终保留内部凭据键，并拒绝调用方伪造 _credential。 */
    private Map<String, Object> buildConfig(AppEntity entity, AppUpsertRequest request, AppProtocol protocol) {
        Map<String, Object> existing = readConfig(entity);
        Object credential = existing.remove(CREDENTIAL_KEY);

        Map<String, Object> config = new LinkedHashMap<>();
        if (request.getConfig() != null) {
            request.getConfig().forEach((key, value) -> {
                if (!CREDENTIAL_KEY.equals(key)) {
                    config.put(key, value);
                }
            });
        } else {
            config.putAll(existing);
        }

        List<String> redirectUris = request.getRedirectUris() != null
                ? request.getRedirectUris().stream().filter(AppService::hasText).map(String::trim).distinct().toList()
                : asStringList(config.get(CFG_REDIRECT_URIS));
        if (redirectUris.isEmpty()) {
            config.remove(CFG_REDIRECT_URIS);
        } else {
            redirectUris.forEach(uri -> validateRegisteredUri(uri, protocol));
            config.put(CFG_REDIRECT_URIS, redirectUris);
        }

        List<String> postLogoutUris = request.getPostLogoutRedirectUris() != null
                ? request.getPostLogoutRedirectUris().stream()
                        .filter(AppService::hasText).map(String::trim).distinct().toList()
                : asStringList(config.get(CFG_POST_LOGOUT_URIS));
        if (postLogoutUris.isEmpty()) {
            config.remove(CFG_POST_LOGOUT_URIS);
        } else {
            postLogoutUris.forEach(uri -> validateRegisteredUri(uri, protocol));
            config.put(CFG_POST_LOGOUT_URIS, postLogoutUris);
        }

        // 两个登出端点各是单个地址而非白名单：登出通知只发给一个确定端点，多值语义无意义
        putOrRemoveLogoutUri(config, CFG_BACKCHANNEL_LOGOUT_URI,
                request.getBackchannelLogoutUri(), "后端通道登出地址", protocol);
        putOrRemoveLogoutUri(config, CFG_FRONTCHANNEL_LOGOUT_URI,
                request.getFrontchannelLogoutUri(), "前端通道登出地址", protocol);

        putOrRemoveSubSource(config, request.getSubSource(), protocol);
        validateSubSource(entity.getTenantId(), config, protocol);
        putOrRemoveJwtTtl(config, protocol);
        putOrRemoveRateLimitRpm(config, request.getRateLimitRpm(), protocol);

        if (credential != null) {
            config.put(CREDENTIAL_KEY, credential);
        }
        return config;
    }

    /**
     * 与回调地址白名单同一套两态语义：请求携带该键时按请求值处理（空串表示清除），
     * 未携带时保留库里已有的值。
     *
     * <p>清除是删键而非写空串：{@code SingleLogoutService} 读原始 map，空串虽被 {@code isBlank}
     * 排除而不会误发，但详情会显示为已配置空地址，{@code OidcClientRegistrar} 也需再判一次空白。
     * 包可见而非 private（同 {@code SecurityConfig.releasesStandard}），供同包纯单元测试穷举两态语义。</p>
     */
    void putOrRemoveLogoutUri(Map<String, Object> config, String key, String requested,
                              String label, AppProtocol protocol) {
        String value = requested != null ? requested.trim() : str(config.get(key));
        if (!hasText(value)) {
            config.remove(key);
            return;
        }
        validateLogoutEndpointUri(value, label, protocol);
        config.put(key, value);
    }

    /**
     * 登出端点地址的校验，比 {@link #validateRegisteredUri} 更严。
     *
     * <p><b>绝不接受通配地址</b>：回调地址允许 {@code *.example.com}，因为授权服务器做完整字符串
     * 精确匹配、通配项匹配不上；登出端点是平台主动外发请求的目标（后端通道 POST 签名登出令牌，
     * 前端通道让浏览器带会话访问），允许通配等于把令牌投递到该后缀下任意主机，构成 SSRF 与凭据外发。</p>
     *
     * <p>包可见而非 private（同 {@code SecurityConfig.releasesStandard}）：这是安全控制而非格式检查，
     * 需能被同包测试逐条穷举。</p>
     */
    void validateLogoutEndpointUri(String uri, String label, AppProtocol protocol) {
        if (uri.contains("#")) {
            throw new BizException(ErrorCode.BAD_REQUEST, label + "不允许包含 fragment: " + uri);
        }
        if (uri.contains("*")) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    label + "必须是确定的完整地址，不接受通配：平台会真的往这个地址发登出通知，"
                            + "通配等于允许把签过名的登出令牌投递到任意主机: " + uri);
        }
        int schemeEnd = uri.indexOf("://");
        if (schemeEnd <= 0) {
            throw new BizException(ErrorCode.BAD_REQUEST, label + "必须是绝对 URL: " + uri);
        }
        String scheme = uri.substring(0, schemeEnd).toLowerCase();
        if (!"https".equals(scheme) && !"http".equals(scheme)) {
            throw new BizException(ErrorCode.BAD_REQUEST, label + "只支持 http/https: " + uri);
        }
        URI parsed = parseUri(uri);
        String host = parsed == null ? null : parsed.getHost();
        if (!hasText(host)) {
            throw new BizException(ErrorCode.BAD_REQUEST, label + "主机非法: " + uri);
        }
        if ("http".equals(scheme) && !isLoopbackHost(host.toLowerCase())
                && protocol != AppProtocol.PROXY && protocol != AppProtocol.FORWARD_AUTH) {
            throw new BizException(ErrorCode.BAD_REQUEST, "非本机" + label + "必须使用 https: " + uri);
        }
    }

    /**
     * sub 来源的两态语义与包可见理由同 {@link #putOrRemoveLogoutUri}。
     *
     * <p>「清掉」是删键而非写 {@code "ID"}：{@code OidcSubjectResolver.sourceOf} 把缺键当默认档，
     * 详情里「没配」与「配成默认值」应表现一致。</p>
     */
    void putOrRemoveSubSource(Map<String, Object> config, String requested, AppProtocol protocol) {
        if (!protocol.supportsSubjectSource()) {
            config.remove(CFG_SUB_SOURCE);
            return;
        }
        String value = requested != null ? requested.trim() : str(config.get(CFG_SUB_SOURCE));
        if (!hasText(value)) {
            config.remove(CFG_SUB_SOURCE);
            return;
        }
        config.put(CFG_SUB_SOURCE, normalizeEnum(value, OidcSubjectResolver.SOURCES,
                OidcSubjectResolver.SOURCE_ID, null, "sub 来源"));
    }

    /**
     * {@code subSource=EMAIL} 时拒绝本租户存在重复邮箱。
     *
     * <p><b>这是安全边界而非数据质量检查</b>：接入方按 {@code sub} 索引本地账号，两个用户共用一个
     * {@code sub} 会把 A 的数据交给 B 且日志无异常。{@code UUID} / {@code ID} 两档不会产生重复，只校验这一档。</p>
     *
     * <p>不能依赖 {@code nxi_user.email} 的唯一约束：该列只有普通索引
     * {@code idx_user_email (tenant_id, email)}，唯一性由 {@code UserService.checkContactUnique}
     * 在 Java 层按租户维护。全仓唯一的 {@code nxi_user} INSERT 是 {@code UserService.create}，
     * {@code checkContactUnique} 紧邻其前，故管理员建号、CSV 导入、自助注册、JIT 开通、SCIM 与
     * 入站同步的<b>新建</b>都经过它。唯一绕过路径是入站同步的<b>更新</b>
     * （{@code UserService.updateFromSource}）直接 {@code updateById} 写 email：
     * 上游两个账号共用邮箱时同步后即产生重复。数据库不保证唯一性。</p>
     *
     * <p><b>只拦「重复」，不拦「没有邮箱」</b>：后者可由 {@code OidcSubjectResolver} 回落 uuid，
     * 前者不可恢复，这是有意的不对称。</p>
     *
     * <p>已知残余窗口：应用保存之后产生的重复邮箱不被覆盖。覆盖它需在每次用户写入时检查本租户
     * 是否有应用配了 EMAIL 档，代价与收益不匹配；报错文案已给出定位线索。</p>
     */
    void validateSubSource(Long tenantId, Map<String, Object> config, AppProtocol protocol) {
        if (!protocol.supportsSubjectSource() || tenantId == null
                || !OidcSubjectResolver.SOURCE_EMAIL.equals(str(config.get(CFG_SUB_SOURCE)))) {
            return;
        }
        long duplicated = countDuplicateEmailGroups(tenantId);
        if (duplicated > 0) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "sub 来源设为邮箱，但本租户存在 " + duplicated + " 组重复邮箱："
                            + "两个用户会拿到同一个 sub，接入方按 sub 索引本地账号时会认错人。"
                            + "请先清理重复邮箱，或把 sub 来源改成 UUID");
        }
    }

    /**
     * JWT 直发有效期的两态语义与包可见理由同 {@link #putOrRemoveSubSource}：值在入参 {@code config} 里，
     * 空值等于「清掉」，非整数或越界则拒绝保存。
     *
     * <p>非 JWT 协议直接删键：该值只被 {@code JwtDirectTokenService} 读取。
     * 越界与非法值<b>在保存期拒绝</b>而非像运行期那样回落默认值 —— 保存期由管理员操作，
     * 静默改成 3600 会让他误以为配置生效。</p>
     */
    void putOrRemoveJwtTtl(Map<String, Object> config, AppProtocol protocol) {
        if (!protocol.issuesDirectTokens()) {
            config.remove(CFG_JWT_TTL_SECONDS);
            return;
        }
        Object raw = config.get(CFG_JWT_TTL_SECONDS);
        if (raw == null || (raw instanceof String text && !hasText(text))) {
            config.remove(CFG_JWT_TTL_SECONDS);
            return;
        }
        Integer seconds = parseJwtTtl(raw);
        if (seconds != null && seconds >= JWT_TTL_MIN_SECONDS && seconds <= JWT_TTL_MAX_SECONDS) {
            config.put(CFG_JWT_TTL_SECONDS, seconds);
            return;
        }
        throw new BizException(ErrorCode.BAD_REQUEST,
                "JWT 有效期必须是 " + JWT_TTL_MIN_SECONDS + "–" + JWT_TTL_MAX_SECONDS
                        + " 秒之间的整数，当前值: " + raw);
    }

    /**
     * 两态语义与登出地址一致：请求携带该键时按请求值处理（0 表示「不限」，删除该键），
     * 未携带时保留库里已有的值。
     *
     * <p>删键而非写 0：{@link #rateLimitRpmOf} 把缺键与 0 都视为不限，但详情接口回显原始 map，
     * 保留 0 会显示为已配置 0。包可见理由同 {@link #putOrRemoveLogoutUri}。</p>
     *
     * <p>只服务 {@code requiresClientCredential()} 的三个协议：唯一运行期读者 {@code AppRateLimitFilter}
     * 挂在授权服务器过滤链上，拦令牌／内省／吊销／授权／设备码端点，这些端点只认注册客户端的
     * client_id。SAML2 / CAS / JWT / PROXY / FORWARD_AUTH 不经过该链，键留在其 config 里不生效。</p>
     */
    void putOrRemoveRateLimitRpm(Map<String, Object> config, Integer requested, AppProtocol protocol) {
        if (!protocol.requiresClientCredential()) {
            config.remove(CFG_RATE_LIMIT_RPM);
            return;
        }
        if (requested == null) {
            return;
        }
        if (requested <= 0) {
            config.remove(CFG_RATE_LIMIT_RPM);
            return;
        }
        if (requested > RATE_LIMIT_RPM_MAX) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "应用每分钟请求上限不能超过 " + RATE_LIMIT_RPM_MAX + "，当前值: " + requested);
        }
        config.put(CFG_RATE_LIMIT_RPM, requested);
    }

    /**
     * 运行期取上限，脏值处理同 {@link #jwtTtlSeconds}：{@code jwt_config} 是 JSON 列，
     * 可绕过保存校验直接写库，脏值按「不限」处理并记 warn。配额是商业约束而非安全边界，
     * 脏值不应让协议端点恒定 429。
     */
    public static int rateLimitRpmOf(Map<String, Object> config) {
        Object raw = config == null ? null : config.get(CFG_RATE_LIMIT_RPM);
        if (raw == null) {
            return 0;
        }
        int value;
        if (raw instanceof Number number) {
            value = number.intValue();
        } else {
            try {
                value = Integer.parseInt(String.valueOf(raw).trim());
            } catch (NumberFormatException e) {
                log.warn("应用协议参数 {} 不是整数({})，本次按不限处理", CFG_RATE_LIMIT_RPM, raw);
                return 0;
            }
        }
        if (value <= 0 || value > RATE_LIMIT_RPM_MAX) {
            log.warn("应用协议参数 {} 越界({})，本次按不限处理", CFG_RATE_LIMIT_RPM, value);
            return 0;
        }
        return value;
    }

    /**
     * 运行期取有效期。{@code jwt_config} 是 JSON 列，可绕过保存校验直接写库，
     * 因此脏值按默认值签发并留一条 warn，而不是使一次签发返回 500。
     *
     * <p>包可见：{@code JwtDirectTokenService} 在同一个包里，且这条回落策略必须能被同包测试断言。</p>
     */
    int jwtTtlSeconds(String appCode, Map<String, Object> config) {
        Integer seconds = parseJwtTtl(config == null ? null : config.get(CFG_JWT_TTL_SECONDS));
        if (seconds == null) {
            return JWT_TTL_DEFAULT_SECONDS;
        }
        if (seconds < JWT_TTL_MIN_SECONDS || seconds > JWT_TTL_MAX_SECONDS) {
            log.warn("应用 {} 的 {} 越界({} 秒)，本次按默认 {} 秒签发", appCode, CFG_JWT_TTL_SECONDS,
                    seconds, JWT_TTL_DEFAULT_SECONDS);
            return JWT_TTL_DEFAULT_SECONDS;
        }
        return seconds;
    }

    /** 数字或数字字符串归一成整数；非整数（如 12.5）一律认作非法，不静默截断。 */
    private static Integer parseJwtTtl(Object raw) {
        if (raw instanceof Number number) {
            long value = number.longValue();
            return value == number.doubleValue() && value >= Integer.MIN_VALUE && value <= Integer.MAX_VALUE
                    ? (int) value : null;
        }
        if (raw instanceof String text && hasText(text)) {
            try {
                return Integer.valueOf(text.trim());
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    /**
     * 本租户有多少<b>组</b>邮箱被两个以上未删除用户共用。
     *
     * <p>数组数而非用户数：报错需要冲突处数，且统计不必把邮箱地址读进 JVM ——
     * 地址属个人信息，不应随拒绝理由回显或写进日志。</p>
     *
     * <p>分组用 {@code email} 列自身的排序规则（基线 MySQL 8.4，{@code utf8mb4_0900_ai_ci}），
     * 与 {@code UserService.checkContactUnique} 的 {@code .eq(email.trim())} 语义一致。
     * 该规则<b>不区分大小写、但区分尾随空格</b>（NO PAD，非旧版 PAD SPACE）：
     * {@code Same@x.com} 与 {@code same@x.com} 同组，{@code same@x.com} 与 {@code "same@x.com "}
     * 不同组。后者是两处一致的已知盲区：写入路径一律 {@code trim()}，
     * 唯一绕过路径是入站同步的更新分支。</p>
     */
    long countDuplicateEmailGroups(long tenantId) {
        Long count = jdbcTemplate.queryForObject(DUPLICATE_EMAIL_GROUPS_SQL, Long.class, tenantId);
        return count == null ? 0L : count;
    }

    /** 见 {@link #countDuplicateEmailGroups}。派生表里数的是「有多少个邮箱被重复占用」。 */
    private static final String DUPLICATE_EMAIL_GROUPS_SQL =
            "SELECT COUNT(*) FROM (SELECT email FROM nxi_user"
                    + " WHERE tenant_id = ? AND deleted = 0 AND email IS NOT NULL AND email <> ''"
                    + " GROUP BY email HAVING COUNT(*) > 1) duplicated";

    /**
     * 登记回调地址时的静态校验：必须是 http/https 绝对地址、不含 fragment、主机（或通配后缀）合法。
     *
     * <p>包可见而非 private：本方法接受 {@code *.example.com} 通配，而
     * {@link #validateLogoutEndpointUri} 刻意不接受。这条差别是安全边界，需能被同包测试并排覆盖，
     * 避免后续「统一校验」的重构抹掉它。</p>
     */
    void validateRegisteredUri(String uri, AppProtocol protocol) {
        if (uri.contains("#")) {
            throw new BizException(ErrorCode.BAD_REQUEST, "回调地址不允许包含 fragment: " + uri);
        }
        if (uri.startsWith("*.")) {
            requireValidHostSuffix(uri.substring(2), uri);
            return;
        }
        int schemeEnd = uri.indexOf("://");
        if (schemeEnd <= 0) {
            throw new BizException(ErrorCode.BAD_REQUEST, "回调地址必须是绝对 URL: " + uri);
        }
        String scheme = uri.substring(0, schemeEnd).toLowerCase();
        if (!"https".equals(scheme) && !"http".equals(scheme)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "回调地址只支持 http/https: " + uri);
        }
        URI parsed = parseUri(uri);
        String host = parsed == null ? null : parsed.getHost();
        if (host == null) {
            // 通配主机（https://*.example.com/sso）解析不出 host，从 authority 段手工取
            host = authorityOf(uri, schemeEnd + 3);
            if (!host.startsWith("*.")) {
                throw new BizException(ErrorCode.BAD_REQUEST, "回调地址主机非法: " + uri);
            }
            requireValidHostSuffix(host.substring(2), uri);
        }
        if ("http".equals(scheme) && !isLoopbackHost(host.toLowerCase())
                && protocol != AppProtocol.PROXY && protocol != AppProtocol.FORWARD_AUTH) {
            throw new BizException(ErrorCode.BAD_REQUEST, "非本机回调地址必须使用 https: " + uri);
        }
    }

    private void requireValidHostSuffix(String suffix, String uri) {
        String value = suffix.toLowerCase();
        if (!hasText(value) || value.contains("*") || value.contains("/") || value.contains(":")
                || value.startsWith(".") || !value.contains(".")) {
            throw new BizException(ErrorCode.BAD_REQUEST, "非法的通配回调地址: " + uri);
        }
    }

    private String authorityOf(String uri, int authorityStart) {
        int end = authorityStart;
        while (end < uri.length() && "/?#".indexOf(uri.charAt(end)) < 0) {
            end++;
        }
        return uri.substring(authorityStart, end);
    }

    private void writeCredential(AppEntity entity, String plainSecret, int graceDays) {
        long tenantId = entity.getTenantId() == null ? TenantContext.effectiveTenantId() : entity.getTenantId();
        Map<String, Object> config = readConfig(entity);
        Map<String, Object> credential = new LinkedHashMap<>(JsonUtils.toMap(config.get(CREDENTIAL_KEY)));
        LocalDateTime now = LocalDateTime.now();

        String currentHash = str(credential.get(C_SECRET_HASH));
        if (currentHash != null) {
            credential.put(C_PREVIOUS_HASH, currentHash);
            credential.put(C_PREVIOUS_FINGERPRINT, str(credential.get(C_SECRET_FINGERPRINT)));
            credential.put(C_PREVIOUS_EXPIRE_AT, now.plusDays(Math.max(graceDays, 0)).toString());
        } else {
            credential.remove(C_PREVIOUS_HASH);
            credential.remove(C_PREVIOUS_FINGERPRINT);
            credential.remove(C_PREVIOUS_EXPIRE_AT);
        }
        credential.put(C_SECRET_CIPHER, dataCryptoService.encrypt(tenantId, plainSecret));
        credential.put(C_SECRET_HASH, CodecUtils.sha256Hex(plainSecret));
        credential.put(C_SECRET_FINGERPRINT, SecretMasking.mask(plainSecret));
        credential.put(C_SECRET_UPDATED_AT, now.toString());

        config.put(CREDENTIAL_KEY, credential);
        entity.setJwtConfig(JsonUtils.toJson(config));
    }

    private Map<String, Object> readConfig(AppEntity entity) {
        return new LinkedHashMap<>(JsonUtils.toMap(entity == null ? null : entity.getJwtConfig()));
    }

    private Map<String, Object> readCredential(AppEntity entity) {
        return new LinkedHashMap<>(JsonUtils.toMap(readConfig(entity).get(CREDENTIAL_KEY)));
    }

    /**
     * 让授权服务器那边的注册客户端跟上应用的当前状态。
     *
     * <p>密钥明文优先用调用方刚生成的那份（create / rotateSecret 持有），否则从
     * {@code _credential.secretCipher} 解出：update 与 changeStatus 没有明文，而重新注册必须
     * 重算口令哈希。明文仅在此刻存在于内存，不落日志、不进审计。</p>
     */
    private void syncOidcClient(AppEntity entity, String plainSecret) {
        Map<String, Object> credential = readCredential(entity);
        oidcClientRegistrar.sync(entity,
                hasText(plainSecret) ? plainSecret : decryptSecret(entity),
                str(credential.get(C_PREVIOUS_HASH)),
                time(credential.get(C_PREVIOUS_EXPIRE_AT)));
    }

    private boolean isPublicClient(AppEntity entity) {
        Map<String, Object> config = readConfig(entity);
        return OidcClientRegistrar.isPublicClient(config);
    }

    private String resolveClientId(String requested, Long excludeAppId) {
        if (hasText(requested)) {
            String clientId = requested.trim();
            if (existsClientId(clientId, excludeAppId)) {
                throw new BizException(ErrorCode.CONFLICT, "client_id 已被占用: " + clientId);
            }
            return clientId;
        }
        String generated = CLIENT_ID_PREFIX + CodecUtils.randomAlphanumeric(CLIENT_ID_RANDOM_LENGTH);
        if (existsClientId(generated, excludeAppId)) {
            generated = CLIENT_ID_PREFIX + CodecUtils.randomAlphanumeric(CLIENT_ID_RANDOM_LENGTH);
            if (existsClientId(generated, excludeAppId)) {
                throw new BizException(ErrorCode.CONFLICT, "client_id 生成冲突，请重试");
            }
        }
        return generated;
    }

    /**
     * 第一道查重，<b>不是</b>唯一性保证：裸 {@code selectCount}，无事务无锁，
     * 两个请求同时提交同一个 client_id 时都能通过。真正的保证在 {@code uk_app_client} 上，
     * 撞键由 {@link #writeAppRow} 翻译回业务错误。
     */
    private boolean existsClientId(String clientId, Long excludeAppId) {
        Long count = appMapper.selectCount(new LambdaQueryWrapper<AppEntity>()
                .eq(AppEntity::getClientId, clientId)
                .ne(excludeAppId != null, AppEntity::getId, excludeAppId));
        return count != null && count > 0;
    }

    /**
     * 写入应用行，并把唯一索引冲突转换为业务错误。
     *
     * <p>没有这一层，{@link #existsClientId} 无法阻止的并发竞争会以 {@code DuplicateKeyException} 抛出，
     * 管理员收到 500 而非「client_id 已被占用」，网关日志中与程序缺陷无法区分。</p>
     *
     * <p>本表只有 {@code uk_app_client} 与 {@code uk_app_code} 两条唯一索引，消息同时指出两者：
     * 处置方式相同（更换取值），推断具体命中哪一条一旦判断错误会指向错误字段。</p>
     */
    private static void writeAppRow(Runnable write) {
        try {
            write.run();
        } catch (org.springframework.dao.DuplicateKeyException e) {
            throw new BizException(ErrorCode.CONFLICT, "client_id 或应用编码已被占用，请换一个");
        }
    }

    private long resolveTenantScope(Long requested) {
        Long acting = TenantContext.actingTenantId();
        if (acting != null) {
            // 切换租户期间只认目标租户。放行 {@code ?tenantId=其他} 会在「只看 B」的模式里
            // 静默操作 A：列表按 B 渲染而改动落在 A，两个租户的审计都看不出异常
            if (requested == null || requested.equals(acting)) {
                return acting;
            }
            throw new BizException(ErrorCode.TENANT_FORBIDDEN);
        }
        long current = TenantContext.effectiveTenantId();
        if (requested == null || requested == current) {
            return current;
        }
        if (!SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN);
        }
        return requested;
    }

    private String normalizeEnum(String value, Set<String> allowed, String defaultValue,
                                 String currentValue, String label) {
        if (!hasText(value)) {
            return hasText(currentValue) ? currentValue : defaultValue;
        }
        String normalized = value.trim().toUpperCase();
        if (!allowed.contains(normalized)) {
            throw new BizException(ErrorCode.BAD_REQUEST, label + "取值非法: " + value + "，可选 " + allowed);
        }
        return normalized;
    }

    private void audit(String eventType, AppEntity app, Map<String, Object> detail) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(app == null || app.getTenantId() == null
                        ? TenantContext.effectiveTenantId() : app.getTenantId())
                .category(AuditCategory.CONFIG)
                .eventType(eventType)
                .action(eventType)
                .targetType("APP")
                .targetId(app == null || app.getId() == null ? null : String.valueOf(app.getId()))
                .targetName(app == null ? null : app.getName())
                .appId(app == null ? null : app.getId())
                .resource("app:" + (app == null ? "" : app.getCode()))
                .build();
        if (detail != null) {
            detail.forEach(event::addDetail);
        }
        auditService.record(event);
    }

    private static List<String> asStringList(Object value) {
        if (value == null) {
            return List.of();
        }
        if (value instanceof List<?> list) {
            return list.stream()
                    .filter(Objects::nonNull)
                    .map(String::valueOf)
                    .filter(item -> !item.isBlank())
                    .toList();
        }
        if (value instanceof String text) {
            if (text.isBlank()) {
                return List.of();
            }
            return Arrays.stream(text.split("[,\\s]+")).filter(item -> !item.isBlank()).toList();
        }
        return List.of();
    }

    private static String str(Object value) {
        if (value == null) {
            return null;
        }
        String text = String.valueOf(value);
        return text.isBlank() ? null : text;
    }

    private static LocalDateTime time(Object value) {
        if (value instanceof LocalDateTime dateTime) {
            return dateTime;
        }
        if (value instanceof String text && !text.isBlank()) {
            try {
                return LocalDateTime.parse(text.trim());
            } catch (Exception e) {
                log.debug("无法解析时间字段: {}", e.getMessage());
                return null;
            }
        }
        return null;
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static String upper(String value) {
        return hasText(value) ? value.trim().toUpperCase() : null;
    }

    private static String trimOrNull(String value) {
        return hasText(value) ? value.trim() : null;
    }

    private static String emptyToNull(String value) {
        return value == null || value.isEmpty() ? null : value;
    }

    private static String emptyIfBlank(String value) {
        return value == null || value.isBlank() ? "" : value.trim();
    }

    private static Integer orDefault(Integer value, int defaultValue) {
        return value == null ? defaultValue : value;
    }
}

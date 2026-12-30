package com.nexusiam.app.provisioning;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.provisioning.entity.AppProvisioningDeliveryEntity;
import com.nexusiam.app.provisioning.mapper.AppProvisioningDeliveryMapper;
import com.nexusiam.app.provisioning.vo.ProvisioningDeliveryVO;
import com.nexusiam.app.service.AppService;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.retry.OutboundRetryPolicy;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.sync.service.SourceConfigSecrets;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * 应用级 SCIM 下游开通：把 {@code nxi_app.provisioning_config} 真正接上消费方。
 *
 * <p><b>触发点是身份事件而非同步任务</b>：用户创建、改资料、停用、删除时
 * {@link AppProvisioningEventListener} 交给 {@link #enqueue}，为每个开启账号同步的应用写一条投递行，
 * {@link AppProvisioningWorker} 按租约发出。账号变更无论多晚都会推送，不必等人工触发；
 * 手工全量 {@link #syncAll} 只用于补齐历史存量。</p>
 *
 * <p><b>租户隔离三道闸，缺一不可：</b></p>
 * <ol>
 *   <li>入队：应用按 {@code tenant_id = 事件租户} 查，用户按 {@code tenant_id} 复核；</li>
 *   <li>出站前：投递行 {@code tenant_id} 必须同时等于应用与用户的归属租户，
 *       否则标 SKIPPED 并写拒绝原因，<b>一个字节都不发</b>；</li>
 *   <li>管理端点：{@link AppService#require} 做同租户断言，投递行再按 {@code tenant_id + app_id}
 *       双条件收窄，避免用其他租户的投递 id 重推。</li>
 * </ol>
 *
 * <p>推送范围是<b>本租户未删除的全部用户</b>，不按 {@code nxi_app_grant} 裁剪：
 * 「谁能在下游拥有账号」与「谁被授权 SSO 登录该应用」是两件事，后者由 {@code authorization_mode}
 * 决定。按授权裁剪还需在组/组织/角色成员变更时补推，而这三类变更不发身份事件，
 * 会导致授权后永不建号。</p>
 *
 * <p><b>同一条（租户 × 应用 × 用户）链上只有最新意图生效</b>（见 {@link #supersedeOlder}
 * 与 {@link #attempt}）：投递行逐条独立重试，卡在退避里的「建号」与已成功的「删除」可以同时存在，
 * 后跑的生效就会把已删除的人在下游重新建出来。因此入队时作废旧行，出站前再按 id 序复核一次。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AppProvisioningService {

    public static final String STATUS_PENDING = "PENDING";
    public static final String STATUS_SUCCESS = "SUCCESS";
    public static final String STATUS_FAILED = "FAILED";
    public static final String STATUS_DEAD = "DEAD";
    public static final String STATUS_SKIPPED = "SKIPPED";

    /** 手工全量同步的分页大小：一次只把这么多用户读进内存。 */
    private static final int SYNC_PAGE_SIZE = 200;
    /** 旧意图被更新事件取代时的台账文案：这是正常收敛，不是故障。 */
    private static final String SUPERSEDED_MESSAGE = "已被同一账号的更新事件取代";

    private final AppProvisioningDeliveryMapper deliveryMapper;
    private final AppProvisioningProperties properties;
    private final AppMapper appMapper;
    private final AppService appService;
    private final UserMapper userMapper;
    private final SourceConfigSecrets configSecrets;
    private final ScimProvisioningClient client;
    private final AuditService auditService;

    /** 连通性自检结果。 */
    public record ProbeResult(boolean success, int status, long durationMs, String message) {
    }

    /**
     * 全量同步结果。{@code outstanding} 是本次入队后仍在本应用名下排队/失败的条数，
     * 用于判断推送进度。
     */
    public record SyncResult(int queued, int outstanding) {
    }

    // ============================== 事件入口 ==============================

    /**
     * 身份事件 → 投递台账。
     *
     * <p>一个事件可能对应多个应用（同租户里开启开通的应用都推），也可能一个都不对应
     * （无应用开启开通，或事件与账号生命周期无关）。载荷在此<b>快照</b>成 {@code request_body}：
     * 投递发生时用户可能已被再次修改，而当时推送的内容必须可追溯。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public void enqueue(IdentityEvent event) {
        if (event == null || event.getEventType() == null || event.getTenantId() == null) {
            return;
        }
        long tenantId = event.getTenantId();
        Long userId = asLong(event.getPayload().get("userId"));
        if (userId == null) {
            return;
        }
        UserEntity user = userMapper.selectById(userId);
        if (user != null && !Objects.equals(user.getTenantId(), tenantId)) {
            log.warn("开通投递拒绝：事件租户 {} 与用户 {} 的归属租户不一致", tenantId, userId);
            return;
        }
        boolean deleted = IdentityEvents.USER_DELETED.equals(event.getEventType());
        if (user == null && !deleted) {
            // 用户已被逻辑删除，事件却还在路上：除了「删除」之外没有可推送的对象
            return;
        }
        List<AppEntity> apps = appMapper.selectList(new LambdaQueryWrapper<AppEntity>()
                .eq(AppEntity::getTenantId, tenantId)
                .eq(AppEntity::getProvisioningEnabled, 1)
                // 只给启用的应用投递：停用与归档的应用在本平台已不接登录，其下游也不应继续建号。
                // 归档是终态，停用是可逆中间态，两种情况下继续推送都超出管理员意图
                .eq(AppEntity::getStatus, AppService.STATUS_ACTIVE));
        if (apps.isEmpty()) {
            return;
        }
        String username = user != null ? user.getUsername() : text(event.getPayload().get("username"));
        int queued = 0;
        for (AppEntity app : apps) {
            if (!Objects.equals(app.getTenantId(), tenantId)) {
                // 查询已按 tenant_id 收窄，这条只能来自脏数据；仍要拦一次，
                // 因为投递行用 app.getTenantId() 写入，放行会把账号记到别的租户名下
                log.warn("开通入队拒绝：应用 {} 的归属租户 {} 与事件租户 {} 不一致",
                        app.getCode(), app.getTenantId(), tenantId);
                continue;
            }
            ProvisioningConfig config = configOf(app);
            if (config == null) {
                log.warn("应用 {} 开启了账号同步，但开通参数缺少 endpoint，跳过事件 {}",
                        app.getCode(), event.getEventType());
                continue;
            }
            ProvisioningOperation operation = operationFor(event.getEventType(), config);
            if (operation == null) {
                continue;
            }
            AppProvisioningDeliveryEntity delivery =
                    newDelivery(event, app, user, username, config, operation);
            if (delivery == null) {
                continue;
            }
            supersedeOlder(delivery.getTenantId(), app.getId(), delivery.getUserId());
            deliveryMapper.insert(delivery);
            queued++;
        }
        if (queued > 0) {
            log.debug("事件 {} → 入队 {} 条开通投递（租户 {}）", event.getEventType(), queued, tenantId);
        }
    }

    /**
     * 作废同一（租户 × 应用 × 用户）链上尚未收敛的旧意图，只留刚写的这条。
     *
     * <p><b>缺这一步台账无法判定意图新旧。</b>投递行独立重试：「建号」卡在退避里（默认 30s 起、
     * 1 小时封顶、最多 5 次）时用户被删除，而「删除」那条 {@code next_retry_at = now} 先成功；
     * 随后陈旧建号重试，按 uuid 查不到人就 {@code POST}，<b>已删除员工的下游账号被重新创建</b>，
     * 配「停用而不删」时则重新激活刚停用的账号。反向同理：陈旧停用会停掉刚恢复的账号。</p>
     *
     * <p>只动 {@code PENDING / FAILED}：{@code SUCCESS / DEAD / SKIPPED} 是历史，需保留当时推送内容。
     * 正在出站的那条也标 SKIPPED，但 {@link #attempt} 开头按 id 序再查一次，不会带旧意图发出。</p>
     */
    private void supersedeOlder(Long tenantId, Long appId, Long userId) {
        if (tenantId == null || appId == null || userId == null) {
            return;
        }
        int rows = deliveryMapper.update(null, new LambdaUpdateWrapper<AppProvisioningDeliveryEntity>()
                .eq(AppProvisioningDeliveryEntity::getTenantId, tenantId)
                .eq(AppProvisioningDeliveryEntity::getAppId, appId)
                .eq(AppProvisioningDeliveryEntity::getUserId, userId)
                .in(AppProvisioningDeliveryEntity::getStatus, List.of(STATUS_PENDING, STATUS_FAILED))
                .set(AppProvisioningDeliveryEntity::getStatus, STATUS_SKIPPED)
                .set(AppProvisioningDeliveryEntity::getNextRetryAt, null)
                .set(AppProvisioningDeliveryEntity::getLockedUntil, null)
                .set(AppProvisioningDeliveryEntity::getErrorMessage, SUPERSEDED_MESSAGE));
        if (rows > 0) {
            log.debug("入队前作废 {} 条过期投递（app={} user={}）", rows, appId, userId);
        }
    }

    /**
     * 事件 → 下游动作。返回 {@code null} 表示按这个应用的配置「什么都不用做」。
     *
     * <p><b>锁定（{@code USER_LOCKED}）刻意不在列表里</b>：它是登录期一次性风控，由口令连续失败触发，
     * 语义为 {@code locked_until} 到期自动放行（策略默认 30 分钟），而非离职。级联成下游
     * {@code active: false} 有两个问题：</p>
     * <ul>
     *   <li>触发者<b>匿名</b>：知道用户名的人连错 5 次口令即可把该用户在所有下游系统停掉，
     *       受害者只看到账号被锁定；</li>
     *   <li>改动的是<b>客户系统的持久状态</b>，而锁定是几十分钟即结束的临时态，
     *       到期未解锁时下游账号成为永不恢复的停用。</li>
     * </ul>
     *
     * <p>「锁定期连平台都进不来」由 {@code AccountDisposalListener} 覆盖：它同样监听
     * {@code USER_LOCKED}，立即终止全部会话并吊销令牌。事件保留，只是不再改动下游账号状态。</p>
     */
    private ProvisioningOperation operationFor(String eventType, ProvisioningConfig config) {
        return switch (eventType) {
            case IdentityEvents.USER_CREATED,
                 IdentityEvents.USER_UPDATED,
                 IdentityEvents.USER_ACTIVATED,
                 IdentityEvents.USER_UNLOCKED -> ProvisioningOperation.UPSERT;
            case IdentityEvents.USER_SUSPENDED,
                 IdentityEvents.USER_OFFBOARDED ->
                    config.deactivateOnSuspend() ? ProvisioningOperation.DEACTIVATE : null;
            case IdentityEvents.USER_DELETED ->
                    config.deleteOnRemove() ? ProvisioningOperation.DELETE
                            : (config.deactivateOnSuspend() ? ProvisioningOperation.DEACTIVATE : null);
            default -> null;
        };
    }

    private AppProvisioningDeliveryEntity newDelivery(IdentityEvent event, AppEntity app, UserEntity user,
                                                      String username, ProvisioningConfig config,
                                                      ProvisioningOperation operation) {
        AppProvisioningDeliveryEntity delivery = new AppProvisioningDeliveryEntity();
        delivery.setTenantId(app.getTenantId());
        delivery.setAppId(app.getId());
        delivery.setAppCode(app.getCode());
        delivery.setUserId(asLong(event.getPayload().get("userId")));
        delivery.setUsername(username);
        delivery.setEventType(event.getEventType());
        delivery.setOperation(operation.name());
        delivery.setStatus(STATUS_PENDING);
        delivery.setAttempts(0);
        delivery.setDurationMs(0);
        delivery.setNextRetryAt(LocalDateTime.now());

        if (user != null) {
            delivery.setMatchAttribute(ScimUserPayload.effectiveAttribute(config, user));
            delivery.setMatchValue(ScimUserPayload.matchValue(config, user));
            if (operation == ProvisioningOperation.UPSERT) {
                delivery.setRequestBody(ScimUserPayload.toJson(ScimUserPayload.build(user, null)));
            } else if (operation == ProvisioningOperation.DEACTIVATE) {
                delivery.setRequestBody(ScimUserPayload.toJson(ScimUserPayload.build(user, false)));
            }
            return delivery;
        }

        /*
         * 走到这里只剩 USER_DELETED 一种可能：用户行已被逻辑删除，读不出属性，
         * 只能用事件里带的 uuid 与 username 定位下游账号。
         */
        String uuid = text(event.getPayload().get("uuid"));
        String attribute = config.matchAttribute();
        boolean byUserName = ProvisioningConfig.MATCH_ATTRIBUTE_USER_NAME.equalsIgnoreCase(attribute)
                && username != null;
        delivery.setMatchAttribute(byUserName
                ? ProvisioningConfig.MATCH_ATTRIBUTE_USER_NAME : ProvisioningConfig.DEFAULT_MATCH_ATTRIBUTE);
        delivery.setMatchValue(byUserName ? username : uuid);
        if (delivery.getMatchValue() == null) {
            log.warn("用户 {} 已删除，但事件与开通参数都提供不了可定位的查重值，跳过应用 {}",
                    delivery.getUserId(), app.getCode());
            return null;
        }
        if (operation == ProvisioningOperation.DEACTIVATE) {
            String template = ScimUserPayload.withActive(deliveryMapper.selectLatestRequestBody(
                    delivery.getTenantId(), app.getId(), delivery.getUserId()), false);
            delivery.setRequestBody(template != null
                    ? template : ScimUserPayload.minimalPayload(uuid, username, false));
        }
        return delivery;
    }

    // ============================== 手工动作（管理端点） ==============================

    /**
     * 全量补推：给本租户每个未删除用户入队一条 UPSERT。
     *
     * <p>用于应用刚开启账号同步、下游为空时的存量补齐。不动已有队列记录，
     * 连续触发两次会得到两批记录；它们幂等（先查重再 POST/PUT），仅重复执行一次。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public SyncResult syncAll(Long appId) {
        AppEntity app = appService.require(appId);
        if (!enabled(app)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "该应用未开启账号同步，请先在应用详情里打开");
        }
        ProvisioningConfig config = configOf(app);
        if (config == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "开通参数缺少 endpoint，无法同步");
        }
        long total = userMapper.countByTenant(app.getTenantId());
        if (total > properties.getMaxUsersPerSync()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "租户用户数 " + total + " 超过单次同步上限 "
                    + properties.getMaxUsersPerSync()
                    + "，请调大 nexusiam.app-provisioning.max-users-per-sync 后再试");
        }
        long lastId = 0L;
        int queued = 0;
        while (true) {
            List<UserEntity> users = userMapper.selectList(new LambdaQueryWrapper<UserEntity>()
                    .eq(UserEntity::getTenantId, app.getTenantId())
                    .gt(UserEntity::getId, lastId)
                    .orderByAsc(UserEntity::getId)
                    .last("LIMIT " + SYNC_PAGE_SIZE));
            if (users.isEmpty()) {
                break;
            }
            LocalDateTime now = LocalDateTime.now();
            for (UserEntity user : users) {
                AppProvisioningDeliveryEntity delivery = new AppProvisioningDeliveryEntity();
                delivery.setTenantId(app.getTenantId());
                delivery.setAppId(app.getId());
                delivery.setAppCode(app.getCode());
                delivery.setUserId(user.getId());
                delivery.setUsername(user.getUsername());
                delivery.setOperation(ProvisioningOperation.UPSERT.name());
                delivery.setMatchAttribute(ScimUserPayload.effectiveAttribute(config, user));
                delivery.setMatchValue(ScimUserPayload.matchValue(config, user));
                delivery.setRequestBody(ScimUserPayload.toJson(ScimUserPayload.build(user, null)));
                delivery.setStatus(STATUS_PENDING);
                delivery.setAttempts(0);
                delivery.setDurationMs(0);
                delivery.setNextRetryAt(now);
                deliveryMapper.insert(delivery);
                queued++;
            }
            lastId = users.get(users.size() - 1).getId();
            if (users.size() < SYNC_PAGE_SIZE) {
                break;
            }
        }
        audit("app.provisioning.sync", app, Map.of("queued", queued, "users", total));
        return new SyncResult(queued, deliveryMapper.countOutstanding(app.getTenantId(), app.getId()));
    }

    public PageResult<ProvisioningDeliveryVO> page(Long appId, String status, PageQuery query) {
        AppEntity app = appService.require(appId);
        PageQuery condition = query == null ? new PageQuery() : query;
        String normalized = status == null || status.isBlank() ? null : status.trim().toUpperCase();
        LambdaQueryWrapper<AppProvisioningDeliveryEntity> wrapper =
                new LambdaQueryWrapper<AppProvisioningDeliveryEntity>()
                        .eq(AppProvisioningDeliveryEntity::getTenantId, app.getTenantId())
                        .eq(AppProvisioningDeliveryEntity::getAppId, app.getId())
                        .eq(normalized != null, AppProvisioningDeliveryEntity::getStatus, normalized);
        if (condition.getKeyword() != null) {
            String keyword = condition.getKeyword();
            wrapper.and(w -> w.like(AppProvisioningDeliveryEntity::getUsername, keyword)
                    .or().like(AppProvisioningDeliveryEntity::getMatchValue, keyword));
        }
        wrapper.orderByDesc(AppProvisioningDeliveryEntity::getId);
        IPage<AppProvisioningDeliveryEntity> page = deliveryMapper.selectPage(
                Page.of(condition.getPageNum(), condition.getPageSize()), wrapper);
        return PageResult.of(page.getRecords().stream().map(ProvisioningDeliveryVO::from).toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    public ProvisioningDeliveryVO detail(Long appId, Long deliveryId) {
        return ProvisioningDeliveryVO.detail(requireDelivery(appId, deliveryId));
    }

    /**
     * 人工重推一条记录：把人改回 PENDING 并清空上次的响应。
     *
     * <p>{@code error_message} 里的失败原因会被本次重推覆盖，因此先写一条
     * {@code app.provisioning.retry} 审计带上原状态与原错误，保留上次失败的原因。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public void retry(Long appId, Long deliveryId) {
        AppProvisioningDeliveryEntity delivery = requireDelivery(appId, deliveryId);
        if (STATUS_PENDING.equals(delivery.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "该投递仍在队列中，无需重推");
        }
        AppEntity app = appService.require(appId);
        deliveryMapper.update(null, new LambdaUpdateWrapper<AppProvisioningDeliveryEntity>()
                .eq(AppProvisioningDeliveryEntity::getId, delivery.getId())
                .eq(AppProvisioningDeliveryEntity::getTenantId, delivery.getTenantId())
                .eq(AppProvisioningDeliveryEntity::getAppId, app.getId())
                .set(AppProvisioningDeliveryEntity::getStatus, STATUS_PENDING)
                .set(AppProvisioningDeliveryEntity::getAttempts, 0)
                .set(AppProvisioningDeliveryEntity::getNextRetryAt, LocalDateTime.now())
                .set(AppProvisioningDeliveryEntity::getLockedUntil, null)
                .set(AppProvisioningDeliveryEntity::getResponseStatus, null)
                .set(AppProvisioningDeliveryEntity::getResponseBody, null)
                .set(AppProvisioningDeliveryEntity::getErrorMessage, null));
        audit("app.provisioning.retry", app, Map.of("deliveryId", delivery.getId(),
                "previousStatus", String.valueOf(delivery.getStatus()),
                "previousError", String.valueOf(delivery.getErrorMessage())));
    }

    /** 连通性自检：只读下游 {@code /Users}，不入投递台账（它不是一次账号变更）。 */
    public ProbeResult testConnection(Long appId) {
        AppEntity app = appService.require(appId);
        ProvisioningConfig config = configOf(app);
        if (config == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "开通参数缺少 endpoint，请先填写下游 SCIM 地址");
        }
        long started = System.currentTimeMillis();
        ScimProvisioningClient.Outcome outcome = client.probe(config);
        long duration = System.currentTimeMillis() - started;
        audit("app.provisioning.test", app, Map.of("success", outcome.success(),
                "status", outcome.status(), "durationMs", duration));
        String message = outcome.success()
                ? "下游 SCIM 端点可达（GET /Users 返回 " + outcome.status() + "）"
                : outcome.error();
        return new ProbeResult(outcome.success(), outcome.status(), duration, message);
    }

    // ============================== 投递执行（Worker 调用） ==============================

    public List<AppProvisioningDeliveryEntity> retryable(int limit) {
        return deliveryMapper.selectRetryable(LocalDateTime.now(), Math.max(1, limit));
    }

    /**
     * 领取一条待投递记录：把 {@code locked_until} 推到租约到期时刻。
     *
     * <p>租约到期后记录自动回到可见状态，进程被杀不会让该行永久卡死；{@code next_retry_at}
     * 原样保留，出站前无需再写库。与 Webhook 重试、同步出站共用同一口径
     * （{@link OutboundRetryPolicy}）。</p>
     */
    public boolean claim(AppProvisioningDeliveryEntity delivery) {
        if (delivery == null || delivery.getId() == null) {
            return false;
        }
        LocalDateTime now = LocalDateTime.now();
        int rows = deliveryMapper.update(null, new LambdaUpdateWrapper<AppProvisioningDeliveryEntity>()
                .eq(AppProvisioningDeliveryEntity::getId, delivery.getId())
                .in(AppProvisioningDeliveryEntity::getStatus, STATUS_PENDING, STATUS_FAILED)
                .and(w -> w.isNull(AppProvisioningDeliveryEntity::getLockedUntil)
                        .or().lt(AppProvisioningDeliveryEntity::getLockedUntil, now))
                .set(AppProvisioningDeliveryEntity::getLockedUntil,
                        OutboundRetryPolicy.leaseUntil(now, properties.getClaimLeaseSeconds())));
        if (rows == 0) {
            log.debug("开通投递 {} 已被其他节点领取，跳过", delivery.getId());
        }
        return rows > 0;
    }

    /**
     * 执行一次投递。调用前必须已经 {@link #claim} 成功。
     *
     * <p>任一租户断言不通过都<b>只记账、不出站</b>：投递行与业务数据不自洽，重试不会改善，
     * 反而会把 A 租户的账号推到 B 租户的应用上。</p>
     *
     * <p>另一组断言是<b>意图新旧</b>：链上已有更新投递行说明入队侧作废与本次领取交错（先领后作废），
     * 这一条不应再发 —— 陈旧意图会重新建号已删除的人、重新激活刚停用的账号。</p>
     */
    public void attempt(AppProvisioningDeliveryEntity delivery) {
        long started = System.currentTimeMillis();
        AppEntity app = appService.findById(delivery.getAppId());
        if (app == null) {
            skip(delivery, "应用已不存在，跳过投递");
            return;
        }
        if (!Objects.equals(app.getTenantId(), delivery.getTenantId())) {
            log.error("开通投递跨租户被拒绝：delivery={} deliveryTenant={} appTenant={}",
                    delivery.getId(), delivery.getTenantId(), app.getTenantId());
            skip(delivery, "投递记录与应用的归属租户不一致，拒绝推送");
            return;
        }
        if (!enabled(app)) {
            skip(delivery, "应用已关闭账号同步，跳过投递");
            return;
        }
        if (!AppService.STATUS_ACTIVE.equals(app.getStatus())) {
            // 入队后管理员停用了应用：剩余记录一律停下。停用是明确的管理动作，
            // 继续推送会让下游保留一个本平台已不再承认的账号
            skip(delivery, "应用已停用或归档，跳过投递");
            return;
        }
        ProvisioningConfig config = configOf(app);
        if (config == null) {
            skip(delivery, "开通参数缺少 endpoint，无法推送");
            return;
        }
        UserEntity user = userMapper.selectById(delivery.getUserId());
        if (user != null && !Objects.equals(user.getTenantId(), delivery.getTenantId())) {
            log.error("开通投递跨租户被拒绝：delivery={} tenant={} userTenant={}",
                    delivery.getId(), delivery.getTenantId(), user.getTenantId());
            skip(delivery, "用户不属于该应用所在租户，拒绝推送");
            return;
        }

        ProvisioningOperation operation = ProvisioningOperation.parse(delivery.getOperation());
        if (deliveryMapper.countNewer(delivery.getTenantId(), delivery.getAppId(), delivery.getUserId(),
                delivery.getId()) > 0) {
            skip(delivery, SUPERSEDED_MESSAGE);
            return;
        }
        if (user == null && operation == ProvisioningOperation.UPSERT) {
            // 用户行已逻辑删除，而这是一条陈旧的建号/改号：入队快照里 active 仍为 true，
            // 按它执行会把已删除员工的下游账号重新建出来
            skip(delivery, "用户已删除，丢弃陈旧的建号/改号投递");
            return;
        }

        String matchAttribute = hasText(delivery.getMatchAttribute())
                ? delivery.getMatchAttribute() : ProvisioningConfig.DEFAULT_MATCH_ATTRIBUTE;
        String matchValue = delivery.getMatchValue();
        String remoteId = hasText(delivery.getRemoteId()) ? delivery.getRemoteId()
                : deliveryMapper.selectKnownRemoteId(delivery.getTenantId(), delivery.getAppId(),
                        delivery.getUserId());
        if (!hasText(matchValue) && !hasText(remoteId)) {
            skip(delivery, "既没有查重值也没有下游 id，无法定位账号");
            return;
        }

        String payload = payloadFor(delivery, user, operation);
        if (payload == null && operation != ProvisioningOperation.DELETE) {
            skip(delivery, "用户已删除且没有可复用的载荷，无法停用");
            return;
        }

        ScimProvisioningClient.Outcome outcome = switch (operation) {
            case UPSERT -> client.upsert(config, matchAttribute, matchValue, payload, remoteId);
            case DEACTIVATE -> client.deactivate(config, matchAttribute, matchValue, payload, remoteId);
            case DELETE -> client.delete(config, matchAttribute, matchValue, remoteId);
        };
        record(delivery, outcome, payload, matchAttribute, matchValue, config,
                System.currentTimeMillis() - started);
    }

    private String payloadFor(AppProvisioningDeliveryEntity delivery, UserEntity user,
                              ProvisioningOperation operation) {
        if (operation == ProvisioningOperation.DELETE) {
            return null;
        }
        if (user != null) {
            return ScimUserPayload.toJson(ScimUserPayload.build(user, operation == ProvisioningOperation.DEACTIVATE
                    ? Boolean.FALSE : null));
        }
        // 用户已被删除：只有「停用」能复用入队快照。建号/改号在 attempt 里已丢弃，
        // 这里返回 null 是第二道保险：快照里 active 为 true，发出去即为他人重建账号
        return operation == ProvisioningOperation.DEACTIVATE
                ? ScimUserPayload.withActive(delivery.getRequestBody(), false) : null;
    }

    private void record(AppProvisioningDeliveryEntity delivery, ScimProvisioningClient.Outcome outcome,
                        String payload, String matchAttribute, String matchValue,
                        ProvisioningConfig config, long durationMs) {
        LocalDateTime now = LocalDateTime.now();
        int attempts = (delivery.getAttempts() == null ? 0 : delivery.getAttempts()) + 1;
        LambdaUpdateWrapper<AppProvisioningDeliveryEntity> update =
                new LambdaUpdateWrapper<AppProvisioningDeliveryEntity>()
                        .eq(AppProvisioningDeliveryEntity::getId, delivery.getId())
                        // 与 id 一起带上租户：id 全局自增已能唯一定位，
                        // 但只按主键写台账是跨租户改写他人记录的可能路径，多一个条件无额外成本
                        .eq(AppProvisioningDeliveryEntity::getTenantId, delivery.getTenantId())
                        .set(AppProvisioningDeliveryEntity::getAttempts, attempts)
                        .set(AppProvisioningDeliveryEntity::getDurationMs,
                                (int) Math.min(Math.max(durationMs, 0), Integer.MAX_VALUE))
                        .set(AppProvisioningDeliveryEntity::getRequestMethod, outcome.method())
                        .set(AppProvisioningDeliveryEntity::getRequestUrl, config.usersUrl())
                        .set(AppProvisioningDeliveryEntity::getLockedUntil, null)
                        .set(AppProvisioningDeliveryEntity::getResponseStatus, outcome.status())
                        .set(AppProvisioningDeliveryEntity::getResponseBody, outcome.body())
                        .set(AppProvisioningDeliveryEntity::getMatchAttribute, matchAttribute)
                        .set(AppProvisioningDeliveryEntity::getMatchValue, matchValue);
        if (payload != null) {
            update.set(AppProvisioningDeliveryEntity::getRequestBody, payload);
        }
        if (outcome.success()) {
            update.set(AppProvisioningDeliveryEntity::getStatus, STATUS_SUCCESS)
                    .set(AppProvisioningDeliveryEntity::getNextRetryAt, null)
                    .set(AppProvisioningDeliveryEntity::getErrorMessage, null);
            if (hasText(outcome.remoteId())) {
                update.set(AppProvisioningDeliveryEntity::getRemoteId, outcome.remoteId());
            }
        } else {
            update.set(AppProvisioningDeliveryEntity::getErrorMessage, truncate(outcome.error(), 1000));
            if (attempts >= Math.max(1, properties.getMaxAttempts())) {
                update.set(AppProvisioningDeliveryEntity::getStatus, STATUS_DEAD)
                        .set(AppProvisioningDeliveryEntity::getNextRetryAt, null);
                log.warn("开通投递 {} 已用尽 {} 次尝试，转人工处理：{}", delivery.getId(), attempts,
                        outcome.error());
            } else {
                update.set(AppProvisioningDeliveryEntity::getStatus, STATUS_FAILED)
                        .set(AppProvisioningDeliveryEntity::getNextRetryAt,
                                now.plusSeconds(backoffSeconds(attempts)));
            }
        }
        deliveryMapper.update(null, update);
    }

    private void skip(AppProvisioningDeliveryEntity delivery, String message) {
        deliveryMapper.update(null, new LambdaUpdateWrapper<AppProvisioningDeliveryEntity>()
                .eq(AppProvisioningDeliveryEntity::getId, delivery.getId())
                .eq(AppProvisioningDeliveryEntity::getTenantId, delivery.getTenantId())
                .set(AppProvisioningDeliveryEntity::getStatus, STATUS_SKIPPED)
                .set(AppProvisioningDeliveryEntity::getNextRetryAt, null)
                .set(AppProvisioningDeliveryEntity::getLockedUntil, null)
                .set(AppProvisioningDeliveryEntity::getErrorMessage, message));
        log.info("开通投递 {} 跳过：{}", delivery.getId(), message);
    }

    /** 第 n 次失败后等 {@code backoff * 2^(n-1)} 秒，1 小时封顶。口径与另两条出站链路共用。 */
    int backoffSeconds(int attempts) {
        return OutboundRetryPolicy.backoffSeconds(attempts, properties.getBackoffSeconds());
    }

    // ============================== 内部工具 ==============================

    /**
     * 把应用上的加密配置解成可用的 {@link ProvisioningConfig}。
     *
     * <p>返回值里有明文令牌，<b>调用方不得把它写进日志、审计明细或响应体</b>。
     * 配置为空或缺少 endpoint 时返回 {@code null}，由调用方决定是跳过还是报错。</p>
     */
    public ProvisioningConfig configOf(AppEntity app) {
        if (app == null || app.getProvisioningConfig() == null || app.getProvisioningConfig().isBlank()) {
            return null;
        }
        return ProvisioningConfig.parse(configSecrets.decryptTree(
                JsonUtils.toMap(app.getProvisioningConfig())));
    }

    private AppProvisioningDeliveryEntity requireDelivery(Long appId, Long deliveryId) {
        AppEntity app = appService.require(appId);
        AppProvisioningDeliveryEntity delivery = deliveryId == null ? null
                : deliveryMapper.selectOne(new LambdaQueryWrapper<AppProvisioningDeliveryEntity>()
                        .eq(AppProvisioningDeliveryEntity::getId, deliveryId)
                        .eq(AppProvisioningDeliveryEntity::getTenantId, app.getTenantId())
                        .eq(AppProvisioningDeliveryEntity::getAppId, app.getId()));
        if (delivery == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "投递记录不存在: " + deliveryId);
        }
        return delivery;
    }

    private boolean enabled(AppEntity app) {
        return app.getProvisioningEnabled() != null && app.getProvisioningEnabled() == 1;
    }

    private void audit(String action, AppEntity app, Map<String, Object> detail) {
        auditService.record(AuditEvent.builder()
                .tenantId(app.getTenantId())
                .category(AuditCategory.SYNC)
                .eventType(action)
                .action(action)
                .targetType("APP")
                .targetId(String.valueOf(app.getId()))
                .targetName(app.getCode())
                .appId(app.getId())
                .detail(new LinkedHashMap<>(detail))
                .build());
    }

    private static Long asLong(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value instanceof String text && !text.isBlank()) {
            try {
                return Long.parseLong(text.trim());
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return null;
    }

    private static String text(Object value) {
        if (value == null) {
            return null;
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? null : text;
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}

package com.nexusiam.sync.engine;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.nexusiam.common.retry.OutboundRetryPolicy;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.ConnectorRegistry;
import com.nexusiam.sync.connector.HttpConnectorSupport;
import com.nexusiam.sync.connector.IdentitySourceConnector;
import com.nexusiam.sync.connector.OutboundUser;
import com.nexusiam.sync.connector.SourceConfig;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.entity.SyncPushDeliveryEntity;
import com.nexusiam.sync.mapper.IdSourceMapper;
import com.nexusiam.sync.mapper.SyncPushDeliveryMapper;
import com.nexusiam.sync.outbound.OutboundFields;
import com.nexusiam.sync.outbound.OutboundObject;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 身份同步出站推送的重试台账：入队、认领、重推、记账。
 *
 * <p>与 {@code AppProvisioningService} 的投递执行段同形，退避与租约口径共用
 * {@link OutboundRetryPolicy}，不另写一套。</p>
 *
 * <p><b>只收单行级失败。</b>{@code SyncEngine#applyPushFailures} 与
 * {@code applyObjectPushFailures} 只有在连接器<b>返回了失败表</b>时才会走到，
 * 而致命错误（连不上、凭据失效、不支持该对象类型）由 SPI 直接抛出、在调用点就中断了整批。
 * 因此入队口天然只见到「这一行没推成」，不会把坏端点变成一条按定时器反复撞墙的噪声。</p>
 *
 * <p><b>一次只重推一行。</b>载荷从 {@code request_body} 快照反序列化回来，用单元素批次调
 * {@code pushUsers} / {@code pushObjects}：SPI 的失败表键（userId / 批次下标）在单元素批次里
 * 仍然成立，不需要为台账另造一套推送接口，也不会把当时同批的其他行再推一遍。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SyncPushRetryService {

    public static final String STATUS_PENDING = "PENDING";
    public static final String STATUS_SUCCESS = "SUCCESS";
    public static final String STATUS_FAILED = "FAILED";
    public static final String STATUS_DEAD = "DEAD";
    public static final String STATUS_SKIPPED = "SKIPPED";

    /** 与 DDL 的列宽对齐：超长直接截断，不让一次 INSERT 因为对端回了长报错而整条失败。 */
    private static final int ERROR_MAX = 1000;
    private static final int EXTERNAL_ID_MAX = 128;
    private static final int OBJECT_NAME_MAX = 255;

    private final SyncPushDeliveryMapper deliveryMapper;
    private final SyncPushRetryProperties properties;
    private final IdSourceMapper idSourceMapper;
    private final ConnectorRegistry connectorRegistry;
    /**
     * 配置装配复用引擎的 {@code toSourceConfig}（解密 config 与 reversePushConfig、还原 matchKeys）。
     *
     * <p>引擎依赖本服务入队，本服务又要用引擎装配配置，构造期直接互引会成环；
     * 因此这里用 {@link ObjectProvider} 延迟取，与 {@code JwkSourceFactory} ↔ {@code SigningKeyService}
     * 同一手法。不另行实现一份配置装配：两份解密逻辑一旦不一致，重推用的凭据就会与首推不一致。</p>
     */
    private final ObjectProvider<SyncEngine> syncEngineProvider;

    // ============================== 入队（SyncEngine 调用） ==============================

    /** 一行用户推送失败入队。{@code reason} 是连接器回的失败原因，作为首次失败的记录留在台账上。 */
    public void enqueueUser(SyncRunContext ctx, OutboundUser user, String reason) {
        if (ctx == null || user == null || ctx.isDryRun()) {
            // 试跑不落台账：台账行会在稍后被调度器真的推出去，那与「试跑不写外部系统」矛盾
            return;
        }
        SyncPushDeliveryEntity delivery = pending(ctx, SyncConstants.OBJECT_USER, reason);
        delivery.setObjectId(user.getUserId());
        delivery.setExternalId(truncate(user.getExternalId(), EXTERNAL_ID_MAX));
        delivery.setObjectName(truncate(orDefault(user.getDisplayName(), user.getUsername()), OBJECT_NAME_MAX));
        insert(delivery, JsonUtils.toJson(user));
    }

    /** 一行非用户对象（组织 / 关系 / 角色 / 权限点）推送失败入队。 */
    public void enqueueObject(SyncRunContext ctx, String objectType, OutboundObject object, String reason) {
        if (ctx == null || object == null || ctx.isDryRun()) {
            return;
        }
        SyncPushDeliveryEntity delivery = pending(ctx, objectType, reason);
        // objectId 留空：与 nxi_sync_log 同口径，这五类在 IAM 侧的自增 ID 对外部系统没有意义
        Object externalId = object.value("externalId");
        delivery.setExternalId(truncate(externalId == null ? null : String.valueOf(externalId), EXTERNAL_ID_MAX));
        delivery.setObjectName(truncate(OutboundFields.displayName(object), OBJECT_NAME_MAX));
        insert(delivery, JsonUtils.toJson(object));
    }

    private SyncPushDeliveryEntity pending(SyncRunContext ctx, String objectType, String reason) {
        return SyncPushDeliveryEntity.builder()
                .tenantId(ctx.getTenantId())
                .idSourceId(ctx.getSourceId())
                .objectType(objectType)
                .status(STATUS_PENDING)
                .attempts(0)
                .durationMs(0)
                // 入队即到期：首次重推不等退避，退避是从第一次失败之后才开始算的
                .nextRetryAt(LocalDateTime.now())
                .errorMessage(truncate(reason, ERROR_MAX))
                .build();
    }

    private void insert(SyncPushDeliveryEntity delivery, String payload) {
        if (payload == null) {
            // 没有快照就没有可复现的推送，入队只会留下一条必然被跳过的行
            log.warn("出站推送载荷序列化失败，不入重试台账 sourceId={} objectType={}",
                    delivery.getIdSourceId(), delivery.getObjectType());
            return;
        }
        delivery.setRequestBody(payload);
        try {
            deliveryMapper.insert(delivery);
        } catch (RuntimeException e) {
            /*
             * 台账写失败不能把一轮 PARTIAL 升级成 FAILED：失败明细已经记下这一行了，
             * 丢的只是「自动重推」这一次机会；让异常冒出去会中断整批推送，
             * 连累后面本来能成功的行。
             */
            log.warn("出站推送重试入队失败 sourceId={} objectType={}: {}",
                    delivery.getIdSourceId(), delivery.getObjectType(), e.getMessage());
        }
    }

    // ============================== 投递执行（Worker 调用） ==============================

    public List<SyncPushDeliveryEntity> retryable(int limit) {
        return deliveryMapper.selectRetryable(LocalDateTime.now(), Math.max(1, limit));
    }

    /**
     * 领取一条待推送记录：把 {@code locked_until} 推到租约到期时刻。
     *
     * <p>租约到期后记录自动回到可见状态，进程被终止不会让这一行永久不可见；而 {@code next_retry_at}
     * 原样保留，出站前不需要再写一次库。口径与开通、Webhook 共用 {@link OutboundRetryPolicy}。</p>
     */
    public boolean claim(SyncPushDeliveryEntity delivery) {
        if (delivery == null || delivery.getId() == null) {
            return false;
        }
        LocalDateTime now = LocalDateTime.now();
        int rows = deliveryMapper.update(null, new LambdaUpdateWrapper<SyncPushDeliveryEntity>()
                .eq(SyncPushDeliveryEntity::getId, delivery.getId())
                .in(SyncPushDeliveryEntity::getStatus, STATUS_PENDING, STATUS_FAILED)
                .and(w -> w.isNull(SyncPushDeliveryEntity::getLockedUntil)
                        .or().lt(SyncPushDeliveryEntity::getLockedUntil, now))
                .set(SyncPushDeliveryEntity::getLockedUntil,
                        OutboundRetryPolicy.leaseUntil(now, properties.getClaimLeaseSeconds())));
        if (rows == 0) {
            log.debug("出站推送投递 {} 已被其他节点领取，跳过", delivery.getId());
        }
        return rows > 0;
    }

    /**
     * 执行一次重推。调用前必须已经 {@link #claim} 成功。
     *
     * <p>身份源已不在（含逻辑删除）、已停用、或已关掉反向推送时<b>只记账、不出站</b>：
     * 这些都是明确的管理动作或不可恢复的事实，重试一万次也不会变好，
     * 而继续往外推等于让外部系统保持一个本平台已经不再承认的对象。</p>
     */
    public void attempt(SyncPushDeliveryEntity delivery) {
        IdSourceEntity source = findSource(delivery.getTenantId(), delivery.getIdSourceId());
        if (source == null) {
            skip(delivery, "身份源已不存在，跳过推送");
            return;
        }
        if (!SyncConstants.SOURCE_ACTIVE.equals(source.getStatus())) {
            skip(delivery, "身份源已停用，跳过推送");
            return;
        }
        if (source.getReversePushEnabled() == null || source.getReversePushEnabled() != 1) {
            skip(delivery, "身份源已关闭反向推送，跳过推送");
            return;
        }

        long started = System.currentTimeMillis();
        String reason;
        try {
            // 配置装配与连接器查找也在 try 内：凭据解密失败、源类型被改成不支持的类型，
            // 与推送本身失败一样都要记一次尝试，否则这一行会在租约到期后被无限重领
            SourceConfig cfg = syncEngineProvider.getObject().toSourceConfig(source);
            IdentitySourceConnector connector = connectorRegistry.require(source.getType());
            if (SyncConstants.OBJECT_USER.equals(delivery.getObjectType())) {
                OutboundUser user = JsonUtils.parse(delivery.getRequestBody(), OutboundUser.class);
                if (user == null) {
                    skip(delivery, "载荷快照缺失或无法解析，无法重推");
                    return;
                }
                reason = connector.pushUsers(cfg, List.of(user)).get(user.getUserId());
            } else {
                OutboundObject object = JsonUtils.parse(delivery.getRequestBody(), OutboundObject.class);
                if (object == null) {
                    skip(delivery, "载荷快照缺失或无法解析，无法重推");
                    return;
                }
                // 非用户对象的失败表按批次下标键，单元素批次里这一行恒为 0
                reason = connector.pushObjects(cfg, delivery.getObjectType(), List.of(object)).get(0);
            }
        } catch (RuntimeException e) {
            /*
             * 重推途中抛异常（含致命 ConnectorException）也要记一次尝试：不记的话 attempts 永远不涨，
             * 租约到期后这一行会被无限重领，而 maxAttempts 是唯一能让它停下来转人工的闸。
             */
            reason = HttpConnectorSupport.safeMessage(e);
        }
        record(delivery, reason, System.currentTimeMillis() - started);
    }

    private void record(SyncPushDeliveryEntity delivery, String reason, long durationMs) {
        LocalDateTime now = LocalDateTime.now();
        int attempts = (delivery.getAttempts() == null ? 0 : delivery.getAttempts()) + 1;
        LambdaUpdateWrapper<SyncPushDeliveryEntity> update = new LambdaUpdateWrapper<SyncPushDeliveryEntity>()
                .eq(SyncPushDeliveryEntity::getId, delivery.getId())
                // 与 id 一起带上租户：id 是全局自增，理论上已经唯一定位，
                // 但「只按主键写台账」是跨租户改写他人记录的唯一可能路径，多一个条件不花钱
                .eq(SyncPushDeliveryEntity::getTenantId, delivery.getTenantId())
                .set(SyncPushDeliveryEntity::getAttempts, attempts)
                .set(SyncPushDeliveryEntity::getDurationMs, (int) Math.min(Math.max(durationMs, 0), Integer.MAX_VALUE))
                .set(SyncPushDeliveryEntity::getLockedUntil, null);
        if (reason == null) {
            update.set(SyncPushDeliveryEntity::getStatus, STATUS_SUCCESS)
                    .set(SyncPushDeliveryEntity::getNextRetryAt, null)
                    .set(SyncPushDeliveryEntity::getErrorMessage, null);
        } else {
            update.set(SyncPushDeliveryEntity::getErrorMessage, truncate(reason, ERROR_MAX));
            if (OutboundRetryPolicy.exhausted(attempts, properties.getMaxAttempts())) {
                update.set(SyncPushDeliveryEntity::getStatus, STATUS_DEAD)
                        .set(SyncPushDeliveryEntity::getNextRetryAt, null);
                log.warn("出站推送投递 {} 已用尽 {} 次尝试，转人工处理：{}", delivery.getId(), attempts, reason);
            } else {
                update.set(SyncPushDeliveryEntity::getStatus, STATUS_FAILED)
                        .set(SyncPushDeliveryEntity::getNextRetryAt, now.plusSeconds(backoffSeconds(attempts)));
            }
        }
        deliveryMapper.update(null, update);
    }

    private void skip(SyncPushDeliveryEntity delivery, String message) {
        deliveryMapper.update(null, new LambdaUpdateWrapper<SyncPushDeliveryEntity>()
                .eq(SyncPushDeliveryEntity::getId, delivery.getId())
                .eq(SyncPushDeliveryEntity::getTenantId, delivery.getTenantId())
                .set(SyncPushDeliveryEntity::getStatus, STATUS_SKIPPED)
                .set(SyncPushDeliveryEntity::getNextRetryAt, null)
                .set(SyncPushDeliveryEntity::getLockedUntil, null)
                .set(SyncPushDeliveryEntity::getErrorMessage, message));
        log.info("出站推送投递 {} 跳过：{}", delivery.getId(), message);
    }

    /** 第 n 次失败后等 {@code backoff * 2^(n-1)} 秒，1 小时封顶。口径与另两条出站链路共用。 */
    int backoffSeconds(int attempts) {
        return OutboundRetryPolicy.backoffSeconds(attempts, properties.getBackoffSeconds());
    }

    // ============================== 内部工具 ==============================

    /**
     * 按 {@code tenant_id + id} 双条件查身份源：跨租户的投递行连源都读不到，直接走跳过，
     * 不需要再补一次租户断言。{@code IdSourceEntity} 带 {@code @TableLogic}，
     * 逻辑删除的行同样查不到。
     */
    private IdSourceEntity findSource(Long tenantId, Long sourceId) {
        if (tenantId == null || sourceId == null) {
            return null;
        }
        return idSourceMapper.selectOne(new LambdaQueryWrapper<IdSourceEntity>()
                .eq(IdSourceEntity::getTenantId, tenantId)
                .eq(IdSourceEntity::getId, sourceId)
                .last("LIMIT 1"));
    }

    private static String orDefault(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value;
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}
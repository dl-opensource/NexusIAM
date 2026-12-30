package com.nexusiam.sync.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.dto.SyncStartRequest;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.mapper.IdSourceMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * REALTIME 身份源的入站回调受理：验签通过后踢一次增量拉取。
 *
 * <p>这是「REALTIME」这个档位在服务端的落点。在此之前 {@code webhook_secret} 只被加密落库、
 * 再读出来算一个「是否已设置」的布尔位，源侧系统投过来的变更事件没有任何接收方——
 * 管理员配了实时同步与验签密钥，界面上一切正常，实际什么都不会发生。本服务不新增同步逻辑：
 * 拉取仍然走 {@link SyncJobService#start}，并发互斥、失联任务收敛、审计与异步执行都由它和引擎负责。</p>
 *
 * <h2>为什么回调只触发增量拉取，而不是把事件体直接写进 IAM</h2>
 * <p>请求体是源系统自己的事件形状（钉钉/飞书/AD 各不相同），本服务<b>一个字节都不解析</b>：
 * 它只把事件当成「这个源变了，去拉一次」的信号。真正的取数、字段映射、匹配键解析与冲突策略
 * 全部由连接器与引擎按身份源配置执行，因此回调路径与手动/定时路径写出来的数据完全一致，
 * 不存在第二套需要同步维护的落地逻辑。这也意味着验签只需要原始字节，不需要理解 body。</p>
 *
 * <h2>拒绝语义</h2>
 * <p>源不存在、源已停用、源不是 REALTIME、源所属租户已停用或已到期、没配密钥、验签不过、
 * 时间戳超窗、nonce 重放，对外<b>全部</b>是同一个 {@link Outcome#REJECTED}，由控制器映射成同一个响应：
 * 这个端点匿名可达，任何按原因分叉的响应都会变成枚举 sourceId 的 oracle。
 * 原因只进日志（sourceId + 枚举名），密钥、签名值与请求体一律不落日志。</p>
 *
 * <p>{@link Outcome#FAILED} 单列一档：验签已经通过、但拉取没能提交（连接器不支持、配置非法等）。
 * 那是服务端自己的问题，回 401 会让源系统以为是密钥配错了而不去告警，回 200 会错误地报告同步已发生。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SyncCallbackService {

    /**
     * 回调触发时写进 {@code nxi_sync_job.triggered_by} 的署名。
     *
     * <p>没有登录主体可写，与 {@code SyncScheduler.SCHEDULER_OPERATOR} 同一套路：
     * 留一个可识别的系统操作者，而不是空值或某个管理员的名字。</p>
     */
    public static final String CALLBACK_OPERATOR = "sync-callback";

    private final IdSourceMapper idSourceMapper;
    private final SourceConfigSecrets secrets;
    private final SyncCallbackVerifier verifier;
    private final SyncJobService syncJobService;
    private final TenantResolver tenantResolver;

    /** 受理结论。控制器只按这三档映射响应，不按拒绝原因分叉。 */
    public enum Outcome {
        /** 已提交增量拉取，或上一轮仍在跑（同样算受理）。 */
        ACCEPTED,
        /** 不可信或不可受理的调用，对外一律同一个 generic 拒绝。 */
        REJECTED,
        /** 验签通过但拉取提交失败，属于服务端故障。 */
        FAILED
    }

    /**
     * 受理一次入站回调。
     *
     * @param sourceId  路径上的身份源 ID
     * @param timestamp {@link SyncCallbackVerifier#HEADER_TIMESTAMP} 头的原始值
     * @param delivery  {@link SyncCallbackVerifier#HEADER_DELIVERY} 头的原始值
     * @param signature {@link SyncCallbackVerifier#HEADER_SIGNATURE} 头的原始值
     * @param rawBody   请求体原始字节，验签用的就是它，不做任何反序列化
     */
    public Outcome receive(Long sourceId, String timestamp, String delivery, String signature, byte[] rawBody) {
        IdSourceEntity source = findSource(sourceId);
        if (source == null) {
            return reject(sourceId, "UNKNOWN_SOURCE");
        }
        // 状态与模式都要求显式命中，不做「null 当 ACTIVE」的回落：匿名入口上任何缺省值都是放行方向
        if (!SyncConstants.SOURCE_ACTIVE.equalsIgnoreCase(source.getStatus())) {
            return reject(sourceId, "SOURCE_NOT_ACTIVE");
        }
        if (!SyncConstants.MODE_REALTIME.equalsIgnoreCase(source.getSyncMode())) {
            return reject(sourceId, "NOT_REALTIME");
        }
        if (!requireActiveSourceTenant(source)) {
            return reject(sourceId, "TENANT_UNAVAILABLE");
        }
        SyncCallbackVerifier.Verdict verdict = verifier.verify(sourceId, decryptSecret(source),
                timestamp, delivery, signature, rawBody);
        if (verdict != SyncCallbackVerifier.Verdict.ACCEPTED) {
            return reject(sourceId, verdict.name());
        }
        // 请求线程上的租户是 TenantResolveFilter 按域名/默认租户解析的，与源行归属无关。
        // 不显式切过去，任务行、审计与同步写入会落到另一个租户名下；而 effectiveTenantId()
        // 在没有上下文时直接抛，所以这一步不能省成「读一下当前租户」
        return TenantContext.runAs(source.getTenantId(), true, true, () -> trigger(source));
    }

    // ============================== 内部 ==============================

    /**
     * 按 id <b>跨租户</b>取源行。
     *
     * <p>回调请求上没有会话也没有租户信号，能证明调用方身份的是它持有该源的验签密钥，
     * 而不是请求头里的租户。因此这里刻意不带 {@code tenant_id} 条件，查法与
     * {@code AppService.findByClientId} 对全局唯一键的处理一致（{@code orderByDesc(id)} + {@code LIMIT 1}，
     * 真出现多行时取最新那一行）。租户隔离在下一步补齐：拿到源行后立刻
     * {@code runAs(source.getTenantId())}，此后所有读写都落在它自己的租户里。</p>
     */
    private IdSourceEntity findSource(Long sourceId) {
        if (sourceId == null) {
            return null;
        }
        return idSourceMapper.selectOne(new LambdaQueryWrapper<IdSourceEntity>()
                .eq(IdSourceEntity::getId, sourceId)
                .orderByDesc(IdSourceEntity::getId)
                .last("LIMIT 1"));
    }

    /**
     * 源所属租户是否仍然可用。
     *
     * <p><b>为什么这道闸必须在这里。</b>回调请求用的是平台域名、不带租户信号，
     * {@code TenantResolveFilter} 解出来的是<b>默认租户</b>而不是源的归属租户，
     * 因此它在 {@code isCredentialScopedPath} 上对这条链弃权（否则默认租户一到期，
     * 全平台所有租户的回调一起 403）。判定对象既然错不了，就必须落在反查出租户之后 ——
     * 也就是这里。与 {@code OpenApiTokenService.requireActiveTenantCode}、
     * {@code ScimGuard.requireTenantId} 同一条设计，判据共用 {@code TenantInfo.isActive()}。</p>
     *
     * <p><b>fail-closed。</b>租户行查不到（被软删、id 脏了）同样按不可用处理：
     * 匿名入口上「查不到就当可用」是放行方向的缺省值，而一个已经删掉的租户不该继续往库里写人。
     * 平台租户（{@code id = 0}）没有 {@code nxi_tenant} 行，但身份源也不允许挂在平台租户下，
     * 真出现这种数据一律拒绝，不给它开例外。</p>
     */
    private boolean requireActiveSourceTenant(IdSourceEntity source) {
        return tenantResolver.resolveById(source.getTenantId())
                .map(TenantResolver.TenantInfo::isActive)
                .orElse(false);
    }

    /** 解不开密文（列被截断、keyId 已不存在）等同于「没有可用密钥」，交给验签器 fail-closed。 */
    private String decryptSecret(IdSourceEntity source) {
        try {
            return secrets.decryptWebhookSecret(source.getWebhookSecret());
        } catch (BizException e) {
            log.warn("[sync] 回调验签密钥解密失败 sourceId={} errorCode={}", source.getId(), e.getErrorCode().name());
            return null;
        }
    }

    private Outcome trigger(IdSourceEntity source) {
        SyncStartRequest request = new SyncStartRequest();
        request.setSourceId(source.getId());
        // 回调触发的拉取永远是增量：REALTIME 不是可执行的拉取模式，引擎会把它当 INCREMENTAL 处理，
        // 这里显式写清楚，与手动触发那条降级分支同一个口径。方向留空，按身份源自己的配置展开
        request.setMode(SyncConstants.MODE_INCREMENTAL);
        try {
            Long jobId = syncJobService.start(source.getTenantId(), request, CALLBACK_OPERATOR,
                    SyncConstants.TRIGGER_WEBHOOK);
            log.info("[sync] 回调已触发增量拉取 sourceId={} jobId={}", source.getId(), jobId);
            return Outcome.ACCEPTED;
        } catch (BizException e) {
            if (e.getErrorCode() == ErrorCode.CONFLICT) {
                // 一阵回调风暴里「上一轮还没跑完」是常态而不是故障，与 SyncScheduler.recordFireFailure 同口径。
                // 回 5xx 会让源系统按失败重试，把风暴放大成重试风暴；这里既不重试也不排队，直接算受理
                log.info("[sync] 回调受理时该源已有同步在跑，按已受理处理 sourceId={}", source.getId());
                return Outcome.ACCEPTED;
            }
            log.warn("[sync] 回调触发同步被拒 sourceId={} errorCode={}", source.getId(), e.getErrorCode().name());
            return Outcome.FAILED;
        } catch (RuntimeException e) {
            // 只记异常类型：连接器的异常消息里可能带上连接配置片段，而这个端点的日志不该出现任何凭据
            log.warn("[sync] 回调触发同步异常 sourceId={} err={}", source.getId(), e.getClass().getSimpleName());
            return Outcome.FAILED;
        }
    }

    private Outcome reject(Long sourceId, String reason) {
        log.info("[sync] 回调拒绝 sourceId={} reason={}", sourceId, reason);
        return Outcome.REJECTED;
    }
}

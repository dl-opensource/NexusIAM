package com.nexusiam.sync.controller;

import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import com.nexusiam.sync.service.SyncCallbackService;
import com.nexusiam.sync.service.SyncCallbackVerifier;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * REALTIME 身份源的入站回调接收端：{@code POST /api/v1/sync/callback/{sourceId}}。
 *
 * <p>调用方是源侧目录系统（AD / 钉钉 / 飞书 / 企业微信 / 自建 HR），不是浏览器，因此本端点
 * <b>匿名可达</b>：{@code SecurityConfig.PUBLIC_PATHS} 放行、{@code ApiAccessRules} 第一节登记成
 * {@code any(POST, ...)}、CSRF 豁免（机器调用拿不到 CSRF Cookie 的一次完整往返）。
 * 身份由 HMAC 签名证明，不需要任何 IAM 权限点，也不该有——源系统不可能持有 IAM 的角色。</p>
 *
 * <h2>签名约定</h2>
 * <p>三个必填头 {@value SyncCallbackVerifier#HEADER_TIMESTAMP}（Unix 毫秒）、
 * {@value SyncCallbackVerifier#HEADER_DELIVERY}（本次投递唯一 ID，兼作 nonce）、
 * {@value SyncCallbackVerifier#HEADER_SIGNATURE}（{@code sha256=<64 位小写 hex>}）；
 * 基串 {@code delivery + "." + timestamp + "." + 请求体原始字节}，密钥是身份源上配的「回调验签密钥」。
 * 完整判定（±5 分钟时间戳窗口、Redis SETNX 去重、fail-closed）见 {@link SyncCallbackVerifier}。</p>
 *
 * <h2>状态码契约</h2>
 * <ul>
 *   <li>{@code 200}：已受理。增量拉取在 {@code syncExecutor} 上异步跑；该源已有同步在跑时同样回 200，
 *       源系统不需要（也不应该）为此重试。</li>
 *   <li>{@code 401}：拒绝。源不存在 / 已停用 / 不是 REALTIME / 源所属租户已停用或已到期 /
 *       未配密钥 / 验签不过 / 时间戳超窗 / nonce 重放，<b>全部</b>回同一个固定文案，
 *       端点因此不是枚举 sourceId 的 oracle。</li>
 *   <li>{@code 500}：验签已通过但拉取提交失败，属于服务端故障，源系统应当告警而不是改密钥。</li>
 * </ul>
 *
 * <p>刻意用 {@link ResponseEntity} 显式给状态码，而不是抛 {@code BizException} 让全局处理器回
 * {@code 200 + 业务码}：外部投递方普遍只看 HTTP 状态，200 会被当成投递成功而不再重试，
 * 一次验签失败就此静默丢掉。先例是 {@code ForwardAuthController} 的网关状态码契约。</p>
 *
 * <p>请求体以 {@code byte[]} 接收，<b>不绑定任何 DTO</b>：验签必须覆盖到达的原始字节，
 * 反序列化再序列化会改键序、空白与数字形态，签名从此永远对不上。本端点也不解析 body 内容。</p>
 */
@Slf4j
@Tag(name = "身份源回调", description = "REALTIME 身份源的源侧入站回调接收端，匿名可达、由 HMAC-SHA256 签名认证")
@RestController
@RequestMapping("/api/v1/sync/callback")
@RequiredArgsConstructor
public class SyncCallbackController {

    /** 拒绝响应的固定文案。绝不拼进 sourceId、拒绝原因或任何请求派生内容。 */
    static final String REJECTED_MESSAGE = "回调验签失败";
    /** 服务端故障的固定文案，同样不带任何内部细节。 */
    static final String FAILED_MESSAGE = "回调处理失败";

    private final SyncCallbackService callbackService;

    @Operation(summary = "源侧变更回调：验签通过后触发一次增量拉取。"
            + "必填头 X-NexusIAM-Timestamp（Unix 毫秒）/ X-NexusIAM-Delivery（唯一投递 ID）/ "
            + "X-NexusIAM-Signature（sha256=<hex>），签名基串 delivery.timestamp.请求体原始字节；"
            + "200 已受理（含该源正在同步中），401 拒绝，500 服务端故障")
    @PostMapping("/{sourceId}")
    public ResponseEntity<R<Void>> receive(
            @PathVariable String sourceId,
            @RequestHeader(value = SyncCallbackVerifier.HEADER_TIMESTAMP, required = false) String timestamp,
            @RequestHeader(value = SyncCallbackVerifier.HEADER_DELIVERY, required = false) String delivery,
            @RequestHeader(value = SyncCallbackVerifier.HEADER_SIGNATURE, required = false) String signature,
            @RequestBody(required = false) byte[] rawBody) {
        SyncCallbackService.Outcome outcome;
        try {
            outcome = callbackService.receive(parseId(sourceId), timestamp, delivery, signature, rawBody);
        } catch (RuntimeException e) {
            // 匿名端点上不往外抛：全局处理器对未知异常记 ERROR + 整段堆栈，
            // 任何人拿一个畸形请求就能刷满日志。这里只记异常类型，响应仍是固定文案
            log.warn("[sync] 回调受理异常 sourceId={} err={}", sourceId, e.getClass().getSimpleName());
            return failed();
        }
        return switch (outcome) {
            case ACCEPTED -> ResponseEntity.ok(R.<Void>ok());
            case REJECTED -> rejected();
            case FAILED -> failed();
        };
    }

    private static ResponseEntity<R<Void>> rejected() {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(R.<Void>fail(ErrorCode.UNAUTHENTICATED, REJECTED_MESSAGE));
    }

    private static ResponseEntity<R<Void>> failed() {
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(R.<Void>fail(ErrorCode.INTERNAL_ERROR, FAILED_MESSAGE));
    }

    /**
     * 路径上的 ID 自行解析，而不是绑定成 {@code @PathVariable Long}。
     *
     * <p>绑定成 Long 时非数字路径段在进方法之前就抛 {@code MethodArgumentTypeMismatchException}，
     * 全局处理器回的是 {@code BAD_REQUEST} 且带上解析失败的原始值；而一个不存在的数字 ID 回 401。
     * 两种响应不一样，这个匿名端点就成了「哪些 ID 存在」的探针。自行解析让非数字与不存在
     * 走同一个 generic 拒绝，同时拒绝超长数字串。</p>
     */
    private static Long parseId(String raw) {
        String value = raw == null ? "" : raw.trim();
        // Long.MAX_VALUE 是 19 位，再长必然溢出，不必交给 parseLong 去抛
        if (value.isEmpty() || value.length() > 19) {
            return null;
        }
        try {
            return Long.parseLong(value);
        } catch (NumberFormatException e) {
            return null;
        }
    }
}

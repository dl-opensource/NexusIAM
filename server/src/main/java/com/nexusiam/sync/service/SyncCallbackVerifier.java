package com.nexusiam.sync.service;

import com.nexusiam.common.util.CodecUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Duration;

/**
 * 身份源 REALTIME 入站回调的验签与重放防护。
 *
 * <h2>签名约定（接入方按这一段实现发送端即可）</h2>
 * <p>沿用本仓出站 webhook 那一套（{@code WebhookSigner} / {@code WebhookDispatcher}）：
 * HMAC-SHA256、头部值形如 {@code sha256=<小写 hex>}、
 * 基串用 {@code .} 连接三段。三个请求头全部必填：</p>
 * <ul>
 *   <li>{@value #HEADER_TIMESTAMP}：发送时刻的 Unix <b>毫秒</b>时间戳字符串（{@code Instant.now().toEpochMilli()}），
 *       与出站投递同一个单位；</li>
 *   <li>{@value #HEADER_DELIVERY}：本次投递的唯一 ID，同时充当防重放的 nonce；</li>
 *   <li>{@value #HEADER_SIGNATURE}：{@code sha256=} + 64 位小写十六进制。</li>
 * </ul>
 * <p>基串 = {@code delivery + "." + timestamp + "." + rawBody}，其中 {@code rawBody} 是
 * <b>HTTP 请求体的原始字节</b>。第一段取出站约定里 {@code eventId} 的位置，但入站取的是
 * {@value #HEADER_DELIVERY} 头而不是请求体里的 {@code eventId} 字段：入站体是源系统自己的事件形状，
 * 不能要求它带某个字段名。头部值原样参与签名，不做 trim、不做大小写归一。</p>
 *
 * <h2>三条判定</h2>
 * <ol>
 *   <li><b>签原始字节。</b>刻意不复用 {@code WebhookSigner.sign(String body)}：那条路要把字节先解码成
 *       String 再编码回字节，非法 UTF-8 序列会被替换成 U+FFFD，于是两份不同的请求体能算出同一个签名。
 *       这里 {@code Mac.update} 直接接收 {@code byte[]}，签的就是到达的那些字节。</li>
 *   <li><b>fail-closed。</b>没配密钥、源不可用、头部缺失/畸形、时间戳超窗、验签不过、Redis 不可用，
 *       一律拒绝。绝不出现「没密钥就放行」这种回落——那等于把匿名端点变成任何人都能触发同步的入口。</li>
 *   <li><b>先验签再认领 nonce。</b>顺序反了的话，攻击者可以拿一个猜测的 delivery ID 先把标记占住，
 *       让源系统随后那次合法投递被判成重放（拒绝服务）。nonce 标记按 sourceId 分键：
 *       两个不同的源用同一个 delivery ID 是常态，全局键会让第二个源的合法投递被第一个源的标记拒绝。</li>
 * </ol>
 *
 * <p>本类不查库、不读请求体内容、不写审计：它只判定本次调用是否可信。
 * 拒绝原因以枚举返回给调用方写日志，<b>密钥、签名值、请求体一律不进日志</b>。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SyncCallbackVerifier {

    /** 发送时刻的 Unix 毫秒时间戳字符串。 */
    public static final String HEADER_TIMESTAMP = "X-NexusIAM-Timestamp";
    /** 本次投递的唯一 ID，同时是防重放 nonce。 */
    public static final String HEADER_DELIVERY = "X-NexusIAM-Delivery";
    /** 形如 {@code sha256=<64 位小写 hex>}。 */
    public static final String HEADER_SIGNATURE = "X-NexusIAM-Signature";

    /**
     * 时间戳允许的偏差窗口（±5 分钟）。
     *
     * <p>窗口存在的意义是把「截获后重放」的可用时间压到几分钟；同时它必须容得下源系统与本机之间的
     * 真实时钟差，否则一次 NTP 漂移就让所有回调静默失败。取 5 分钟与业界 webhook 的常见口径一致。</p>
     */
    public static final Duration TIMESTAMP_SKEW = Duration.ofMinutes(5);

    /**
     * nonce 标记的存活时间。
     *
     * <p>必须覆盖<b>整个</b>可重放窗口而不是单侧窗口：一个时间戳落在窗口下沿的请求，
     * 在 {@code 2 × skew} 之内都还能通过时间戳校验。标记比这个窗口短，重放就会在标记过期后重新生效。
     * 再加 5 分钟余量覆盖时钟漂移与 Redis 主从切换。</p>
     */
    static final Duration NONCE_TTL = TIMESTAMP_SKEW.multipliedBy(2).plusMinutes(5);

    /** 签名头部的前缀，与出站 {@code WebhookSigner.sign} 产出的形态逐字一致。 */
    private static final String SIGNATURE_PREFIX = "sha256=";
    /** HMAC-SHA256 的十六进制长度。长度不符直接判畸形，不去解析。 */
    private static final int SIGNATURE_HEX_LENGTH = 64;
    /** 基串分隔符，与 {@code WebhookSigner.signingPayload} 一致。 */
    private static final byte SEPARATOR = '.';
    private static final byte[] EMPTY_BODY = new byte[0];

    /**
     * delivery ID 的长度上限。
     *
     * <p>它会拼进 Redis 键，不设上限等于让调用方决定键长；一个 1MB 的头部值即可耗尽键空间。
     * 真实的投递 ID 是 UUID 或递增序号，128 已经远超任何实现。</p>
     */
    private static final int MAX_DELIVERY_LENGTH = 128;
    /** 毫秒时间戳的位数上限：16 位够到公元 5138 年，再长一律是畸形输入。 */
    private static final int MAX_TIMESTAMP_LENGTH = 16;

    private static final String NONCE_KEY_PREFIX = "nxi:sync:callback:nonce:";

    /**
     * Redis 只按类型注入 {@link StringRedisTemplate}：集成测试会换成内存实现，
     * 而 Redis pub/sub 在本仓是架构级禁止项，这里也只用 SETNX + TTL。
     */
    private final StringRedisTemplate redis;

    /** 验签结论。除 {@link #ACCEPTED} 外全部按拒绝处理，对外响应完全一致。 */
    public enum Verdict {
        /** 验签通过且 nonce 首次认领。 */
        ACCEPTED,
        /** 源上没有配置验签密钥（含密钥解不开）。 */
        NO_SECRET,
        /** 三个必填头缺失、为空或超长。 */
        MISSING_HEADER,
        /** 时间戳不是毫秒数字，或超出 {@link #TIMESTAMP_SKEW}。 */
        BAD_TIMESTAMP,
        /** 签名头畸形，或与按原始字节算出的 HMAC 不一致。 */
        BAD_SIGNATURE,
        /** 同一个 delivery ID 在 TTL 内已经来过。 */
        REPLAY,
        /** Redis 不可用，无法判定是否重放。 */
        NONCE_STORE_UNAVAILABLE
    }

    /**
     * 校验一次入站回调。
     *
     * @param sourceId  身份源 ID，只用于给 nonce 分键与写日志
     * @param secret    已解密的验签密钥明文；{@code null}/空白即 fail-closed
     * @param timestamp {@value #HEADER_TIMESTAMP} 头的原始值
     * @param delivery  {@value #HEADER_DELIVERY} 头的原始值
     * @param signature {@value #HEADER_SIGNATURE} 头的原始值
     * @param rawBody   请求体原始字节，{@code null} 按空体处理
     */
    public Verdict verify(Long sourceId, String secret, String timestamp, String delivery,
                          String signature, byte[] rawBody) {
        if (secret == null || secret.isBlank()) {
            return Verdict.NO_SECRET;
        }
        if (isBlank(timestamp) || isBlank(delivery) || isBlank(signature)
                || delivery.length() > MAX_DELIVERY_LENGTH || timestamp.length() > MAX_TIMESTAMP_LENGTH) {
            return Verdict.MISSING_HEADER;
        }
        byte[] presented = decodeSignature(signature);
        if (presented == null) {
            return Verdict.BAD_SIGNATURE;
        }
        Long epochMillis = parseTimestamp(timestamp);
        if (epochMillis == null) {
            return Verdict.BAD_TIMESTAMP;
        }
        long now = System.currentTimeMillis();
        long skew = TIMESTAMP_SKEW.toMillis();
        if (epochMillis < now - skew || epochMillis > now + skew) {
            return Verdict.BAD_TIMESTAMP;
        }
        // 常量时间比较：逐字节短路的 equals 会把「前几位对了几位」泄露给计时攻击者
        if (!MessageDigest.isEqual(hmac(secret, delivery, timestamp, rawBody), presented)) {
            return Verdict.BAD_SIGNATURE;
        }
        return claimNonce(sourceId, delivery);
    }

    /** 签名头必须是 {@code sha256=} + 64 位 hex；任何畸形都返回 null，不抛异常给匿名调用方。 */
    private static byte[] decodeSignature(String signature) {
        if (!signature.startsWith(SIGNATURE_PREFIX)) {
            return null;
        }
        String hex = signature.substring(SIGNATURE_PREFIX.length());
        if (hex.length() != SIGNATURE_HEX_LENGTH) {
            return null;
        }
        try {
            return CodecUtils.fromHex(hex);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static Long parseTimestamp(String timestamp) {
        try {
            return Long.parseLong(timestamp);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** 基串三段按字节喂进 MAC，请求体不解码成字符串，见类注释第一条。 */
    private static byte[] hmac(String secret, String delivery, String timestamp, byte[] rawBody) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            mac.update(delivery.getBytes(StandardCharsets.UTF_8));
            mac.update(SEPARATOR);
            mac.update(timestamp.getBytes(StandardCharsets.UTF_8));
            mac.update(SEPARATOR);
            mac.update(rawBody == null ? EMPTY_BODY : rawBody);
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            // HmacSHA256 是 JDK 必备算法，走到这里说明运行环境被裁剪过，不是调用方的输入问题
            throw new IllegalStateException("HMAC-SHA256 计算失败", e);
        }
    }

    /**
     * 认领 nonce。SETNX + TTL 的写法与 {@code PasswordExpiryWarnTask.markOnce} 一致。
     *
     * <p>写入失败按拒绝处理：Redis 不可用时无法区分「首次投递」与「重放」，
     * 放行会在故障期间静默移除防重放这一层。</p>
     */
    private Verdict claimNonce(Long sourceId, String delivery) {
        String key = NONCE_KEY_PREFIX + sourceId + ":" + delivery;
        try {
            return Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(key, "1", NONCE_TTL))
                    ? Verdict.ACCEPTED
                    : Verdict.REPLAY;
        } catch (RuntimeException e) {
            // 只记异常类型：Redis 客户端的异常消息里可能带上键名乃至命令参数，
            // 而这个匿名端点的日志不该出现任何请求派生内容
            log.warn("[sync] 回调重放标记写入失败，本次按拒绝处理 sourceId={} err={}",
                    sourceId, e.getClass().getSimpleName());
            return Verdict.NONCE_STORE_UNAVAILABLE;
        }
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}

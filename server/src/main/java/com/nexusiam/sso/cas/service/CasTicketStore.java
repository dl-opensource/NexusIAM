package com.nexusiam.sso.cas.service;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sso.cas.support.CasTicketPayload;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.HashOperations;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.stereotype.Service;

import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * CAS 票据存储。所有票据状态只存 Redis：
 * <ul>
 *   <li>TGT —— 票据授予票，与 HTTP 会话一对一绑定，TTL 默认 8 小时</li>
 *   <li>ST —— 服务票据，严格一次性、TTL 30 秒、绑定 (service 原文, 租户, 用户)</li>
 *   <li>PGT / PGTIOU / PT —— 代理认证三件套</li>
 * </ul>
 *
 * <p>一次性消费使用 Lua 脚本 {@code GET + DEL} 原子执行。不用「先 get 再 delete」，
 * 因为并发下同一张 ST 会被两个请求同时读到，票据重放就成立了；也不用 GETDEL 命令，
 * 因为那要求 Redis &gt;= 6.2，而 Lua 方案在任意版本上都保持原子性。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CasTicketStore {

    private static final String NS = "nexusiam:cas:";
    private static final String K_TGT = NS + "tgt:";
    private static final String K_ST = NS + "st:";
    private static final String K_PGT = NS + "pgt:";
    private static final String K_PT = NS + "pt:";
    private static final String K_SESSION_TGT = NS + "session-tgt:";
    private static final String K_TGT_SERVICES = NS + "tgt-services:";
    private static final String K_RENEW = NS + "renew:";

    /** GET + DEL 原子消费，返回值即票据载荷；不存在或已被消费返回 nil */
    private static final RedisScript<String> CONSUME = new DefaultRedisScript<>(
            "local v = redis.call('GET', KEYS[1]) "
                    + "if v then redis.call('DEL', KEYS[1]) end "
                    + "return v", String.class);

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final StringRedisTemplate redisTemplate;

    /** 集群内实例标识，作为票据后缀便于定位签发节点 */
    @Value("${nexusiam.instance-id:nexusiam-1}")
    private String instanceId = "nexusiam-1";

    @Value("${nexusiam.cas.tgt-ttl-hours:8}")
    private long tgtTtlHours = 8L;

    @Value("${nexusiam.cas.st-ttl-seconds:30}")
    private long stTtlSeconds = 30L;

    @Value("${nexusiam.cas.pgt-ttl-hours:8}")
    private long pgtTtlHours = 8L;

    @Value("${nexusiam.cas.renew-nonce-ttl-seconds:600}")
    private long renewNonceTtlSeconds = 600L;

    // ============================== 票据字符串 ==============================

    /** 128 bit 全随机数，SecureRandom 生成；不可预测，非自增、非时间戳。 */
    private String randomUuid() {
        byte[] bytes = new byte[16];
        SECURE_RANDOM.nextBytes(bytes);
        ByteBuffer buffer = ByteBuffer.wrap(bytes);
        return new UUID(buffer.getLong(), buffer.getLong()).toString();
    }

    private String suffix() {
        String raw = instanceId == null ? "nexusiam" : instanceId.trim();
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (Character.isLetterOrDigit(c) || c == '-' || c == '_') {
                sb.append(c);
            } else {
                sb.append('-');
            }
        }
        String cleaned = sb.length() == 0 ? "nexusiam" : sb.toString();
        return cleaned.length() > 64 ? cleaned.substring(0, 64) : cleaned;
    }

    public String newTicket(String prefix) {
        return prefix + "-" + randomUuid() + "-" + suffix();
    }

    public String newTgt() {
        return newTicket("TGT");
    }

    public String newSt() {
        return newTicket("ST");
    }

    public String newPgt() {
        return newTicket("PGT");
    }

    public String newPgtIou() {
        return newTicket("PGTIOU");
    }

    public String newPt() {
        return newTicket("PT");
    }

    // ============================== TGT ==============================

    public Duration tgtTtl() {
        return Duration.ofHours(Math.max(1L, tgtTtlHours));
    }

    public Duration pgtTtl() {
        return Duration.ofHours(Math.max(1L, pgtTtlHours));
    }

    public Duration stTtl() {
        return Duration.ofSeconds(Math.max(5L, stTtlSeconds));
    }

    /** 写入 TGT 并与 HTTP 会话双向绑定。 */
    public void saveTgt(CasTicketPayload payload, String sessionId) {
        Duration ttl = tgtTtl();
        payload.setType(CasTicketPayload.TYPE_TGT);
        payload.setIssuedAt(System.currentTimeMillis());
        redisTemplate.opsForValue().set(K_TGT + payload.getTicket(), JsonUtils.toJson(payload), ttl);
        if (sessionId != null && !sessionId.isBlank()) {
            redisTemplate.opsForValue().set(K_SESSION_TGT + sessionId, payload.getTicket(), ttl);
        }
    }

    public CasTicketPayload findTgt(String tgt) {
        return read(K_TGT + tgt);
    }

    public String tgtOfSession(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return null;
        }
        return redisTemplate.opsForValue().get(K_SESSION_TGT + sessionId);
    }

    /** 记录本 TGT 为哪个服务签发过 ST，供单点登出回溯通知目标。HSET 天然原子，无需读改写。 */
    public void rememberService(String tgt, Long serviceRecordId, String serviceUrl) {
        if (tgt == null || serviceRecordId == null || serviceUrl == null) {
            return;
        }
        HashOperations<String, String, String> hash = redisTemplate.opsForHash();
        hash.put(K_TGT_SERVICES + tgt, String.valueOf(serviceRecordId), serviceUrl);
        redisTemplate.expire(K_TGT_SERVICES + tgt, tgtTtl());
    }

    public Map<String, String> visitedServices(String tgt) {
        if (tgt == null) {
            return Collections.emptyMap();
        }
        HashOperations<String, String, String> hash = redisTemplate.opsForHash();
        Map<String, String> entries = hash.entries(K_TGT_SERVICES + tgt);
        return entries == null ? Collections.emptyMap() : new LinkedHashMap<>(entries);
    }

    public void destroyTgt(String tgt, String sessionId) {
        if (tgt != null && !tgt.isBlank()) {
            redisTemplate.delete(List.of(K_TGT + tgt, K_TGT_SERVICES + tgt));
        }
        if (sessionId != null && !sessionId.isBlank()) {
            redisTemplate.delete(K_SESSION_TGT + sessionId);
        }
    }

    // ============================== ST / PT / PGT ==============================

    public void saveSt(CasTicketPayload payload) {
        payload.setType(CasTicketPayload.TYPE_ST);
        payload.setIssuedAt(System.currentTimeMillis());
        redisTemplate.opsForValue().set(K_ST + payload.getTicket(), JsonUtils.toJson(payload), stTtl());
    }

    /** 原子消费服务票据：票据只能被用掉一次。 */
    public CasTicketPayload consumeSt(String ticket) {
        return consume(K_ST + ticket, CasTicketPayload.TYPE_ST);
    }

    public void savePt(CasTicketPayload payload) {
        payload.setType(CasTicketPayload.TYPE_PT);
        payload.setIssuedAt(System.currentTimeMillis());
        redisTemplate.opsForValue().set(K_PT + payload.getTicket(), JsonUtils.toJson(payload), stTtl());
    }

    public CasTicketPayload consumePt(String ticket) {
        return consume(K_PT + ticket, CasTicketPayload.TYPE_PT);
    }

    public void savePgt(CasTicketPayload payload) {
        payload.setType(CasTicketPayload.TYPE_PGT);
        payload.setIssuedAt(System.currentTimeMillis());
        redisTemplate.opsForValue().set(K_PGT + payload.getTicket(), JsonUtils.toJson(payload), pgtTtl());
    }

    public CasTicketPayload findPgt(String pgt) {
        return read(K_PGT + pgt);
    }

    public void destroyPgt(String pgt) {
        if (pgt != null && !pgt.isBlank()) {
            redisTemplate.delete(K_PGT + pgt);
        }
    }

    // ============================== renew 一次性令牌 ==============================

    /**
     * renew=true 会销毁现有会话并要求重新认证。为避免「重新登录后回到同一个
     * renew=true 的 URL 又被销毁」的死循环，强制重认证时下发一枚一次性令牌：
     * 携带有效令牌回到 /cas/login 即视为本次 renew 要求已被满足。
     */
    public String issueRenewNonce() {
        String nonce = randomUuid();
        redisTemplate.opsForValue().set(K_RENEW + nonce, "1",
                Duration.ofSeconds(Math.max(60L, renewNonceTtlSeconds)));
        return nonce;
    }

    public boolean consumeRenewNonce(String nonce) {
        if (nonce == null || nonce.isBlank() || nonce.length() > 64) {
            return false;
        }
        String value = redisTemplate.execute(CONSUME, List.of(K_RENEW + nonce));
        return value != null;
    }

    // ============================== 内部 ==============================

    private CasTicketPayload consume(String key, String expectedType) {
        String json = redisTemplate.execute(CONSUME, List.of(key));
        if (json == null || json.isBlank()) {
            return null;
        }
        CasTicketPayload payload = JsonUtils.parse(json, CasTicketPayload.class);
        if (payload == null || !expectedType.equals(payload.getType())) {
            log.warn("CAS 票据载荷类型不符: key={}, type={}", key,
                    payload == null ? "null" : payload.getType());
            return null;
        }
        return payload;
    }

    private CasTicketPayload read(String key) {
        String json = redisTemplate.opsForValue().get(key);
        if (json == null || json.isBlank()) {
            return null;
        }
        return JsonUtils.parse(json, CasTicketPayload.class);
    }
}

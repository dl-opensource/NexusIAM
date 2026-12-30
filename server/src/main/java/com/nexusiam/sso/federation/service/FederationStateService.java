package com.nexusiam.sso.federation.service;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 联邦登录的 state / nonce / linkToken 保管。
 *
 * <p>三条安全约束，缺一条就是真实漏洞：</p>
 * <ol>
 *   <li><b>state 必须校验</b>，否则就是 CSRF 登录：攻击者让受害者登进攻击者的账号，
 *       再诱导其在「自己的」账号里录入敏感信息或绑定支付方式；</li>
 *   <li><b>state 一次性消费</b>，用 Redis 的原子 {@code GETDEL}。
 *       先 GET 再 DEL 之间存在窗口，同一个 state 可以被并发消费两次；</li>
 *   <li><b>state 绑定发起方</b>：记录里存了发起请求的 IP/UA 摘要，回调时比对。
 *       拿不到别人的 state 是一层，就算拿到了、换了个浏览器也过不去。</li>
 * </ol>
 *
 * <p>state 里<b>不放</b>任何令牌或密钥；PKCE 的 code_verifier 是唯一例外，
 * 它必须与 state 同生命周期，且绝不能出现在浏览器可见的 URL 上。</p>
 */
@Slf4j
@Service
public class FederationStateService {

    private static final String STATE_KEY_PREFIX = "nxi:sso:upstream:state:";
    private static final String LINK_KEY_PREFIX = "nxi:sso:upstream:link:";
    private static final String ASSERTION_KEY_PREFIX = "nxi:sso:upstream:assertion:";

    private final StringRedisTemplate redis;
    private final Duration stateTtl;
    private final Duration linkTtl;

    public FederationStateService(StringRedisTemplate redis,
                                  @Value("${nexusiam.federation.state-ttl-seconds:600}") long stateTtlSeconds,
                                  @Value("${nexusiam.federation.link-token-ttl-seconds:600}") long linkTtlSeconds) {
        this.redis = redis;
        this.stateTtl = Duration.ofSeconds(stateTtlSeconds);
        this.linkTtl = Duration.ofSeconds(linkTtlSeconds);
    }

    /** authorize 阶段写入 state 记录，返回随机 state 值。 */
    public String issueState(String stateValue, StateRecord record) {
        redis.opsForValue().set(STATE_KEY_PREFIX + stateValue, JsonUtils.toJson(record), stateTtl);
        return stateValue;
    }

    /**
     * 原子消费 state：命中即删除，重复回调拿不到第二次。
     *
     * @return 记录；state 不存在、已过期或已被消费时返回 null
     */
    public StateRecord consumeState(String stateValue) {
        if (stateValue == null || stateValue.isBlank()) {
            return null;
        }
        String json = redis.opsForValue().getAndDelete(STATE_KEY_PREFIX + stateValue);
        if (json == null || json.isBlank()) {
            return null;
        }
        return JsonUtils.parse(json, StateRecord.class);
    }

    /** 签发一次性账号绑定令牌（FIRST_LOGIN_MANUAL 流程）。 */
    public String issueLinkToken(String tokenValue, LinkTicket ticket) {
        redis.opsForValue().set(LINK_KEY_PREFIX + tokenValue, JsonUtils.toJson(ticket), linkTtl);
        return tokenValue;
    }

    /**
     * 把一次 SAML 断言标记为已消费（防重放）。
     *
     * <p>为什么用 Redis 而不是进程内缓存：多副本部署下，同一个断言可以被投给任意一个节点，
     * 进程内的去重表等于没有。也不能只靠 state 一次性消费——断言本身可以被从浏览器历史里
     * 取出来，再配上另一个新 state 重放。</p>
     *
     * <p>键<b>不按租户分隔</b>是有意如此：SAML 断言 ID 按规范全局唯一（至少 16 字节熵），
     * 跨租户碰撞不可能发生。要构造「用 A 租户用过的断言 ID 堵死 B 租户」，
     * 攻击者必须先拿到一份由 B 信任的 IdP 签发、且已经被 B 消费过的断言，
     * 而那本身已经是 B 的上游被攻破。</p>
     *
     * @param ttl 时效窗口。取断言的 {@code NotOnOrAfter}：过了时效的断言本来就会被拒，
     *            没必要永远占着 Redis
     * @return true 表示首次消费；false 表示这个断言已经被用过（重放）
     */
    public boolean consumeAssertion(String assertionId, Duration ttl) {
        if (assertionId == null || assertionId.isBlank()) {
            return false;
        }
        Duration effective = ttl == null || ttl.isNegative() || ttl.isZero() ? stateTtl : ttl;
        Boolean first = redis.opsForValue().setIfAbsent(ASSERTION_KEY_PREFIX + CodecUtils.sha256Hex(assertionId),
                "1", effective);
        return Boolean.TRUE.equals(first);
    }

    /** 原子消费绑定令牌。 */
    public LinkTicket consumeLinkToken(String tokenValue) {
        if (tokenValue == null || tokenValue.isBlank()) {
            return null;
        }
        String json = redis.opsForValue().getAndDelete(LINK_KEY_PREFIX + tokenValue);
        if (json == null || json.isBlank()) {
            return null;
        }
        return JsonUtils.parse(json, LinkTicket.class);
    }

    /**
     * 只读取、不消费绑定令牌。
     *
     * <p>认领表单是 GET 渲染 + POST 提交两段。如果 GET 就把令牌消费掉，
     * 用户刷新一次页面就得重新扫码走上游认证，而提交时也已经没有令牌可用。</p>
     */
    public LinkTicket peekLinkToken(String tokenValue) {
        if (tokenValue == null || tokenValue.isBlank()) {
            return null;
        }
        String json = redis.opsForValue().get(LINK_KEY_PREFIX + tokenValue);
        if (json == null || json.isBlank()) {
            return null;
        }
        return JsonUtils.parse(json, LinkTicket.class);
    }

    /** 绑定失败后把令牌放回去，让用户可以重试（仍然是同一个 TTL 窗口内的一次性令牌）。 */
    public void restoreLinkToken(String tokenValue, LinkTicket ticket, Duration remaining) {
        Duration ttl = remaining == null || remaining.isNegative() || remaining.isZero() ? linkTtl : remaining;
        redis.opsForValue().set(LINK_KEY_PREFIX + tokenValue, JsonUtils.toJson(ticket), ttl);
    }

    public Duration linkTokenTtl() {
        return linkTtl;
    }

    public Duration stateTtl() {
        return stateTtl;
    }

    /** 校验记录归属；不匹配时抛业务异常。 */
    public void assertMatches(StateRecord record, long tenantId, String idpCode) {
        if (record.getTenantId() == null || record.getTenantId() != tenantId) {
            throw new BizException(ErrorCode.BAD_REQUEST, "state 与当前租户不匹配");
        }
        if (idpCode != null && !idpCode.equals(record.getIdpCode())) {
            throw new BizException(ErrorCode.BAD_REQUEST, "state 与当前上游身份源不匹配");
        }
    }

    /** authorize 阶段写入 Redis 的一次性上下文。 */
    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class StateRecord {

        private Long tenantId;
        private Long idpId;
        private String idpCode;
        private String idpType;

        /** 已通过开放重定向校验的回跳地址（站内相对路径或已注册域名）。 */
        private String redirect;

        /** OIDC 类必填，用于校验 id_token 的 nonce。 */
        private String nonce;

        /** PKCE code_verifier。 */
        private String codeVerifier;

        /** 适配器要求的其它一次性数据。 */
        @Builder.Default
        private Map<String, String> extraState = new LinkedHashMap<>();

        /** 发起方 IP 的 SHA-256 摘要，不存原文。 */
        private String ipDigest;

        /** 发起方 User-Agent 的 SHA-256 摘要，不存原文。 */
        private String userAgentDigest;

        private LocalDateTime issuedAt;
    }

    /** FIRST_LOGIN_MANUAL 流程中，等待用户用本平台口令认领的上游身份。 */
    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class LinkTicket {

        private Long tenantId;
        private Long idpId;
        private String idpCode;
        private String idpName;
        private String providerType;
        private String externalId;
        private String unionId;
        private String displayName;
        private String email;
        private String avatar;

        /** 绑定成功后要回跳的地址，同样已通过开放重定向校验。 */
        private String redirect;

        /**
         * 已失败的认领尝试次数。
         *
         * <p>放在令牌里而不是另开一个 Redis 键：口令错误时令牌会被放回 Redis 让用户重试，
         * 计数必须跟着令牌一起走，否则「消费令牌」与「计数自增」两个键之间会出现不一致，
         * 攻击者可以靠反复触发不一致把重试次数刷成无限，从而离线爆破平台口令。</p>
         */
        private Integer attempts;

        private String ipDigest;
        private String userAgentDigest;
        private LocalDateTime issuedAt;
    }
}

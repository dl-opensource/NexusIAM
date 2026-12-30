package com.nexusiam.mfa.impl.factor;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.common.web.TenantPortalUrls;
import com.nexusiam.mfa.impl.MaskUtils;
import com.nexusiam.mfa.impl.MfaFactors;
import com.nexusiam.mfa.impl.MfaProperties;
import com.nexusiam.mfa.impl.RedisKeys;
import com.nexusiam.mfa.spi.MfaPort;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.template.TemplateSeedData;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Magic Link 无密码登录。token 只在 Redis 里存哈希，明文只出现在邮件链接中；
 * 点击后校验并兑换成一次性登录凭据（ticket），由前端交给认证流程换取会话。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class MagicLinkService {

    private static final DateTimeFormatter TIME_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final StringRedisTemplate redis;
    private final MfaProperties mfaProperties;
    private final UserContactResolver contactResolver;
    private final Optional<NotificationPort> notificationPort;
    /** 链接必须带租户归属：该邮件由租户用户打开，而非控制台管理员 */
    private final TenantPortalUrls portalUrls;

    @Data
    @Builder
    public static class ConsumeResult {
        private Long tenantId;
        private Long userId;
        private String username;
        private Long appId;
        private String sessionId;
        /** 一次性登录凭据，前端拿它换取会话 */
        private String loginTicket;
        private int ticketTtlSeconds;
    }

    public MfaPort.MfaChallenge issue(long tenantId, long userId, String target, String locale,
                                      String sessionId, Long appId, String redirectUri,
                                      String ip, String deviceName, String relatedEventId) {
        String email = contactResolver.resolveEmail(tenantId, userId, target);
        int ttl = mfaProperties.getMagicLink().getTtlSeconds();
        String token = CodecUtils.randomToken(48);
        String tokenHash = CodecUtils.sha256Hex(token);

        Map<String, String> payload = new LinkedHashMap<>();
        payload.put("tenantId", String.valueOf(tenantId));
        payload.put("userId", String.valueOf(userId));
        payload.put("target", email);
        payload.put("issuedAt", String.valueOf(System.currentTimeMillis()));
        if (sessionId != null) {
            payload.put("sessionId", sessionId);
        }
        if (appId != null) {
            payload.put("appId", String.valueOf(appId));
        }
        if (redirectUri != null && !redirectUri.isBlank()) {
            payload.put("redirectUri", redirectUri);
        }
        if (ip != null) {
            payload.put("issuedIp", ip);
        }
        redis.opsForHash().putAll(RedisKeys.magicLink(tokenHash), payload);
        redis.expire(RedisKeys.magicLink(tokenHash), Duration.ofSeconds(ttl));

        String link = portalUrls.link(tenantId,
                mfaProperties.getMagicLink().getPath() + "?token=" + URLEncoder.encode(token, StandardCharsets.UTF_8));
        if (sessionId != null) {
            link = link + "&sid=" + URLEncoder.encode(sessionId, StandardCharsets.UTF_8);
        }
        deliver(tenantId, userId, email, locale, link, ttl, ip, deviceName, relatedEventId);

        return MfaPort.MfaChallenge.builder()
                .challengeId(tokenHash)
                .factor(MfaFactors.MAGIC_LINK)
                .channel("EMAIL")
                .maskedTarget(MaskUtils.maskEmail(email))
                .expiresInSeconds(ttl)
                .resendAfterSeconds(mfaProperties.getOtp().getResendIntervalSeconds())
                .message("登录链接已发送至邮箱")
                .build();
    }

    private void deliver(long tenantId, long userId, String email, String locale, String link,
                         int ttl, String ip, String deviceName, String relatedEventId) {
        Map<String, Object> variables = new LinkedHashMap<>();
        // 变量名必须与 builtin.email.magic-link 模板里的 {{loginUrl}} 对齐，
        // 模板不识别 link / magicLink 等其它变量名，链接会渲染为空
        variables.put("loginUrl", link);
        variables.put("ttlMinutes", Math.max(1, ttl / 60));
        variables.put("ip", ip);
        variables.put("deviceName", deviceName);
        variables.put("time", LocalDateTime.now().format(TIME_FORMAT));
        variables.put("username", contactResolver.username(tenantId, userId, null));
        if (notificationPort.isEmpty()) {
            log.warn("NotificationPort 未就绪，Magic Link 仅记录日志。target={}", MaskUtils.maskEmail(email));
            return;
        }
        // 编码取自内置模板清单：自造编码（如 "MAGIC_LINK"）在库中不存在，投递必然失败
        String templateCode = TemplateSeedData.builtinCode("EMAIL", "MAGIC_LINK");
        if (templateCode == null) {
            throw new BizException(ErrorCode.OTP_SEND_FAILED, "缺少邮件渠道的魔法链接模板");
        }
        try {
            NotificationPort.SendResult result = notificationPort.get().send(NotificationPort.SendRequest.builder()
                    .tenantId(tenantId)
                    .channel("EMAIL")
                    .templateCode(templateCode)
                    .scene("MAGIC_LINK")
                    .locale(locale)
                    .recipients(List.of(email))
                    .recipientUserId(userId)
                    .recipientName(contactResolver.displayName(tenantId, userId, null))
                    .variables(variables)
                    .relatedEventId(relatedEventId)
                    .bizType("MAGIC_LINK")
                    .build());
            if (result != null && !result.isSuccess()) {
                throw new BizException(ErrorCode.OTP_SEND_FAILED, "登录链接发送失败: " + result.getErrorMessage());
            }
        } catch (BizException e) {
            throw e;
        } catch (Exception e) {
            throw new BizException(ErrorCode.OTP_SEND_FAILED, "登录链接发送失败: " + e.getMessage(), e);
        }
    }

    /** 校验并消费 magic link token，返回一次性登录凭据。 */
    public ConsumeResult consume(String token) {
        if (token == null || token.isBlank()) {
            throw new BizException(ErrorCode.TOKEN_INVALID, "登录链接缺少 token");
        }
        String key = RedisKeys.magicLink(CodecUtils.sha256Hex(token.trim()));
        Map<Object, Object> raw = redis.opsForHash().entries(key);
        if (raw == null || raw.isEmpty()) {
            throw new BizException(ErrorCode.TOKEN_EXPIRED, "登录链接无效或已过期，请重新获取");
        }
        redis.delete(key);
        Map<String, String> payload = new LinkedHashMap<>();
        raw.forEach((k, v) -> payload.put(String.valueOf(k), v == null ? null : String.valueOf(v)));

        String ticket = CodecUtils.randomToken(40);
        int ticketTtl = 60;
        Map<String, String> ticketPayload = new LinkedHashMap<>(payload);
        ticketPayload.put("ticketIssuedAt", String.valueOf(System.currentTimeMillis()));
        redis.opsForHash().putAll(RedisKeys.magicLink("ticket:" + CodecUtils.sha256Hex(ticket)), ticketPayload);
        redis.expire(RedisKeys.magicLink("ticket:" + CodecUtils.sha256Hex(ticket)), Duration.ofSeconds(ticketTtl));

        return ConsumeResult.builder()
                .tenantId(Long.valueOf(payload.get("tenantId")))
                .userId(Long.valueOf(payload.get("userId")))
                .username(contactResolver.username(Long.parseLong(payload.get("tenantId")),
                        Long.parseLong(payload.get("userId")), null))
                .appId(payload.get("appId") == null ? null : Long.valueOf(payload.get("appId")))
                .sessionId(payload.get("sessionId"))
                .loginTicket(ticket)
                .ticketTtlSeconds(ticketTtl)
                .build();
    }

    /** 前端用 ticket 换取会话；一次性消费。 */
    public Map<String, String> exchangeTicket(String ticket) {
        if (ticket == null || ticket.isBlank()) {
            throw new BizException(ErrorCode.TOKEN_INVALID, "缺少登录凭据");
        }
        String key = RedisKeys.magicLink("ticket:" + CodecUtils.sha256Hex(ticket.trim()));
        Map<Object, Object> raw = redis.opsForHash().entries(key);
        if (raw == null || raw.isEmpty()) {
            throw new BizException(ErrorCode.TOKEN_EXPIRED, "登录凭据已失效，请重新点击邮件链接");
        }
        redis.delete(key);
        Map<String, String> payload = new LinkedHashMap<>();
        raw.forEach((k, v) -> payload.put(String.valueOf(k), v == null ? null : String.valueOf(v)));
        return payload;
    }

    public String payloadJson(Map<String, String> payload) {
        return JsonUtils.toJson(payload);
    }
}

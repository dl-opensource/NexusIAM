package com.nexusiam.device;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.device.entity.DeviceEntity;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;

/**
 * 可信设备 cookie。值经字段级加密（AES/SM4-GCM）保护，
 * GCM 认证标签同时起到签名作用，前端无法伪造或篡改。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class TrustedDeviceService {

    private static final String VERSION = "td1";

    private final DataCryptoService dataCryptoService;
    private final DeviceService deviceService;
    private final DeviceSecurityProperties properties;

    @Data
    @Builder
    public static class TrustedDeviceToken {
        private Long tenantId;
        private Long userId;
        private Long deviceId;
        private String fingerprint;
        private LocalDateTime expireAt;
    }

    public String issue(long tenantId, long userId, Long deviceId, String fingerprint, int days) {
        int trustDays = days <= 0 ? properties.getDefaultTrustDays() : Math.min(days, properties.getMaxTrustDays());
        LocalDateTime expireAt = LocalDateTime.now().plusDays(trustDays);
        String payload = String.join("|", VERSION, String.valueOf(tenantId), String.valueOf(userId),
                deviceId == null ? "0" : String.valueOf(deviceId),
                fingerprint == null ? "" : fingerprint,
                String.valueOf(expireAt.atZone(java.time.ZoneId.systemDefault()).toEpochSecond()));
        String encrypted = dataCryptoService.encrypt(tenantId, payload);
        return CodecUtils.base64UrlEncode(encrypted.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * 续签凭证使用的剩余可信天数：与 {@code nxi_device.trusted_until} 对齐并向上取整，
     * 凭证有效期不超过库中的信任期限（{@link #isValid} 每次仍校验数据库）。
     */
    public int remainingTrustDays(DeviceEntity device) {
        if (device == null || device.getTrustedUntil() == null) {
            return properties.getDefaultTrustDays();
        }
        long hours = Duration.between(LocalDateTime.now(), device.getTrustedUntil()).toHours();
        int days = (int) Math.ceil(hours / 24.0);
        return Math.max(1, Math.min(days, properties.getMaxTrustDays()));
    }

    /** 解析并校验 cookie；任何异常均返回 null，由调用方决定是否抛异常。 */
    public TrustedDeviceToken parse(String cookieValue) {
        if (cookieValue == null || cookieValue.isBlank()) {
            return null;
        }
        try {
            String encrypted = new String(CodecUtils.base64UrlDecode(cookieValue.trim()), StandardCharsets.UTF_8);
            String payload = dataCryptoService.decrypt(encrypted);
            String[] parts = payload.split("\\|");
            if (parts.length != 6 || !VERSION.equals(parts[0])) {
                return null;
            }
            LocalDateTime expireAt = LocalDateTime.ofInstant(
                    Instant.ofEpochSecond(Long.parseLong(parts[5])), java.time.ZoneId.systemDefault());
            if (expireAt.isBefore(LocalDateTime.now())) {
                return null;
            }
            return TrustedDeviceToken.builder()
                    .tenantId(Long.valueOf(parts[1]))
                    .userId(Long.valueOf(parts[2]))
                    .deviceId(Long.valueOf(parts[3]) == 0L ? null : Long.valueOf(parts[3]))
                    .fingerprint(parts[4].isBlank() ? null : parts[4])
                    .expireAt(expireAt)
                    .build();
        } catch (Exception e) {
            log.debug("invalid trusted device cookie: {}", e.getMessage());
            return null;
        }
    }

    /**
     * 完整校验：cookie 可解析、未过期、归属当前用户、指纹一致，
     * 且设备在库中仍为 trusted 且 trusted_until 未过期。
     */
    public boolean isValid(long tenantId, long userId, String cookieValue, String fingerprint) {
        TrustedDeviceToken token = parse(cookieValue);
        if (token == null) {
            return false;
        }
        if (!token.getTenantId().equals(tenantId) || !token.getUserId().equals(userId)) {
            return false;
        }
        if (fingerprint != null && token.getFingerprint() != null
                && !fingerprint.equalsIgnoreCase(token.getFingerprint())) {
            return false;
        }
        if (token.getDeviceId() == null) {
            return false;
        }
        DeviceEntity device = deviceService.findByFingerprint(tenantId, token.getFingerprint());
        if (device == null || !device.getId().equals(token.getDeviceId())) {
            return false;
        }
        return DeviceService.isTrustedNow(device) && userId == (device.getUserId() == null ? -1L : device.getUserId());
    }

    public void requireValid(long tenantId, long userId, String cookieValue, String fingerprint) {
        if (!isValid(tenantId, userId, cookieValue, fingerprint)) {
            throw new BizException(ErrorCode.TRUSTED_DEVICE_INVALID, "可信设备凭证无效或已过期，请重新完成多因素认证");
        }
    }

    public Cookie buildCookie(String value, Duration maxAge) {
        Cookie cookie = new Cookie(properties.getTrustedDeviceCookie(), value);
        cookie.setHttpOnly(true);
        cookie.setSecure(properties.isCookieSecure());
        cookie.setPath("/");
        cookie.setMaxAge((int) Math.max(1, maxAge.toSeconds()));
        String domain = cookieDomain();
        if (domain != null) {
            cookie.setDomain(domain);
        }
        return cookie;
    }

    public String fingerprintCookieValue(String fingerprint) {
        return fingerprint == null ? "" : fingerprint;
    }

    public void writeCookies(HttpServletResponse response, String trustedValue, Duration maxAge, String fingerprint) {
        if (response == null) {
            return;
        }
        if (trustedValue != null) {
            response.addCookie(buildCookie(trustedValue, maxAge));
        }
        if (fingerprint != null && !fingerprint.isBlank()) {
            Cookie fpCookie = new Cookie(properties.getDeviceFpCookie(), fingerprint);
            fpCookie.setHttpOnly(false);
            fpCookie.setSecure(properties.isCookieSecure());
            fpCookie.setPath("/");
            fpCookie.setMaxAge((int) Duration.ofDays(365).toSeconds());
            String domain = cookieDomain();
            if (domain != null) {
                fpCookie.setDomain(domain);
            }
            response.addCookie(fpCookie);
        }
    }

    public void clearCookies(HttpServletResponse response) {
        if (response == null) {
            return;
        }
        response.addCookie(buildCookie("", Duration.ofSeconds(1)));
    }

    public String cookieName() {
        return properties.getTrustedDeviceCookie();
    }

    public String fingerprintCookieName() {
        return properties.getDeviceFpCookie();
    }

    public String fingerprintHeaderName() {
        return properties.getDeviceFingerprintHeader();
    }

    /**
     * 两个设备 cookie 共用的 Domain，已去除前导点；为空表示 host-only。
     *
     * <p>运维按 {@code deploy/.env.example} 的指引配置 {@code .iam.example.com}（早期 RFC 的写法），
     * 而 Tomcat 的 {@code Rfc6265CookieProcessor.validateDomain} 不接受前导点，直接透传会在
     * {@code addCookie} 时抛 {@code IllegalArgumentException}。抛出点位于 {@code completeLogin}
     * 建立会话之后、记录登录成功之前，因此整笔登录返回 500，而配置本身无可见异常。
     * 指纹 cookie 与可信设备开关无关、每次登录都写入，因此受影响的是全部登录而不只是 OIDC。</p>
     *
     * <p>RFC 6265 规定前导点被忽略，{@code Domain=iam.example.com} 同样覆盖所有子域，
     * 因此在入口归一化，不要求运维修改配置。会话 cookie 侧
     * （{@code TenantScopedSessionIdResolver}）与代理路由侧（{@code ProxyRouteService.validateHost}）
     * 已采用同一规则，此处保持一致。归一化为空串等价于未配置，回到 host-only，
     * 不写出 {@code Domain=} 空值。</p>
     */
    private String cookieDomain() {
        String domain = properties.getCookieDomain();
        if (domain == null) {
            return null;
        }
        String normalized = domain.trim();
        while (normalized.startsWith(".")) {
            normalized = normalized.substring(1);
        }
        return normalized.isEmpty() ? null : normalized;
    }
}

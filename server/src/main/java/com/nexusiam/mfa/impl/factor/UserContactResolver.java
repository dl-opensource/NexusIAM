package com.nexusiam.mfa.impl.factor;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserDirectoryPort;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.Optional;

/**
 * 从身份目录解析用户的邮箱 / 手机号。身份模块可能尚未就绪，因此端口是可选依赖。
 */
@Component
@RequiredArgsConstructor
public class UserContactResolver {

    private final Optional<UserDirectoryPort> userDirectoryPort;

    public Optional<UserPrincipal> findUser(long tenantId, long userId) {
        return userDirectoryPort.flatMap(port -> port.findById(tenantId, userId));
    }

    public Optional<UserPrincipal> findByLoginId(long tenantId, String loginId) {
        return userDirectoryPort.flatMap(port -> port.findByLoginId(tenantId, loginId));
    }

    public String resolveEmail(long tenantId, long userId, String fallback) {
        if (fallback != null && !fallback.isBlank()) {
            return fallback.trim();
        }
        return findUser(tenantId, userId)
                .map(UserPrincipal::getEmail)
                .filter(email -> email != null && !email.isBlank())
                .orElseThrow(() -> new BizException(ErrorCode.OTP_SEND_FAILED, "该账号未配置邮箱，无法发送验证码"));
    }

    public String resolveMobile(long tenantId, long userId, String fallback) {
        if (fallback != null && !fallback.isBlank()) {
            return fallback.trim();
        }
        return findUser(tenantId, userId)
                .map(UserPrincipal::getMobile)
                .filter(mobile -> mobile != null && !mobile.isBlank())
                .orElseThrow(() -> new BizException(ErrorCode.OTP_SEND_FAILED, "该账号未绑定手机号，无法发送短信验证码"));
    }

    public boolean hasEmail(long tenantId, long userId) {
        return findUser(tenantId, userId).map(UserPrincipal::getEmail)
                .filter(value -> value != null && !value.isBlank()).isPresent();
    }

    public boolean hasMobile(long tenantId, long userId) {
        return findUser(tenantId, userId).map(UserPrincipal::getMobile)
                .filter(value -> value != null && !value.isBlank()).isPresent();
    }

    public String displayName(long tenantId, long userId, String fallback) {
        return findUser(tenantId, userId)
                .map(user -> user.getDisplayName() == null ? user.getUsername() : user.getDisplayName())
                .orElse(fallback);
    }

    public String username(long tenantId, long userId, String fallback) {
        return findUser(tenantId, userId).map(UserPrincipal::getUsername).orElse(fallback);
    }
}

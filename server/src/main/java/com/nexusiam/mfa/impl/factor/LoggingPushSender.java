package com.nexusiam.mfa.impl.factor;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Set;

/**
 * 通配兜底：某个 provider 没有任何实现时才会被 {@link PushSenderRegistry} 选中。
 *
 * <p>它<b>只写日志、随后如实报错</b>，绝不 {@code return true}：否则未接通的通道会被判为下发成功，
 * 登录页显示推送已发出而挑战静默过期，用户与运维都观察不到异常。日志只用于排障，不构成下发成功的依据。
 *
 * <p>它只声明通配编码，不声明具体 provider：声明 DINGTALK 后，两边 {@code order()} 的细微差别
 * 可能使兜底覆盖已注册的真实实现。</p>
 */
@Slf4j
@Component
public class LoggingPushSender implements PushSender {

    public static final String WILDCARD = "*";

    @Override
    public Set<String> providers() {
        return Set.of(WILDCARD);
    }

    @Override
    public int order() {
        return Integer.MIN_VALUE;
    }

    @Override
    public boolean send(PushMessage message) {
        log.warn("[push:{}] 没有可用的推送实现，本次未真实下发：challengeId={} device={} number={}",
                message.getProvider(), message.getChallengeId(), message.getDeviceName(),
                message.getNumberMatching());
        throw new BizException(ErrorCode.OTP_SEND_FAILED,
                "推送通道 " + message.getProvider() + " 没有可用的下发实现，本次未真实发送；"
                        + "请改用其他验证方式，或为该通道补齐实现与凭据");
    }
}

package com.nexusiam.mfa.impl.factor;

import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.Set;

/**
 * 推送认证发送器 SPI。
 *
 * <p>真实实现有两类：{@code InternalPushSender}（站内信 + 前端轮询）与
 * {@code ImPushSenders} 里的钉钉 / 飞书 / 企业微信三条企业 IM 通道。
 * 可选清单不含 FCM / APNS：本部署没有厂商 SDK，也没有任何一端能产出 device token，
 * 列入只会让运维选到一个无法下发的通道，理由见
 * {@code MfaPolicyService.supportedPushProviders()}。</p>
 *
 * <p>{@link #send(PushMessage)} 的返回值表示<b>实际下发结果</b>：只有在消息确实交出之后
 * 才能返回 {@code true}，失败必须返回 {@code false} 或抛异常，并说明原因。
 * {@code LoggingPushSender} 是通配兜底，仅在某 provider 没有任何实现时才会被选中，
 * 它只写日志、随后如实报错，不返回下发成功。</p>
 */
public interface PushSender {

    /** 支持的 provider 编码；返回 * 表示兜底实现。 */
    Set<String> providers();

    /** @return 是否实际下发成功；未实际下发时不得返回 true */
    boolean send(PushMessage message);

    /**
     * 数值越大越优先；{@link PushSenderRegistry#resolve(String)} 在命中同一 provider 的实现里取最大值。
     * 通配兜底固定在 {@code Integer.MIN_VALUE}，优先级低于任何真实实现。
     */
    default int order() {
        return 0;
    }

    @Data
    @Builder
    class PushMessage {
        private Long tenantId;
        private Long userId;
        private Long pushDeviceId;
        private String deviceName;
        private String platform;
        /** 解密后的推送令牌，仅在本次发送中使用，不落日志 */
        private String pushToken;
        private String channelConfig;
        private String provider;
        private String challengeId;
        private String title;
        private String body;
        private Integer numberMatching;
        private String context;
        private LocalDateTime expireAt;
        private String actionUrl;
    }
}

package com.nexusiam.risk.spi;

import lombok.Builder;
import lombok.Data;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 风险评估端口。为自适应 MFA 与风险自适应授权提供统一的风险信号。
 */
public interface RiskEnginePort {

    RiskAssessment assess(RiskContext context);

    @Data
    @Builder
    class RiskContext {
        private Long tenantId;
        private Long userId;
        private String username;
        private String ip;
        private String userAgent;
        private String deviceFingerprint;
        private Long appId;
        private String authType;
        /** 是否使用了受信任设备凭证 */
        private boolean trustedDeviceCookiePresent;
        private Map<String, Object> extra;
    }

    @Data
    @Builder
    class RiskAssessment {
        /** 0-100，分数越高风险越大 */
        private int score;
        private String level;
        @Builder.Default
        private List<RiskFactor> factors = new ArrayList<>();
        /** 可读的解释文本，用于告警与 UI 展示 */
        private String explainText;

        @Builder.Default
        private Map<String, Object> rawSignals = new LinkedHashMap<>();

        public boolean isAtLeast(int threshold) {
            return score >= threshold;
        }
    }

    @Data
    @Builder
    class RiskFactor {
        private String code;
        private String label;
        private int weight;
        private String detail;
    }
}

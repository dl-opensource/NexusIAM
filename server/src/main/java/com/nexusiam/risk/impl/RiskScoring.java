package com.nexusiam.risk.impl;

import com.nexusiam.risk.spi.RiskEnginePort.RiskFactor;

import java.util.List;

/**
 * 风险评分的纯计算部分：分数归一、等级映射与可解释文本生成。
 * 与数据源解耦，便于单元测试。
 */
public final class RiskScoring {

    public static final String LEVEL_LOW = "LOW";
    public static final String LEVEL_MEDIUM = "MEDIUM";
    public static final String LEVEL_HIGH = "HIGH";
    public static final String LEVEL_CRITICAL = "CRITICAL";

    private RiskScoring() {
    }

    /** 原始权重求和后归一到 0-100。 */
    public static int normalize(int rawScore) {
        return Math.max(0, Math.min(100, rawScore));
    }

    public static String level(int score, int mediumThreshold, int highThreshold, int criticalThreshold) {
        if (score >= criticalThreshold) {
            return LEVEL_CRITICAL;
        }
        if (score >= highThreshold) {
            return LEVEL_HIGH;
        }
        if (score >= mediumThreshold) {
            return LEVEL_MEDIUM;
        }
        return LEVEL_LOW;
    }

    /** 将外部传入的等级字符串归一到四个合法值，非法输入按 LOW 处理。 */
    public static String normalizeLevel(String level) {
        if (level == null || level.isBlank()) {
            return LEVEL_LOW;
        }
        String value = level.trim().toUpperCase();
        return switch (value) {
            case LEVEL_CRITICAL, LEVEL_HIGH, LEVEL_MEDIUM -> value;
            default -> LEVEL_LOW;
        };
    }

    /**
     * 生成可读的解释文本，例如：
     * 「本次登录命中新设备（+25），地理位置 US 为首次出现（+35）；综合风险 60，等级 MEDIUM，达到 MFA 触发阈值」
     */
    public static String explain(List<RiskFactor> factors, int score, String level, Integer mfaThreshold) {
        StringBuilder sb = new StringBuilder();
        if (factors == null || factors.isEmpty()) {
            sb.append("本次登录未命中任何风险因子");
        } else {
            sb.append("本次登录");
            boolean first = true;
            for (RiskFactor factor : factors) {
                if (factor == null || factor.getDetail() == null || factor.getDetail().isBlank()) {
                    continue;
                }
                sb.append(first ? "" : "，").append(factor.getDetail());
                first = false;
            }
            if (first) {
                sb.append("未命中任何风险因子");
            }
        }
        sb.append("；综合风险 ").append(score).append("，等级 ").append(level);
        if (mfaThreshold != null) {
            sb.append(score >= mfaThreshold ? "，达到 MFA 触发阈值" : "，未达到 MFA 触发阈值");
        }
        return sb.toString();
    }

    /** 因子明细的统一构造，detail 自带权重，直接用于解释文本。 */
    public static RiskFactor factor(String code, String label, int weight, String reason) {
        String sign = weight >= 0 ? "+" : "";
        return RiskFactor.builder()
                .code(code)
                .label(label)
                .weight(weight)
                .detail(reason + "（" + sign + weight + "）")
                .build();
    }
}

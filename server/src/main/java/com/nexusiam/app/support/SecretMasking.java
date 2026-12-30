package com.nexusiam.app.support;

import com.nexusiam.common.util.CodecUtils;

/**
 * 凭据展示脱敏：VO / 日志 / 审计明细中只允许出现指纹，永不出现明文。
 */
public final class SecretMasking {

    private SecretMasking() {
    }

    /** 首 4 位 + **** + 末 4 位；过短的值退化为 SHA-256 前缀，避免泄露比例过高。 */
    public static String mask(String secret) {
        if (secret == null || secret.isEmpty()) {
            return null;
        }
        if (secret.length() <= 12) {
            return CodecUtils.sha256Hex(secret).substring(0, 8) + "****";
        }
        return secret.substring(0, 4) + "****" + secret.substring(secret.length() - 4);
    }

    /** 公钥/证书等非机密内容的短指纹，用于人工比对。 */
    public static String fingerprint(String value) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        return CodecUtils.sha256Hex(value).substring(0, 16);
    }
}

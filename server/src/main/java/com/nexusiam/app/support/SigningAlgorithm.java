package com.nexusiam.app.support;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;

/**
 * 密钥规格 -> JWS 算法映射。
 *
 * <p>nxi_signing_key.algorithm 存放的是 JWS 算法（RS256/ES256/SM2...），
 * 而生成请求使用密钥规格（RSA2048/EC-P256...），二者在此统一换算。
 * RSA4096 同样使用 RS256，密钥长度由密钥本身决定。</p>
 */
public enum SigningAlgorithm {

    RSA2048("RS256", "RSA", 2048, null),
    RSA4096("RS256", "RSA", 4096, null),
    EC_P256("ES256", "EC", 256, "secp256r1"),
    EC_P384("ES384", "EC", 384, "secp384r1"),
    SM2("SM2", "SM2", 256, "sm2p256v1");

    public static final String KEY_TYPE_RSA = "RSA";
    public static final String KEY_TYPE_EC = "EC";
    public static final String KEY_TYPE_SM2 = "SM2";

    private final String jwsAlgorithm;
    private final String keyType;
    private final int keySize;
    private final String curveName;

    SigningAlgorithm(String jwsAlgorithm, String keyType, int keySize, String curveName) {
        this.jwsAlgorithm = jwsAlgorithm;
        this.keyType = keyType;
        this.keySize = keySize;
        this.curveName = curveName;
    }

    public String jwsAlgorithm() {
        return jwsAlgorithm;
    }

    public String keyType() {
        return keyType;
    }

    public int keySize() {
        return keySize;
    }

    public String curveName() {
        return curveName;
    }

    /** 解析生成请求中的密钥规格，同时兼容直接传 JWS 算法名。 */
    public static SigningAlgorithm parse(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "密钥算法不能为空");
        }
        String normalized = raw.trim().toUpperCase().replace('-', '_');
        for (SigningAlgorithm algorithm : values()) {
            if (algorithm.name().equals(normalized)) {
                return algorithm;
            }
        }
        return switch (normalized) {
            case "RS256", "RS384", "RS512" -> RSA2048;
            case "ES256" -> EC_P256;
            case "ES384" -> EC_P384;
            case "SM2", "SM3WITHSM2" -> SM2;
            default -> throw new BizException(ErrorCode.BAD_REQUEST,
                    "不支持的密钥算法: " + raw + "，可选 RSA2048/RSA4096/EC-P256/EC-P384/SM2");
        };
    }

    /** 归一化为落库/查询使用的 JWS 算法名。 */
    public static String toJwsAlgorithm(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "密钥算法不能为空");
        }
        String normalized = raw.trim().toUpperCase().replace('-', '_');
        return switch (normalized) {
            case "RS256", "RS384", "RS512", "ES256", "ES384", "SM2" -> normalized;
            default -> parse(normalized).jwsAlgorithm();
        };
    }
}

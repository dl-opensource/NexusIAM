package com.nexusiam.app.support;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * PEM / PKCS#8 / X.509 编解码工具。SM2 走 BouncyCastle 的 EC 实现（sm2p256v1 曲线 OID 只有 BC 认识）。
 */
public final class PemUtils {

    private static final String PUBLIC_HEADER = "-----BEGIN PUBLIC KEY-----";
    private static final String PUBLIC_FOOTER = "-----END PUBLIC KEY-----";
    private static final String PRIVATE_HEADER = "-----BEGIN PRIVATE KEY-----";
    private static final String PRIVATE_FOOTER = "-----END PRIVATE KEY-----";
    private static final int PEM_LINE_LENGTH = 64;

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private PemUtils() {
    }

    public static String toPublicPem(PublicKey publicKey) {
        return wrap(PUBLIC_HEADER, PUBLIC_FOOTER, CodecUtils.base64Encode(publicKey.getEncoded()));
    }

    public static String toPrivatePem(PrivateKey privateKey) {
        return wrap(PRIVATE_HEADER, PRIVATE_FOOTER, CodecUtils.base64Encode(privateKey.getEncoded()));
    }

    /** PKCS#8 私钥的裸 Base64（无 PEM 头尾），用于交给 DataCryptoService 加密。 */
    public static String toPkcs8Base64(PrivateKey privateKey) {
        return CodecUtils.base64Encode(privateKey.getEncoded());
    }

    public static PublicKey parsePublic(String pemOrBase64, String keyType) {
        try {
            byte[] der = CodecUtils.base64Decode(stripPem(pemOrBase64));
            return keyFactory(keyType).generatePublic(new X509EncodedKeySpec(der));
        } catch (Exception e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "公钥解析失败: " + e.getMessage(), e);
        }
    }

    public static PrivateKey parsePrivate(String pkcs8Base64OrPem, String keyType) {
        try {
            byte[] der = CodecUtils.base64Decode(stripPem(pkcs8Base64OrPem));
            return keyFactory(keyType).generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (Exception e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "私钥解析失败: " + e.getMessage(), e);
        }
    }

    /** 去掉 PEM 头尾与空白，返回裸 Base64。 */
    public static String stripPem(String value) {
        if (value == null || value.isBlank()) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "密钥内容为空");
        }
        return value.replace(PUBLIC_HEADER, "").replace(PUBLIC_FOOTER, "")
                .replace(PRIVATE_HEADER, "").replace(PRIVATE_FOOTER, "")
                .replaceAll("\\s", "");
    }

    private static KeyFactory keyFactory(String keyType) throws Exception {
        if (SigningAlgorithm.KEY_TYPE_SM2.equalsIgnoreCase(keyType)) {
            return KeyFactory.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME);
        }
        if (SigningAlgorithm.KEY_TYPE_EC.equalsIgnoreCase(keyType)) {
            return KeyFactory.getInstance("EC");
        }
        return KeyFactory.getInstance("RSA");
    }

    private static String wrap(String header, String footer, String base64) {
        StringBuilder sb = new StringBuilder(base64.length() + header.length() + footer.length() + 32);
        sb.append(header).append('\n');
        for (int i = 0; i < base64.length(); i += PEM_LINE_LENGTH) {
            sb.append(base64, i, Math.min(i + PEM_LINE_LENGTH, base64.length())).append('\n');
        }
        return sb.append(footer).append('\n').toString();
    }
}

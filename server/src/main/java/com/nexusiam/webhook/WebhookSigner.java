package com.nexusiam.webhook;

import com.nexusiam.common.util.CodecUtils;
import org.bouncycastle.crypto.digests.SM3Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;

/**
 * Webhook 签名工具。签名原文为 {@code eventId.timestamp.body}，
 * 支持 HMAC-SHA256（默认）与国密 HMAC-SM3（BouncyCastle 轻量 API，无额外依赖）。
 */
public final class WebhookSigner {

    public static final String ALG_SHA256 = "SHA256";
    public static final String ALG_SM3 = "SM3";

    private WebhookSigner() {
    }

    /** 参与签名的原文。 */
    public static String signingPayload(String eventId, String timestamp, String body) {
        return (eventId == null ? "" : eventId) + "." + (timestamp == null ? "" : timestamp)
                + "." + (body == null ? "" : body);
    }

    /** 返回形如 {@code sha256=<hex>} 的头部值。 */
    public static String sign(String algorithm, String secret, String eventId, String timestamp, String body) {
        String payload = signingPayload(eventId, timestamp, body);
        if (ALG_SM3.equalsIgnoreCase(algorithm)) {
            return "sm3=" + hmacSm3Hex(secret, payload);
        }
        return "sha256=" + hmacSha256Hex(secret, payload);
    }

    public static String hmacSha256Hex(String secret, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return CodecUtils.hex(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("HMAC-SHA256 计算失败", e);
        }
    }

    public static String hmacSm3Hex(String secret, String data) {
        HMac mac = new HMac(new SM3Digest());
        mac.init(new KeyParameter(secret.getBytes(StandardCharsets.UTF_8)));
        byte[] input = data.getBytes(StandardCharsets.UTF_8);
        mac.update(input, 0, input.length);
        byte[] out = new byte[mac.getMacSize()];
        mac.doFinal(out, 0);
        return CodecUtils.hex(out);
    }

    /** 校验回调方传入的签名值，常量时间比较。 */
    public static boolean verify(String algorithm, String secret, String eventId, String timestamp,
                                 String body, String signatureValue) {
        if (signatureValue == null || signatureValue.isBlank()) {
            return false;
        }
        return CodecUtils.constantTimeEquals(sign(algorithm, secret, eventId, timestamp, body), signatureValue);
    }
}

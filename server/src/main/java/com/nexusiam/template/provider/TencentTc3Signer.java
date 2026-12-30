package com.nexusiam.template.provider;

import com.nexusiam.common.util.CodecUtils;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 腾讯云 TC3-HMAC-SHA256 签名，用于腾讯云短信与邮件推送（SES）HTTP API。
 */
public final class TencentTc3Signer {

    private static final String ALGORITHM = "TC3-HMAC-SHA256";
    private static final DateTimeFormatter DATE_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC);

    private TencentTc3Signer() {
    }

    /** 生成一次 POST JSON 请求所需的全部签名头。 */
    public static Map<String, String> sign(String secretId, String secretKey, String service, String host,
                                           String action, String version, String region, String payload) {
        long timestamp = Instant.now().getEpochSecond();
        String date = DATE_FMT.format(Instant.ofEpochSecond(timestamp));
        String contentType = "application/json; charset=utf-8";

        String canonicalRequest = "POST\n/\n\n"
                + "content-type:" + contentType + "\n"
                + "host:" + host + "\n\n"
                + "content-type;host\n"
                + CodecUtils.sha256Hex(payload.getBytes(StandardCharsets.UTF_8));

        String credentialScope = date + "/" + service + "/tc3_request";
        String stringToSign = ALGORITHM + "\n" + timestamp + "\n" + credentialScope + "\n"
                + CodecUtils.sha256Hex(canonicalRequest.getBytes(StandardCharsets.UTF_8));

        byte[] secretDate = hmac256(("TC3" + secretKey).getBytes(StandardCharsets.UTF_8), date);
        byte[] secretService = hmac256(secretDate, service);
        byte[] secretSigning = hmac256(secretService, "tc3_request");
        String signature = CodecUtils.hex(hmac256(secretSigning, stringToSign));

        String authorization = ALGORITHM
                + " Credential=" + secretId + "/" + credentialScope
                + ", SignedHeaders=content-type;host, Signature=" + signature;

        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Authorization", authorization);
        headers.put("Content-Type", contentType);
        headers.put("Host", host);
        headers.put("X-TC-Action", action);
        headers.put("X-TC-Version", version);
        headers.put("X-TC-Timestamp", String.valueOf(timestamp));
        if (region != null && !region.isBlank()) {
            headers.put("X-TC-Region", region);
        }
        return headers;
    }

    private static byte[] hmac256(byte[] key, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("HMAC-SHA256 计算失败", e);
        }
    }
}

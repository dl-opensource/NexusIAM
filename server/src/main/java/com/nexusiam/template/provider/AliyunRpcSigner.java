package com.nexusiam.template.provider;

import com.nexusiam.common.util.CodecUtils;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;

/**
 * 阿里云 RPC 风格 API 签名（HMAC-SHA1），用于云短信 SendSms 与邮件推送 SingleSendMail。
 */
public final class AliyunRpcSigner {

    private static final DateTimeFormatter ISO_UTC =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC);

    private AliyunRpcSigner() {
    }

    public static Map<String, String> commonParams(String action, String version, String accessKeyId, String regionId) {
        Map<String, String> params = new TreeMap<>();
        params.put("Action", action);
        params.put("Version", version);
        params.put("Format", "JSON");
        params.put("AccessKeyId", accessKeyId);
        params.put("SignatureMethod", "HMAC-SHA1");
        params.put("SignatureVersion", "1.0");
        params.put("SignatureNonce", CodecUtils.uuid());
        params.put("Timestamp", ISO_UTC.format(ZonedDateTime.now(ZoneOffset.UTC)));
        if (regionId != null && !regionId.isBlank()) {
            params.put("RegionId", regionId);
        }
        return params;
    }

    /** 计算签名并写入 params（Signature 键），返回可直接拼接的查询串。 */
    public static String signAndBuildQuery(Map<String, String> params, String accessSecret) {
        TreeMap<String, String> sorted = new TreeMap<>(params);
        StringBuilder canonical = new StringBuilder();
        sorted.forEach((k, v) -> {
            if (canonical.length() > 0) {
                canonical.append('&');
            }
            canonical.append(percentEncode(k)).append('=').append(percentEncode(v));
        });
        String stringToSign = "GET&" + percentEncode("/") + "&" + percentEncode(canonical.toString());
        String signature = hmacSha1Base64(stringToSign, accessSecret + "&");
        Map<String, String> full = new LinkedHashMap<>(sorted);
        full.put("Signature", signature);
        StringBuilder query = new StringBuilder();
        full.forEach((k, v) -> {
            if (query.length() > 0) {
                query.append('&');
            }
            query.append(percentEncode(k)).append('=').append(percentEncode(v));
        });
        return query.toString();
    }

    public static String percentEncode(String value) {
        return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8)
                .replace("+", "%20")
                .replace("*", "%2A")
                .replace("%7E", "~");
    }

    public static String hmacSha1Base64(String data, String key) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "HmacSHA1"));
            return Base64.getEncoder().encodeToString(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("HMAC-SHA1 计算失败", e);
        }
    }
}

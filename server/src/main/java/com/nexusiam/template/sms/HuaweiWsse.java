package com.nexusiam.template.sms;

import com.nexusiam.common.util.CodecUtils;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * 华为云 SMS 的 WSSE（UsernameToken）鉴权头。
 *
 * <p>华为云 SMS 不用 AK/SK 签名请求体，而是把「一次性摘要」放在 {@code X-WSSE} 头里：
 * {@code PasswordDigest = Base64(SHA256(NonceBase64 + Created + SK))}，同时 {@code Authorization}
 * 头带固定的 realm/profile/type。摘要是单向的，服务端用同样的 Nonce 与 Created 重算比对，
 * 因此 SK 本身永不出网，也永远不该进日志——本类只返回成品请求头，不暴露中间量。</p>
 *
 * <p>全部是 JDK 自带的 SHA-256 与 Base64，不引入任何第三方依赖。</p>
 */
final class HuaweiWsse {

    /** 华为云 SMS 网关要求的固定 Authorization 头，三个字段都不能改。 */
    private static final String AUTHORIZATION = "WSSE realm=\"SDP\",profile=\"UsernameToken\",type=\"Appkey\"";

    /** Created 用 W3C 日期时间（UTC，秒精度），与华为云示例实现一致。 */
    private static final DateTimeFormatter CREATED =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC);

    private HuaweiWsse() {
    }

    static Map<String, String> headers(String accessKey, String accessSecret) {
        String nonce = CodecUtils.base64Encode(
                UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8));
        String created = CREATED.format(Instant.now());
        String digest = CodecUtils.base64Encode(CodecUtils.sha256(
                (nonce + created + accessSecret).getBytes(StandardCharsets.UTF_8)));
        String token = "UsernameToken Username=\"" + accessKey
                + "\",PasswordDigest=\"" + digest
                + "\",Nonce=\"" + nonce
                + "\",Created=\"" + created + "\"";
        Map<String, String> headers = new LinkedHashMap<>(4);
        headers.put("Authorization", AUTHORIZATION);
        headers.put("X-WSSE", token);
        return headers;
    }
}

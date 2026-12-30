package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;

import java.io.ByteArrayOutputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.util.Base64;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

/**
 * SAML 绑定的编解码：HTTP-Redirect 用 raw DEFLATE（nowrap）+ Base64，HTTP-POST 用 Base64。
 *
 * <p>解压一律带上限（{@link SamlConstants#MAX_INFLATED_BYTES}）——SP 提交的 SAMLRequest
 * 是未认证输入，不设上限就是一个解压炸弹入口。</p>
 *
 * <p>{@link #redirectQuery} 是 Redirect 绑定查询串的唯一拼法，IdP 侧回送 LogoutResponse 与
 * SP 侧发出 AuthnRequest 都走它。这条通道上「签名的字节」与「浏览器最终发出的字节」必须逐字相同，
 * 两处各写一份会漂移，表现为对方一直报 signature validation failed。</p>
 */
public final class SamlBindingCodec {

    private static final int CHUNK = 4096;

    private SamlBindingCodec() {
    }

    // ------------------------------------------------------------------ Base64

    /**
     * 容忍标准 Base64、Base64url、缺省填充与换行的解码。
     * Redirect 绑定的 SAMLRequest 经过 URL 传输，实践中三种写法都会遇到。
     */
    public static byte[] decodeBase64(String value) {
        if (!SamlXmlSupport.hasText(value)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "缺少 Base64 载荷");
        }
        StringBuilder normalized = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '-' -> normalized.append('+');
                case '_' -> normalized.append('/');
                case ' ', '\t', '\r', '\n' -> {
                }
                default -> normalized.append(c);
            }
        }
        int pad = (4 - normalized.length() % 4) % 4;
        for (int i = 0; i < pad; i++) {
            normalized.append('=');
        }
        try {
            return Base64.getDecoder().decode(normalized.toString());
        } catch (IllegalArgumentException e) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "Base64 解码失败");
        }
    }

    public static String encodeBase64(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }

    // ------------------------------------------------------------------ DEFLATE

    /** raw inflate（zlib header 缺失，nowrap=true），带上限保护。 */
    public static byte[] inflate(byte[] compressed) {
        if (compressed == null || compressed.length == 0) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "SAMLRequest 为空");
        }
        Inflater inflater = new Inflater(true);
        try {
            inflater.setInput(compressed);
            ByteArrayOutputStream out = new ByteArrayOutputStream(Math.max(256, compressed.length * 3));
            byte[] buffer = new byte[CHUNK];
            int total = 0;
            while (!inflater.finished()) {
                if (inflater.needsInput() || inflater.needsDictionary()) {
                    throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "SAMLRequest DEFLATE 数据不完整");
                }
                int read = inflater.inflate(buffer);
                if (read == 0) {
                    throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "SAMLRequest DEFLATE 数据无法解压");
                }
                total += read;
                if (total > SamlConstants.MAX_INFLATED_BYTES) {
                    throw new BizException(ErrorCode.PAYLOAD_TOO_LARGE,
                            "SAMLRequest 解压后超过 " + SamlConstants.MAX_INFLATED_BYTES + " 字节上限");
                }
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        } catch (java.util.zip.DataFormatException e) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "SAMLRequest DEFLATE 解压失败");
        } finally {
            inflater.end();
        }
    }

    /** Redirect 绑定解码：Base64 -> raw inflate -> XML 字节。 */
    public static byte[] decodeRedirect(String encoded) {
        return inflate(decodeBase64(encoded));
    }

    /** POST 绑定解码：Base64 -> XML 字节。 */
    public static byte[] decodePost(String encoded) {
        byte[] raw = decodeBase64(encoded);
        if (raw.length > SamlConstants.MAX_INFLATED_BYTES) {
            throw new BizException(ErrorCode.PAYLOAD_TOO_LARGE, "SAML 消息体超过上限");
        }
        return raw;
    }

    /** raw deflate（nowrap=true）+ Base64，用于 IdP 主动发起的请求（SLO 前通道等）。 */
    public static String deflateAndEncode(byte[] xml) {
        Deflater deflater = new Deflater(Deflater.DEFLATED, true);
        try {
            deflater.setInput(xml);
            deflater.finish();
            ByteArrayOutputStream out = new ByteArrayOutputStream(xml.length / 2 + 64);
            byte[] buffer = new byte[CHUNK];
            while (!deflater.finished()) {
                int written = deflater.deflate(buffer);
                out.write(buffer, 0, written);
            }
            return encodeBase64(out.toByteArray());
        } finally {
            deflater.end();
        }
    }

    public static String utf8(byte[] data) {
        return data == null ? null : new String(data, StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------------ Redirect 查询串

    /**
     * 拼出 HTTP-Redirect 绑定的查询串（不含目标地址与 {@code ?}）。
     *
     * <p>参数顺序按规范固定为 报文 → RelayState → SigAlg → Signature，且
     * {@code Signature} 签的是<b>它自己之前的整段百分号编码原文</b>：先编码、再签名、签名结果再编码。
     * 验签侧（{@link SamlRequestParser#verifyRedirectSignature}）从原始查询串里按同一顺序重建，
     * 因此这里的顺序与「是否提前解码」都是契约的一部分，不得随意调整。</p>
     *
     * @param samlParam          报文参数名，{@code SAMLRequest} 或 {@code SAMLResponse}
     * @param message            未编码的 XML 字节
     * @param relayState         RelayState，可为 null（超过 80 字节时由调用方决定丢弃还是报错）
     * @param signingKey         非 null 时对查询串原文做分离签名；与算法 URI 必须成对出现
     * @param signatureMethodUri XML-DSig 算法 URI，必须落在
     *                           {@link SamlConstants#REDIRECT_SIG_ALGS} 里
     */
    public static String redirectQuery(String samlParam, byte[] message, String relayState,
                                       PrivateKey signingKey, String signatureMethodUri) {
        if (!SamlXmlSupport.hasText(samlParam)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "Redirect 绑定缺少报文参数名");
        }
        if (message == null || message.length == 0) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "Redirect 绑定报文为空");
        }
        boolean keyPresent = signingKey != null;
        boolean algPresent = SamlXmlSupport.hasText(signatureMethodUri);
        if (keyPresent != algPresent) {
            throw new BizException(ErrorCode.CRYPTO_ERROR,
                    "Redirect 绑定的签名私钥与签名算法必须同时提供或同时省略");
        }
        StringBuilder query = new StringBuilder(1024);
        query.append(samlParam).append('=').append(urlEncode(deflateAndEncode(message)));
        if (relayState != null) {
            query.append('&').append(SamlConstants.PARAM_RELAY_STATE).append('=').append(urlEncode(relayState));
        }
        if (!keyPresent) {
            return query.toString();
        }
        if (!SamlConstants.REDIRECT_SIG_ALGS.containsKey(signatureMethodUri)) {
            /*
             * 静默降级成「不签名」会隐藏配置错误：SP/IdP 侧配置的证书正确，
             * 而收到的请求不签名，故障表象与真实原因不一致。签名算法不在白名单里即属配置错误，必须当场报错。
             */
            throw new BizException(ErrorCode.CRYPTO_ERROR,
                    "Redirect 绑定不支持的签名算法: " + signatureMethodUri);
        }
        query.append('&').append(SamlConstants.PARAM_SIG_ALG).append('=').append(urlEncode(signatureMethodUri));
        String signature = SamlXmlSignature.signRedirectContent(
                query.toString().getBytes(StandardCharsets.UTF_8), signingKey, signatureMethodUri);
        query.append('&').append(SamlConstants.PARAM_SIGNATURE).append('=').append(urlEncode(signature));
        return query.toString();
    }

    /**
     * 百分号编码。用 {@link URLEncoder} 而不是手写字白名单：
     * 它把空格编成 {@code +}，而 {@code +} 在查询串里就是空格，收发两侧一致，不影响验签原文。
     */
    public static String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}

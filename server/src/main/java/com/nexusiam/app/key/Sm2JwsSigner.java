package com.nexusiam.app.key;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.util.Base64URL;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.crypto.SmCryptoService;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.util.Collections;
import java.util.Set;

/**
 * 把国密 SM2 接进 Nimbus 的 {@link JWSSigner}：{@code alg=SM2} 的 JWS 由 BouncyCastle 签。
 *
 * <p><b>为什么要自己写一个。</b>Nimbus 只实现 JWA 注册表里的算法，SM2 不在其中；
 * 而本平台的签名密钥可以是 SM2（{@code nxi_signing_key.algorithm = 'SM2'}），
 * JWT 直发又必须「用哪把密钥签就用哪把签发」，不能因为算法特殊就退回 RSA。</p>
 *
 * <p><b>编码约定与验签端逐字对齐。</b>{@code SmCryptoService.sign} 收「待签数据的字符串」、
 * 吐 Base64 的 ASN.1 DER 签名；而 JWS 的第三段是 base64url 的<b>裸字节</b>。
 * 于是这里做两步：把 {@code signingInput}（{@code base64url(header).base64url(payload)}）
 * 按 UTF-8 还原成字符串传入 BC，再把 BC 的 DER 结果从 Base64 解成字节交给 Nimbus。
 * {@code NhiJwtVerifier} 的 SM2 分支走的正是这条路的逆运算（{@code base64Encode(signature)}
 * 再交给 {@code SmCryptoService.verify}），两边任一处改编码都会让验签恒定失败。</p>
 *
 * <p>刻意<b>不实现</b> {@code JWSVerifier}：平台侧验签统一走 JWKS 公钥 + {@code NhiJwtVerifier}，
 * 增加一个仅在进程内可用的验签入口，会使调用方误判 SM2 令牌无法被外部验签。</p>
 */
public class Sm2JwsSigner implements JWSSigner {

    /** SM2 不在 JWA 注册表里，用 {@code parse} 而不是直接 new：Nimbus 对未注册算法名一视同仁。 */
    public static final JWSAlgorithm ALGORITHM = JWSAlgorithm.parse("SM2");

    private final SmCryptoService smCryptoService;
    private final PrivateKey privateKey;
    private final JCAContext jcaContext = new JCAContext();

    public Sm2JwsSigner(SmCryptoService smCryptoService, PrivateKey privateKey) {
        this.smCryptoService = smCryptoService;
        this.privateKey = privateKey;
    }

    @Override
    public Base64URL sign(JWSHeader header, byte[] signingInput) throws JOSEException {
        String data = new String(signingInput, StandardCharsets.UTF_8);
        byte[] der = CodecUtils.base64Decode(smCryptoService.sign(privateKey, data));
        return Base64URL.encode(der);
    }

    @Override
    public Set<JWSAlgorithm> supportedJWSAlgorithms() {
        return Collections.singleton(ALGORITHM);
    }

    @Override
    public JCAContext getJCAContext() {
        return jcaContext;
    }
}

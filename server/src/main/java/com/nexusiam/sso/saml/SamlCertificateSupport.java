package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Date;

/**
 * X.509 证书处理：解析 SP 证书、规范化 PEM、以及在签名密钥没有随附证书时
 * 用该密钥自身的公私钥派生一张自签证书。
 *
 * <p>SAML 元数据的 {@code KeyDescriptor} 与 XML-DSig 的 {@code X509Data} 都要求
 * {@code ds:X509Certificate}（DER 的 Base64）。NexusIAM 的 nxi_signing_key 只存
 * SubjectPublicKeyInfo PEM，certificate_pem 允许为空；这里不生成新密钥对，
 * 只是把已有密钥包装成自签证书，否则 SP 无法验签。</p>
 */
public final class SamlCertificateSupport {

    private static final String BEGIN = "-----BEGIN CERTIFICATE-----";
    private static final String END = "-----END CERTIFICATE-----";
    private static final int LINE = 64;

    private SamlCertificateSupport() {
    }

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    /**
     * 接受 PEM 或纯 Base64 DER，返回规范化 PEM。无法解析成 X.509 就直接拒绝保存，
     * 避免非法数据写进 sp_certificate 后到协议层才暴露。
     */
    public static String normalizePem(String raw) {
        String base64 = stripArmor(raw);
        if (base64.isEmpty()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "证书内容为空");
        }
        StringBuilder wrapped = new StringBuilder(base64.length() + 128);
        wrapped.append(BEGIN).append('\n');
        for (int i = 0; i < base64.length(); i += LINE) {
            wrapped.append(base64, i, Math.min(i + LINE, base64.length())).append('\n');
        }
        wrapped.append(END).append('\n');
        String pem = wrapped.toString();
        parse(pem); // 解析失败即抛错
        return pem;
    }

    public static X509Certificate parse(String pemOrBase64) {
        String base64 = stripArmor(pemOrBase64);
        if (base64.isEmpty()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "证书内容为空");
        }
        byte[] der;
        try {
            der = SamlBindingCodec.decodeBase64(base64);
        } catch (BizException e) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "证书不是合法的 Base64/PEM");
        }
        try {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            return (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(der));
        } catch (Exception e) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "无法解析 X.509 证书: " + SamlXmlSupport.safeMessage(e));
        }
    }

    public static PublicKey publicKey(String pemOrBase64) {
        return parse(pemOrBase64).getPublicKey();
    }

    /**
     * 取用于<b>加密</b>的公钥，并在这里就把「算法用不了」挡掉。
     *
     * <p>断言加密用的是 RSA-OAEP（XML Encryption 1.0 的默认密钥传输算法）。EC 证书走的是
     * ECDH-ES，各家 SP 对参数集的支持并不一致，真发出去只会得到一句「unable to decrypt」。
     * 与其在 SP 侧排半天，不如在保存配置时说清「换 RSA 证书或关掉断言加密」。</p>
     */
    public static PublicKey encryptionPublicKey(X509Certificate certificate) {
        if (certificate == null) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "SP 证书为空，无法加密断言");
        }
        PublicKey key = certificate.getPublicKey();
        String algorithm = key == null ? "" : key.getAlgorithm();
        if (!"RSA".equalsIgnoreCase(algorithm)) {
            throw new BizException(ErrorCode.UNSUPPORTED,
                    "断言加密只支持 RSA 证书（密钥传输算法 RSA-OAEP），当前 SP 证书是 "
                            + (algorithm.isEmpty() ? "未知算法" : algorithm)
                            + "。请改用 RSA 证书，或关闭断言加密改用签名断言 + 全站 TLS");
        }
        return key;
    }

    /** DER -> Base64（不带 armor），用于写入 ds:X509Certificate。 */
    public static String base64Der(X509Certificate certificate) {
        try {
            return SamlBindingCodec.encodeBase64(certificate.getEncoded());
        } catch (Exception e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "证书编码失败: " + SamlXmlSupport.safeMessage(e));
        }
    }

    public static String base64Der(String pemOrBase64) {
        return base64Der(parse(pemOrBase64));
    }

    /**
     * 用已有密钥对生成自签证书（不产生新密钥）。签名算法按密钥类型选择：
     * RSA -> SHA256withRSA，EC -> SHA256withECDSA。SM2 不在 XML-DSig 支持范围内。
     */
    public static String selfSignedPem(KeyPair keyPair, String subjectDn,
                                       LocalDateTime notBefore, LocalDateTime notAfter) {
        String keyAlgorithm = keyPair.getPublic().getAlgorithm();
        String signatureAlgorithm = switch (keyAlgorithm == null ? "" : keyAlgorithm.toUpperCase()) {
            case "RSA" -> "SHA256withRSA";
            case "EC", "ECDSA" -> "SHA256withECDSA";
            default -> throw new BizException(ErrorCode.CRYPTO_ERROR,
                    "签名密钥类型 " + keyAlgorithm + " 无法用于 SAML XML-DSig，仅支持 RSA 与 EC");
        };
        LocalDateTime from = notBefore == null ? LocalDateTime.now().minusDays(1) : notBefore;
        LocalDateTime to = notAfter == null ? from.plusYears(10) : notAfter;
        if (!to.isAfter(from)) {
            to = from.plusYears(10);
        }
        try {
            X500Name subject = new X500Name(subjectDn);
            BigInteger serial = new BigInteger(128, new java.security.SecureRandom());
            JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                    subject, serial,
                    Date.from(from.atZone(ZoneId.systemDefault()).toInstant()),
                    Date.from(to.atZone(ZoneId.systemDefault()).toInstant()),
                    subject, keyPair.getPublic());
            ContentSigner signer = new JcaContentSignerBuilder(signatureAlgorithm)
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .build(keyPair.getPrivate());
            X509Certificate certificate = new JcaX509CertificateConverter()
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .getCertificate(builder.build(signer));
            return normalizePem(SamlBindingCodec.encodeBase64(certificate.getEncoded()));
        } catch (BizException e) {
            throw e;
        } catch (Exception e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "自签证书生成失败: " + SamlXmlSupport.safeMessage(e));
        }
    }

    private static String stripArmor(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(value.length());
        boolean inBody = true;
        for (String line : value.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("-----BEGIN")) {
                inBody = true;
                continue;
            }
            if (trimmed.startsWith("-----END")) {
                inBody = false;
                continue;
            }
            if (inBody && !trimmed.isEmpty()) {
                sb.append(trimmed);
            }
        }
        return sb.toString();
    }
}

package com.nexusiam.crypto;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import org.bouncycastle.asn1.gm.GMNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.engines.SM2Engine;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPrivateKey;
import org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPublicKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECParameterSpec;
import org.bouncycastle.math.ec.ECPoint;
import org.springframework.stereotype.Component;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * 国密算法服务：SM2 签名/验签/加解密，SM3 摘要，SM4 由 DataCryptoService 承担。
 * 用于满足信创与等保 2.0 对国产密码算法的要求。
 */
@Component
public class SmCryptoService {

    private static final X9ECParameters SM2_PARAMS = GMNamedCurves.getByName("sm2p256v1");
    private static final ECDomainParameters DOMAIN = new ECDomainParameters(
            SM2_PARAMS.getCurve(), SM2_PARAMS.getG(), SM2_PARAMS.getN(), SM2_PARAMS.getH());

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public KeyPair generateSm2KeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME);
            generator.initialize(new ECGenParameterSpec("sm2p256v1"), new SecureRandom());
            return generator.generateKeyPair();
        } catch (Exception e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "SM2 密钥生成失败: " + e.getMessage(), e);
        }
    }

    public String sm3Hex(String value) {
        return CodecUtils.hex(sm3(value.getBytes(StandardCharsets.UTF_8)));
    }

    public byte[] sm3(byte[] value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SM3", BouncyCastleProvider.PROVIDER_NAME);
            return digest.digest(value);
        } catch (Exception e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "SM3 计算失败: " + e.getMessage(), e);
        }
    }

    /**
     * SM2 签名，输出 Base64 编码的 ASN.1 DER 签名值。
     */
    public String sign(PrivateKey privateKey, String data) {
        try {
            Signature signature = Signature.getInstance("SM3withSM2", BouncyCastleProvider.PROVIDER_NAME);
            signature.initSign(privateKey);
            signature.update(data.getBytes(StandardCharsets.UTF_8));
            return CodecUtils.base64Encode(signature.sign());
        } catch (Exception e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "SM2 签名失败: " + e.getMessage(), e);
        }
    }

    public boolean verify(PublicKey publicKey, String data, String signatureBase64) {
        try {
            Signature signature = Signature.getInstance("SM3withSM2", BouncyCastleProvider.PROVIDER_NAME);
            signature.initVerify(publicKey);
            signature.update(data.getBytes(StandardCharsets.UTF_8));
            return signature.verify(CodecUtils.base64Decode(signatureBase64));
        } catch (Exception e) {
            return false;
        }
    }

    public String encrypt(PublicKey publicKey, String plaintext) {
        try {
            BCECPublicKey bcKey = (BCECPublicKey) publicKey;
            ECPublicKeyParameters params = new ECPublicKeyParameters(bcKey.getQ(), DOMAIN);
            SM2Engine engine = new SM2Engine(SM2Engine.Mode.C1C3C2);
            engine.init(true, new ParametersWithRandom(params, new SecureRandom()));
            byte[] input = plaintext.getBytes(StandardCharsets.UTF_8);
            return CodecUtils.base64Encode(engine.processBlock(input, 0, input.length));
        } catch (Exception e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "SM2 加密失败: " + e.getMessage(), e);
        }
    }

    public String decrypt(PrivateKey privateKey, String ciphertextBase64) {
        try {
            BCECPrivateKey bcKey = (BCECPrivateKey) privateKey;
            ECPrivateKeyParameters params = new ECPrivateKeyParameters(bcKey.getD(), DOMAIN);
            SM2Engine engine = new SM2Engine(SM2Engine.Mode.C1C3C2);
            engine.init(false, params);
            byte[] input = CodecUtils.base64Decode(ciphertextBase64);
            return new String(engine.processBlock(input, 0, input.length), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "SM2 解密失败: " + e.getMessage(), e);
        }
    }

    public String encodePublicKey(PublicKey publicKey) {
        return CodecUtils.base64Encode(publicKey.getEncoded());
    }

    public String encodePrivateKey(PrivateKey privateKey) {
        return CodecUtils.base64Encode(privateKey.getEncoded());
    }

    public PublicKey decodePublicKey(String base64) {
        try {
            return KeyFactory.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME)
                    .generatePublic(new X509EncodedKeySpec(CodecUtils.base64Decode(base64)));
        } catch (Exception e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "SM2 公钥解析失败: " + e.getMessage(), e);
        }
    }

    public PrivateKey decodePrivateKey(String base64) {
        try {
            return KeyFactory.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME)
                    .generatePrivate(new PKCS8EncodedKeySpec(CodecUtils.base64Decode(base64)));
        } catch (Exception e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "SM2 私钥解析失败: " + e.getMessage(), e);
        }
    }

    /** 将 SM2 公钥导出为未压缩点（04||X||Y）十六进制，便于与非 Java 生态互通。 */
    public String publicKeyToHexPoint(PublicKey publicKey) {
        BCECPublicKey bcKey = (BCECPublicKey) publicKey;
        ECParameterSpec spec = bcKey.getParameters();
        ECPoint point = bcKey.getQ();
        return CodecUtils.hex(point.getEncoded(false));
    }

    public BigInteger privateKeyToD(PrivateKey privateKey) {
        return ((BCECPrivateKey) privateKey).getD();
    }
}

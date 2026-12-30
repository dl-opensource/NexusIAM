package com.nexusiam.sync.service;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.sync.SyncConstants;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 键值型 config JSON 里凭据字段的加密、脱敏与合并。
 *
 * <p>凡是把连接参数写进一个 JSON 列的地方都复用它，不各写一套：
 * {@code nxi_id_source.config}（{@code SyncEngine.toSourceConfig} 解密）、
 * {@code nxi_upstream_idp.config}（{@code UpstreamIdpService}）、
 * {@code nxi_app.provisioning_config}（{@code AppProvisioningService} 向下游 SCIM 端点推送时解密）。</p>
 *
 * <p>三条不可让步的规则：</p>
 * <ol>
 *   <li><b>落库加密</b>：命中 {@link SyncConstants#SENSITIVE_CONFIG_KEYS} 或键名带
 *       password/secret/token/credential 的字符串值一律经 {@link DataCryptoService} 加密；</li>
 *   <li><b>出参脱敏</b>：任何返回给前端的 config 都先过 {@link #maskTree}，凭据值只留掩码，
 *       密文本身也不外泄（密文能配合密钥离线爆破，且会暴露主密钥 ID）；</li>
 *   <li><b>更新时不被掩码覆盖</b>：前端把详情页拿到的 {@value #MASK} 原样回传是常态，
 *       {@link #mergeSecrets} 会把这类值还原成库里已有的密文，避免把掩码字符串当成新口令存进去。</li>
 * </ol>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SourceConfigSecrets {

    /** 脱敏占位符。前端回传该值即表示「凭据不变」。 */
    public static final String MASK = "******";

    /** {@code nxi_id_source.webhook_secret} 列宽。 */
    private static final int WEBHOOK_SECRET_COLUMN_WIDTH = 128;

    /** 键名里出现这些片段即视为凭据，覆盖 SENSITIVE_CONFIG_KEYS 未枚举到的写法。 */
    private static final List<String> SENSITIVE_FRAGMENTS =
            List.of("password", "passwd", "secret", "token", "credential", "privatekey", "apikey", "api_key");

    private final DataCryptoService dataCryptoService;

    /** 该配置键是否承载凭据。大小写不敏感，同时匹配精确名单与键名片段。 */
    public static boolean isSensitiveKey(String key) {
        if (key == null || key.isBlank()) {
            return false;
        }
        String trimmed = key.trim();
        if (SyncConstants.SENSITIVE_CONFIG_KEYS.contains(trimmed)) {
            return true;
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        for (String fragment : SENSITIVE_FRAGMENTS) {
            if (lower.contains(fragment)) {
                return true;
            }
        }
        return false;
    }

    /**
     * 深度加密 config 树里的凭据值。已经是密文的值原样保留
     * （{@link DataCryptoService#encrypt} 对密文是幂等的），非字符串值不动。
     */
    public Map<String, Object> encryptTree(long tenantId, Map<String, Object> config) {
        Map<String, Object> result = new LinkedHashMap<>();
        if (config == null) {
            return result;
        }
        config.forEach((key, value) -> result.put(key, encryptValue(tenantId, key, value)));
        return result;
    }

    @SuppressWarnings("unchecked")
    private Object encryptValue(long tenantId, String key, Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> nested = new LinkedHashMap<>();
            ((Map<String, Object>) map).forEach((name, item) -> nested.put(name, encryptValue(tenantId, name, item)));
            return nested;
        }
        if (value instanceof List<?> list) {
            // 列表里的元素没有键名可判定，只有当外层键本身是凭据键时才逐项加密
            List<Object> items = new ArrayList<>(list.size());
            for (Object item : list) {
                items.add(isSensitiveKey(key) && item instanceof String text && !text.isBlank()
                        ? dataCryptoService.encrypt(tenantId, text)
                        : item);
            }
            return items;
        }
        if (value instanceof String text && isSensitiveKey(key) && !text.isBlank()) {
            return dataCryptoService.encrypt(tenantId, text);
        }
        return value;
    }

    /**
     * 深度解密 config 树，得到连接器可直接使用的明文配置。
     *
     * <p>{@link DataCryptoService#decrypt} 对非密文是空操作，因此同一个方法既能处理
     * 库里已加密的 config，也能处理用户在「保存前测试」里直接填的明文——不需要调用方区分。</p>
     *
     * <p>返回值只在连接期存在于内存：不落日志、不进审计明细、不返回前端。</p>
     */
    public Map<String, Object> decryptTree(Map<String, Object> config) {
        Map<String, Object> result = new LinkedHashMap<>();
        if (config == null) {
            return result;
        }
        config.forEach((key, value) -> result.put(key, decryptValue(key, value)));
        return result;
    }

    @SuppressWarnings("unchecked")
    private Object decryptValue(String key, Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> nested = new LinkedHashMap<>();
            ((Map<String, Object>) map).forEach((name, item) -> nested.put(name, decryptValue(name, item)));
            return nested;
        }
        if (value instanceof List<?> list) {
            List<Object> items = new ArrayList<>(list.size());
            for (Object item : list) {
                items.add(isSensitiveKey(key) && item instanceof String text && !text.isBlank()
                        ? dataCryptoService.decrypt(text)
                        : item);
            }
            return items;
        }
        if (value instanceof String text && isSensitiveKey(key) && !text.isBlank()) {
            return dataCryptoService.decrypt(text);
        }
        return value;
    }

    /** 深度脱敏：凭据键的值替换为 {@value #MASK}，空值直接去掉，非凭据键原样保留。 */
    public Map<String, Object> maskTree(Map<String, Object> config) {
        Map<String, Object> result = new LinkedHashMap<>();
        if (config == null) {
            return result;
        }
        config.forEach((key, value) -> {
            Object masked = maskValue(key, value);
            if (masked != null) {
                result.put(key, masked);
            }
        });
        return result;
    }

    @SuppressWarnings("unchecked")
    private Object maskValue(String key, Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> nested = new LinkedHashMap<>();
            ((Map<String, Object>) map).forEach((name, item) -> {
                Object masked = maskValue(name, item);
                if (masked != null) {
                    nested.put(name, masked);
                }
            });
            return nested;
        }
        if (value instanceof List<?> list) {
            if (!isSensitiveKey(key)) {
                return list;
            }
            return list.stream().anyMatch(item -> item != null && !String.valueOf(item).isBlank())
                    ? MASK
                    : null;
        }
        if (!isSensitiveKey(key)) {
            return value;
        }
        return value == null || String.valueOf(value).isBlank() ? null : MASK;
    }

    /**
     * 把用户提交的 config 与库里已有的 config 合并，只处理凭据键：
     * 提交值为空或就是掩码时沿用旧值（密文），否则采用新提交的明文，交给 {@link #encryptTree} 加密。
     */
    public Map<String, Object> mergeSecrets(Map<String, Object> incoming, Map<String, Object> existing) {
        Map<String, Object> merged = new LinkedHashMap<>();
        if (incoming != null) {
            merged.putAll(incoming);
        }
        if (existing == null || existing.isEmpty()) {
            return merged;
        }
        existing.forEach((key, oldValue) -> {
            if (!isSensitiveKey(key)) {
                return;
            }
            Object newValue = merged.get(key);
            if (isMaskedOrBlank(newValue)) {
                if (oldValue != null && !String.valueOf(oldValue).isBlank()) {
                    merged.put(key, oldValue);
                } else {
                    merged.remove(key);
                }
            }
        });
        // 提交里带掩码、而库里从未存过该凭据：掩码不是合法口令，直接删掉让必填校验去报错
        merged.entrySet().removeIf(entry -> isSensitiveKey(entry.getKey()) && isMask(entry.getValue()));
        return merged;
    }

    private boolean isMaskedOrBlank(Object value) {
        return value == null || String.valueOf(value).isBlank() || isMask(value);
    }

    private boolean isMask(Object value) {
        return value instanceof String text && MASK.equals(text.trim());
    }

    /**
     * 加密 {@code webhook_secret} 列的值。
     *
     * <p>该列宽 128，密文（{@code v1:{alg}:{keyId}:{base64}}）可能超宽，
     * 因此这里显式校验长度并给出可操作的中文报错，而不是让 MySQL 截断出半条密文——
     * 截断后的密文永远解不开，回调验签会静默全部失败。</p>
     */
    public String encryptWebhookSecret(long tenantId, String plaintext) {
        if (plaintext == null || plaintext.isBlank()) {
            return null;
        }
        String encrypted = dataCryptoService.encrypt(tenantId, plaintext.trim());
        if (encrypted != null && encrypted.length() > WEBHOOK_SECRET_COLUMN_WIDTH) {
            throw new BizException(ErrorCode.BAD_REQUEST, "webhookSecret 过长，加密后超过列宽 "
                    + WEBHOOK_SECRET_COLUMN_WIDTH + " 字符，请缩短后重试");
        }
        return encrypted;
    }

    /**
     * 解密 {@code webhook_secret} 列，得到入站回调验签用的明文密钥。
     *
     * <p>与 {@link #decryptTree} 同一口径：{@link DataCryptoService#decrypt} 按密文里的 keyId 取 DEK，
     * <b>不看当前租户上下文</b>，因此回调这种没有登录主体、租户要靠源行反查的入口也能解开；
     * 对非密文是空操作，历史上明文落库的行仍可用。</p>
     *
     * <p>掩码与空值一律返回 {@code null}，绝不把 {@value #MASK} 当密钥返回：它是出参脱敏的占位符，
     * 用它做 HMAC key 会使验签流程照常执行却永远验不过任何真实签名。调用方必须把 {@code null}
     * 当成「未配置密钥」并 fail-closed 拒绝，而不是回落成「没密钥就放行」。</p>
     *
     * <p>返回值只在验签那一刻存在于内存：不落日志、不进审计明细、不返回前端。</p>
     */
    public String decryptWebhookSecret(String stored) {
        if (isMaskedOrBlank(stored)) {
            return null;
        }
        return dataCryptoService.decrypt(stored);
    }

    /** 回传的 webhookSecret 是掩码或空时表示「不修改」，返回 {@code null} 让调用方跳过该列。 */
    public boolean isUnchangedSecret(String value) {
        return isMaskedOrBlank(value);
    }
}

package com.nexusiam.sso.saml;

import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.identity.principal.UserPrincipal;

import java.nio.charset.StandardCharsets;

/**
 * NameID 解析。
 *
 * <p>四种格式全部真实现：</p>
 * <ul>
 *   <li><b>unspecified</b>：用户名；</li>
 *   <li><b>emailAddress</b>：用户邮箱，缺失即拒绝（不得以用户名充当邮箱格式）；</li>
 *   <li><b>persistent</b>：SHA-256(tenantId | userId | spEntityId) 的十六进制串。
 *       不可逆、按 SP 隔离 —— 同一个用户在两个 SP 拿到的是完全不同的值，无法跨 SP 关联；</li>
 *   <li><b>transient</b>：每次签发的一次性随机值，不携带任何稳定标识。</li>
 * </ul>
 */
public final class SamlNameIdResolver {

    /** persistent NameID 的派生输入分隔符，选一个不可能出现在 entityID 里的字符。 */
    private static final String SEPARATOR = "\u0000";

    private SamlNameIdResolver() {
    }

    public record ResolvedNameId(String value, String format) {
    }

    /**
     * @param requestedFormat AuthnRequest 的 NameIDPolicy/@Format，可能为 null
     */
    public static ResolvedNameId resolve(UserPrincipal principal, SamlSpEntity sp, String requestedFormat) {
        if (principal == null) {
            throw SamlProtocolException.requester(SamlConstants.STATUS_UNKNOWN_PRINCIPAL, "会话主体缺失");
        }
        String configured = SamlXmlSupport.emptyToNull(sp.getNameIdFormat());
        String format = SamlXmlSupport.emptyToNull(requestedFormat) != null
                ? SamlXmlSupport.emptyToNull(requestedFormat) : configured;
        if (format == null) {
            format = SamlConstants.NAMEID_UNSPECIFIED;
        }
        if (!SamlConstants.NAMEID_FORMAT_SET.contains(format)) {
            throw SamlProtocolException.requester(SamlConstants.STATUS_INVALID_NAMEID_POLICY,
                    "SP 要求的 NameID 格式不受支持: " + format);
        }
        String value = switch (format) {
            case SamlConstants.NAMEID_EMAIL -> emailAddress(principal);
            case SamlConstants.NAMEID_PERSISTENT -> persistentId(principal, sp);
            case SamlConstants.NAMEID_TRANSIENT -> transientId();
            default -> unspecified(principal);
        };
        if (!SamlXmlSupport.hasText(value)) {
            throw SamlProtocolException.requester(SamlConstants.STATUS_INVALID_NAMEID_POLICY,
                    "无法为格式 " + format + " 生成 NameID");
        }
        return new ResolvedNameId(value, format);
    }

    private static String unspecified(UserPrincipal principal) {
        return SamlXmlSupport.hasText(principal.getUsername())
                ? principal.getUsername() : String.valueOf(principal.getId());
    }

    private static String emailAddress(UserPrincipal principal) {
        String email = SamlXmlSupport.emptyToNull(principal.getEmail());
        if (email == null) {
            throw SamlProtocolException.requester(SamlConstants.STATUS_INVALID_NAMEID_POLICY,
                    "SP 要求 emailAddress 格式的 NameID，但该用户没有邮箱地址");
        }
        return email;
    }

    /**
     * 稳定的成对标识：租户 + 用户 + SP entityID 的 SHA-256。
     * 不含用户名等可逆信息，SP 之间互不相同，且同一用户在同一 SP 上恒定。
     */
    public static String persistentId(UserPrincipal principal, SamlSpEntity sp) {
        long tenantId = principal.getTenantId() == null ? 0L : principal.getTenantId();
        String raw = tenantId + SEPARATOR + principal.getId() + SEPARATOR + sp.getEntityId();
        byte[] digest = CodecUtils.sha256(raw.getBytes(StandardCharsets.UTF_8));
        return CodecUtils.hex(digest);
    }

    private static String transientId() {
        return "_" + CodecUtils.uuid().replace("-", "");
    }
}

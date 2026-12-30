package com.nexusiam.sync.connector;

import com.nexusiam.sync.SyncConstants;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import javax.naming.Context;
import java.time.Instant;
import java.util.Hashtable;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Active Directory 连接器。在通用 LDAP 能力之上叠加 AD 专有语义：
 *
 * <ul>
 *   <li>objectGUID 二进制解码为带横线 GUID，作为跨域稳定的外部 ID；</li>
 *   <li>userAccountControl 第 2 位（ACCOUNTDISABLE）→ 用户状态 SUSPENDED；</li>
 *   <li>memberOf 解析为用户组外部标识；</li>
 *   <li>uSNChanged 作为增量水位，AD 分页控件使用 1.2.840.113556.1.4.319；</li>
 *   <li>默认过滤器 (&amp;(objectCategory=person)(objectClass=user))，自动排除计算机账号。</li>
 * </ul>
 */
@Slf4j
@Component
public class AdConnector extends LdapConnector {

    public static final String DEFAULT_AD_USER_FILTER = "(&(objectCategory=person)(objectClass=user))";
    /** userAccountControl 中的 ACCOUNTDISABLE 位 */
    public static final int UAC_ACCOUNTDISABLE = 0x0002;
    /** userAccountControl 中的 LOCKOUT 位 */
    public static final int UAC_LOCKOUT = 0x0010;

    private static final List<String> AD_BINARY_ATTRIBUTES = List.of("objectGUID", "objectSid");

    @Override
    public String type() {
        return SyncConstants.TYPE_AD;
    }

    @Override
    public ConnectorCapabilities capabilities() {
        return new ConnectorCapabilities(true, true, true, false, false, false, true);
    }

    @Override
    protected String userFilter(SourceConfig cfg) {
        return cfg.str("userFilter", DEFAULT_AD_USER_FILTER);
    }

    @Override
    protected String incrementalAttribute() {
        return "uSNChanged";
    }

    /** AD 的增量过滤器只能用 uSNChanged 数值水位；无水位时返回 null，等价于全量。 */
    @Override
    protected String incrementalFilter(SourceConfig cfg, Instant since) {
        long usn = parseUsn(cfg.getWatermark());
        if (usn <= 0) {
            log.debug("AD 身份源 {} 尚无 uSNChanged 水位，本次执行全量拉取", cfg.getSourceId());
            return null;
        }
        return "(" + incrementalAttribute() + ">=" + usn + ")";
    }

    @Override
    protected String orgIncrementalFilter(SourceConfig cfg, Instant since) {
        return null;
    }

    /** AD 状态判定：userAccountControl 位运算优先，未返回该属性时回落到通用逻辑。 */
    @Override
    protected String resolveStatus(SourceConfig cfg, Map<String, Object> raw) {
        Object uac = lookupIgnoreCase(raw, cfg.str("accountControlAttribute", "userAccountControl"));
        if (uac == null) {
            return super.resolveStatus(cfg, raw);
        }
        Integer flags = toFlags(uac);
        if (flags == null) {
            return super.resolveStatus(cfg, raw);
        }
        if ((flags & UAC_ACCOUNTDISABLE) != 0) {
            return "SUSPENDED";
        }
        if (cfg.boolVal("treatLockoutAsSuspended", false) && (flags & UAC_LOCKOUT) != 0) {
            return "LOCKED";
        }
        return "ACTIVE";
    }

    @Override
    protected Set<String> binaryAttributes(SourceConfig cfg) {
        Set<String> binary = new LinkedHashSet<>(super.binaryAttributes(cfg));
        binary.addAll(AD_BINARY_ATTRIBUTES);
        return binary;
    }

    @Override
    protected Hashtable<String, Object> buildEnv(SourceConfig cfg) {
        Hashtable<String, Object> env = super.buildEnv(cfg);
        // AD 在搜索域根时会返回 referral，默认跟随；跨域只读场景可显式配置 ignore
        env.put(Context.REFERRAL, cfg.str("referral", "follow"));
        return env;
    }

    private Integer toFlags(Object uac) {
        String text = String.valueOf(uac).trim();
        if (text.isEmpty()) {
            return null;
        }
        try {
            return Integer.parseInt(text);
        } catch (NumberFormatException e) {
            log.debug("无法解析 userAccountControl 值 {}", text);
            return null;
        }
    }

    private long parseUsn(String watermark) {
        if (watermark == null || watermark.isBlank()) {
            return 0L;
        }
        String text = watermark.trim();
        if (!text.chars().allMatch(Character::isDigit)) {
            return 0L;
        }
        try {
            return Long.parseLong(text);
        } catch (NumberFormatException e) {
            return 0L;
        }
    }
}

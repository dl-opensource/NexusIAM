package com.nexusiam.sso.cas.support;

/**
 * CAS 协议版本。版本决定校验端点与响应体形态：
 * <ul>
 *   <li>1.0 —— {@code /cas/validate}，纯文本 {@code yes\nuser\n} / {@code no\n\n}</li>
 *   <li>2.0 —— {@code /cas/serviceValidate}，XML，无属性块</li>
 *   <li>3.0 —— {@code /cas/p3/serviceValidate}，XML，含 {@code <cas:attributes>}</li>
 * </ul>
 * 注意：响应格式始终由被调用的端点决定，配置版本只用于管理侧提示与审计标记。
 */
public enum CasProtocolVersion {

    V1_0("1.0", false),
    V2_0("2.0", false),
    V3_0("3.0", true);

    private final String code;
    private final boolean supportsAttributes;

    CasProtocolVersion(String code, boolean supportsAttributes) {
        this.code = code;
        this.supportsAttributes = supportsAttributes;
    }

    public String code() {
        return code;
    }

    public boolean supportsAttributes() {
        return supportsAttributes;
    }

    /** 解析配置值，无法识别时回落到 3.0（默认版本，与 DDL 默认值一致）。 */
    public static CasProtocolVersion parse(String value) {
        if (value == null) {
            return V3_0;
        }
        String normalized = value.trim();
        for (CasProtocolVersion version : values()) {
            if (version.code.equals(normalized)) {
                return version;
            }
        }
        return V3_0;
    }

    public static boolean isValid(String value) {
        if (value == null) {
            return false;
        }
        String normalized = value.trim();
        for (CasProtocolVersion version : values()) {
            if (version.code.equals(normalized)) {
                return true;
            }
        }
        return false;
    }
}

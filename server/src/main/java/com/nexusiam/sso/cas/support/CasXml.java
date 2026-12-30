package com.nexusiam.sso.cas.support;

import java.util.List;
import java.util.Map;

/**
 * CAS 校验响应 XML 构造器。所有来自用户/属性的文本都经过 {@link #escape(String)} 转义，
 * 属性名同样转义（属性名来自管理员配置的白名单，仍按不可信输入处理）。
 */
public final class CasXml {

    /** CAS 2.0/3.0 规范命名空间 */
    public static final String CAS_NAMESPACE = "http://www.yale.edu/tp/cas";

    private static final String XML_DECLARATION = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";

    private CasXml() {
    }

    /**
     * XML 文本转义，同时剔除 XML 1.0 不允许的控制字符。
     */
    public static String escape(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(value.length() + 16);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&apos;");
                default -> {
                    if (isXmlChar(c)) {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    /** XML 1.0 合法字符：#x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] */
    private static boolean isXmlChar(char c) {
        return c == 0x9 || c == 0xA || c == 0xD
                || (c >= 0x20 && c <= 0xD7FF)
                || (c >= 0xE000 && c <= 0xFFFD);
    }

    /**
     * 校验失败响应。HTTP 状态保持 200，错误码由 XML 承载。
     */
    public static String failure(String code, String description) {
        StringBuilder sb = new StringBuilder(256);
        sb.append(XML_DECLARATION)
                .append("<cas:serviceResponse xmlns:cas='").append(CAS_NAMESPACE).append("'>\n")
                .append("  <cas:authenticationFailure code=\"").append(escape(code)).append("\">")
                .append(escape(description))
                .append("</cas:authenticationFailure>\n")
                .append("</cas:serviceResponse>\n");
        return sb.toString();
    }

    /**
     * 校验成功响应。
     *
     * @param user              认证主体名
     * @param pgtIou            代理授权票据的 IOU，非空时输出 {@code <cas:proxyGrantingTicket>}
     * @param proxies           代理链（PT 校验时输出 {@code <cas:proxies>}），可为 null
     * @param includeAttributes 是否输出属性块：仅 CAS 3.0 端点为 true
     * @param attributes        已按白名单过滤并完成桥接改名的属性，多值属性输出多个同名元素
     */
    public static String success(String user, String pgtIou, List<String> proxies,
                                 boolean includeAttributes, Map<String, List<String>> attributes) {
        StringBuilder sb = new StringBuilder(512);
        sb.append(XML_DECLARATION)
                .append("<cas:serviceResponse xmlns:cas='").append(CAS_NAMESPACE).append("'>\n")
                .append("  <cas:authenticationSuccess>\n")
                .append("    <cas:user>").append(escape(user)).append("</cas:user>\n");
        if (pgtIou != null && !pgtIou.isBlank()) {
            sb.append("    <cas:proxyGrantingTicket>").append(escape(pgtIou))
                    .append("</cas:proxyGrantingTicket>\n");
        }
        if (proxies != null && !proxies.isEmpty()) {
            sb.append("    <cas:proxies>\n");
            for (String proxy : proxies) {
                sb.append("      <cas:proxy>").append(escape(proxy)).append("</cas:proxy>\n");
            }
            sb.append("    </cas:proxies>\n");
        }
        if (includeAttributes && attributes != null && !attributes.isEmpty()) {
            sb.append("    <cas:attributes>\n");
            for (Map.Entry<String, List<String>> entry : attributes.entrySet()) {
                String name = escape(entry.getKey());
                List<String> values = entry.getValue();
                if (values == null || values.isEmpty()) {
                    sb.append("      <cas:").append(name).append("/>\n");
                    continue;
                }
                for (String value : values) {
                    sb.append("      <cas:").append(name).append(">")
                            .append(escape(value))
                            .append("</cas:").append(name).append(">\n");
                }
            }
            sb.append("    </cas:attributes>\n");
        }
        sb.append("  </cas:authenticationSuccess>\n")
                .append("</cas:serviceResponse>\n");
        return sb.toString();
    }

    /**
     * {@code /cas/proxy} 签发代理票据成功的响应体。
     */
    public static String proxySuccess(String proxyTicket) {
        return XML_DECLARATION
                + "<cas:serviceResponse xmlns:cas='" + CAS_NAMESPACE + "'>\n"
                + "  <cas:proxySuccess>\n"
                + "    <cas:proxyTicket>" + escape(proxyTicket) + "</cas:proxyTicket>\n"
                + "  </cas:proxySuccess>\n"
                + "</cas:serviceResponse>\n";
    }

    /**
     * CAS 1.0 纯文本校验响应。成功 {@code yes\n<username>\n}，失败 {@code no\n\n}。
     */
    public static String validateV1(String user) {
        if (user == null || user.isBlank()) {
            return "no\n\n";
        }
        return "yes\n" + stripNewlines(user) + "\n";
    }

    /** CAS 1.0 无转义机制，用户名里的换行会破坏报文结构，必须剔除。 */
    public static String stripNewlines(String value) {
        return value == null ? "" : value.replace("\r", "").replace("\n", "");
    }

    /**
     * 单点登出 back-channel 报文。CAS 的 SLO 复用 SAML 2.0 LogoutRequest 承载会话标识。
     *
     * @param sessionId 会话索引（CAS 客户端据此定位本地会话）
     * @param issuedAt  ISO8601 时间戳
     */
    public static String logoutRequest(String sessionId, String issuedAt) {
        return "<samlp:LogoutRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
                + "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" "
                + "ID=\"" + escape(sessionId) + "\" Version=\"2.0\" IssueInstant=\"" + escape(issuedAt) + "\">"
                + "<saml:NameID>@NOT_USED@</saml:NameID>"
                + "<samlp:SessionIndex>" + escape(sessionId) + "</samlp:SessionIndex>"
                + "</samlp:LogoutRequest>";
    }
}

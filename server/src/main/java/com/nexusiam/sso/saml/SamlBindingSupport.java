package com.nexusiam.sso.saml;

/**
 * HTTP-POST 绑定投递与协议错误页。
 *
 * <p>自动提交表单里的 acsUrl 与 RelayState 都来自 SP（或 SP 提交的请求参数），
 * 属于完全可控输入，任何一处漏掉 HTML 转义就是一个反射型 XSS。</p>
 */
public final class SamlBindingSupport {

    private SamlBindingSupport() {
    }

    /**
     * 生成 HTTP-POST 绑定的自动提交表单（IdP 向 SP 回送断言）。
     *
     * @param acsUrl      SP 注册的 AssertionConsumerService URL
     * @param samlResponseBase64 整个 Response XML 的 Base64
     * @param relayState  RelayState，可为 null
     */
    public static String postBindingForm(String acsUrl, String samlResponseBase64, String relayState) {
        return postBindingForm(SamlConstants.PARAM_SAML_RESPONSE, acsUrl, samlResponseBase64,
                relayState, "正在跳转到应用");
    }

    /**
     * 自动提交表单的统一构造。
     *
     * <p>字段名必须是参数而不是硬编码：同一个表单壳子在两个方向上都要用——
     * 作为 IdP 回断言时字段叫 {@code SAMLResponse}，作为 SP 发请求时字段叫 {@code SAMLRequest}。
     * 维护两份表单的后果是其中一份漏掉转义，而这两处的输入都是外部可控的 URL。</p>
     *
     * @param fieldName     报文字段名，SAMLRequest 或 SAMLResponse
     * @param targetUrl     投递地址（SP 的 ACS，或上游 IdP 的 SSO 地址）
     * @param base64Message Base64 后的报文
     * @param relayState    RelayState，可为 null
     * @param title         页面标题，同时是 noscript 提示的场景描述
     */
    public static String postBindingForm(String fieldName, String targetUrl, String base64Message,
                                         String relayState, String title) {
        String action = SamlXmlSupport.escapeHtml(targetUrl);
        String message = SamlXmlSupport.escapeHtml(base64Message);
        String pageTip = SamlXmlSupport.hasText(title) ? title : "正在跳转";
        StringBuilder html = new StringBuilder(message.length() + 512);
        html.append("<!DOCTYPE html>\n")
                .append("<html lang=\"zh-CN\">\n<head>\n")
                .append("<meta charset=\"UTF-8\">\n")
                .append("<meta name=\"referrer\" content=\"no-referrer\">\n")
                .append("<title>").append(SamlXmlSupport.escapeHtml(pageTip)).append("</title>\n")
                .append("</head>\n<body onload=\"document.forms['saml-post'].submit();\">\n")
                .append("<form id=\"saml-post\" method=\"POST\" action=\"").append(action).append("\">\n")
                .append("<input type=\"hidden\" name=\"")
                .append(SamlXmlSupport.escapeHtml(fieldName))
                .append("\" value=\"").append(message).append("\">\n");
        if (relayState != null) {
            html.append("<input type=\"hidden\" name=\"RelayState\" value=\"")
                    .append(SamlXmlSupport.escapeHtml(relayState)).append("\">\n");
        }
        html.append("<noscript>\n<p>浏览器已禁用 JavaScript，请点击下方按钮继续登录。</p>\n")
                .append("<button type=\"submit\">继续</button>\n</noscript>\n")
                .append("</form>\n</body>\n</html>\n");
        return html.toString();
    }

    /**
     * 协议层可读错误页。用于连 SP 都定位不到的场景（entityID 未注册、签名验不过、
     * 请求体损坏），此时无法回一个 SP 能解析的错误 Response，只能给人看。
     */
    public static String errorPage(String title, String message, String detail) {
        return "<!DOCTYPE html>\n"
                + "<html lang=\"zh-CN\">\n<head>\n<meta charset=\"UTF-8\">\n"
                + "<title>" + SamlXmlSupport.escapeHtml(title) + "</title>\n"
                + "<style>body{font-family:system-ui,-apple-system,'Segoe UI',Roboto,'Helvetica Neue',Arial,"
                + "'PingFang SC','Microsoft YaHei',sans-serif;background:#f5f6f8;color:#1f2329;margin:0;"
                + "padding:48px 16px;} .card{max-width:640px;margin:0 auto;background:#fff;border:1px solid #e5e6eb;"
                + "border-radius:8px;padding:32px;} h1{font-size:20px;margin:0 0 12px;} p{font-size:14px;"
                + "line-height:1.7;margin:8px 0;color:#4e5969;} code{background:#f2f3f5;padding:2px 6px;"
                + "border-radius:4px;font-size:13px;word-break:break-all;}</style>\n"
                + "</head>\n<body>\n<div class=\"card\">\n"
                + "<h1>" + SamlXmlSupport.escapeHtml(title) + "</h1>\n"
                + "<p>" + SamlXmlSupport.escapeHtml(message) + "</p>\n"
                + (SamlXmlSupport.hasText(detail)
                        ? "<p>技术细节：<code>" + SamlXmlSupport.escapeHtml(detail) + "</code></p>\n" : "")
                + "<p>如需协助，请联系管理员并提供上述信息。</p>\n"
                + "</div>\n</body>\n</html>\n";
    }

    /**
     * Artifact 绑定的明确失败提示。当前版本没有 ArtifactResolutionService，
     * 返回成功会使 SP 停在 artifact 解析阶段，因此此处直接说明不支持。
     */
    public static String artifactUnsupportedPage(String entityId) {
        return errorPage("SAML Artifact 绑定未启用",
                "该 SP 配置的 ACS 绑定为 ARTIFACT，但当前 IdP 没有部署 ArtifactResolutionService（SOAP 端点），"
                        + "无法完成 artifact 换取断言。请把该 SP 的 acsBinding 改为 POST。",
                entityId == null ? null : "entityID=" + entityId);
    }
}

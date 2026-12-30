package com.nexusiam.sso.federation.service;

/**
 * 联邦登录端点的人读 HTML 页面。
 *
 * <p>协议端点没有 JSON 错误通道：浏览器直接渲染响应，返回 R&lt;T&gt; 无法阅读。
 * 因此出错时一律返回可读 HTML，并且<b>绝不重定向到未通过白名单校验的 URL</b>（开放重定向）。</p>
 *
 * <p>所有回显内容一律 HTML 转义——上游给的 {@code displayName} 与 {@code email} 是外部可控字符串，
 * 不转义即构成反射型 XSS，且落点位于登录链路上。</p>
 *
 * <p>视觉与 {@code CasHtmlPages}、{@code SamlBindingSupport} 保持同一套灰阶，
 * 使三个协议界面呈现同一产品风格。</p>
 */
public final class FederationHtmlPages {

    private static final String STYLE = """
            <style>
            body{margin:0;padding:48px 16px;background:#f5f6f8;color:#1f2329;
                 font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",
                 "PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;}
            .card{max-width:520px;margin:0 auto;background:#fff;border:1px solid #e5e6eb;
                  border-radius:8px;padding:32px;box-shadow:0 1px 3px rgba(0,0,0,.06);}
            h1{font-size:20px;margin:0 0 12px;}
            p{font-size:14px;line-height:1.7;margin:8px 0;color:#4e5969;}
            code{background:#f2f3f5;border:1px solid #e5e6eb;border-radius:4px;padding:1px 6px;
                 font-size:13px;word-break:break-all;color:#c0392b;}
            .tag{display:inline-block;font-size:12px;color:#86909c;margin-top:20px;}
            .who{border:1px solid #e5e6eb;border-radius:6px;background:#fafafa;
                 padding:12px 14px;margin:16px 0;font-size:13px;line-height:1.8;color:#1f2329;}
            .who b{color:#1f2329;}
            .err{border:1px solid #f5c6c6;background:#fdf3f3;color:#a8322d;border-radius:6px;
                 padding:10px 14px;margin:16px 0;font-size:13px;line-height:1.6;}
            label{display:block;font-size:13px;color:#4e5969;margin:16px 0 6px;}
            input[type=text],input[type=password]{width:100%;box-sizing:border-box;padding:9px 11px;
                 font-size:14px;border:1px solid #d9d9d9;border-radius:6px;background:#fff;color:#1f2329;}
            input:focus{outline:none;border-color:#1f2329;}
            button{margin-top:22px;width:100%;padding:10px 0;font-size:14px;border:1px solid #1f2329;
                 border-radius:6px;background:#1f2329;color:#fff;cursor:pointer;}
            button:hover{background:#000;}
            a{color:#1f2329;}
            </style>
            """;

    private FederationHtmlPages() {
    }

    /**
     * {@code FIRST_LOGIN_MANUAL} 策略下的账号认领表单。
     *
     * <p>表单直接 POST 到 {@code /sso/upstream/link}（{@code /sso/**} 已在 CSRF_IGNORED 中）。
     * {@code linkToken} 是回调流程签发的一次性令牌，里面绑死了「哪个上游、哪个外部标识、哪个租户」，
     * 因此用户只能把<b>这一个</b>上游身份认领到<b>自己</b>输入口令证明拥有的账号上。</p>
     *
     * @param errorMessage 上一次提交失败的原因，首次渲染为 null
     * @param attemptsLeft 剩余可尝试次数，用于在口令连续错误时给出明确预期
     */
    public static String claimPage(String idpName, String providerType, String displayName, String email,
                                   String linkToken, String errorMessage, int attemptsLeft) {
        StringBuilder body = new StringBuilder();
        body.append("<h1>关联你的平台账号</h1>\n");
        body.append("<p>你已通过 <b>").append(html(idpName)).append("</b> 完成上游认证，"
                + "但这个上游身份还没有和本平台的任何账号关联。</p>\n");
        body.append("<div class=\"who\">上游身份：")
                .append(html(providerType == null ? "(未知类型)" : providerType)).append("<br>\n")
                .append("昵称：").append(html(hasText(displayName) ? displayName : "(上游未提供)")).append("<br>\n")
                .append("邮箱：").append(html(hasText(email) ? email : "(上游未提供)"))
                .append("</div>\n");
        body.append("<p>请输入你在本平台的用户名与口令完成首次关联。关联成功后，"
                + "以后从这个入口登录将直接进入该账号，无需再次输入口令。</p>\n");
        if (hasText(errorMessage)) {
            body.append("<div class=\"err\">").append(html(errorMessage)).append("</div>\n");
        }
        body.append("<form method=\"post\" action=\"/sso/upstream/link\" autocomplete=\"on\">\n");
        body.append("<input type=\"hidden\" name=\"linkToken\" value=\"").append(html(linkToken)).append("\">\n");
        body.append("<label for=\"username\">用户名 / 邮箱</label>\n");
        body.append("<input id=\"username\" type=\"text\" name=\"username\" required maxlength=\"128\" "
                + "autocomplete=\"username\" autofocus>\n");
        body.append("<label for=\"password\">口令</label>\n");
        body.append("<input id=\"password\" type=\"password\" name=\"password\" required "
                + "autocomplete=\"current-password\">\n");
        body.append("<button type=\"submit\">关联并登录</button>\n");
        body.append("</form>\n");
        if (attemptsLeft > 0 && attemptsLeft < Integer.MAX_VALUE) {
            body.append("<p style=\"font-size:12px;color:#86909c;margin-top:14px;\">还可尝试 ")
                    .append(attemptsLeft).append(" 次；超出后需要重新从上游发起登录。</p>\n");
        }
        body.append("<div class=\"tag\">NexusIAM 联邦登录 &middot; ACCOUNT_LINK</div>\n");
        return shell("关联平台账号", body.toString());
    }

    /** 通用错误页：不泄露堆栈，只给人读的原因与下一步。 */
    public static String error(String title, String message, String detail) {
        StringBuilder body = new StringBuilder();
        body.append("<h1>").append(html(title)).append("</h1>\n");
        body.append("<p>").append(html(message)).append("</p>\n");
        if (hasText(detail)) {
            body.append("<p>技术细节：<code>").append(html(detail)).append("</code></p>\n");
        }
        body.append("<p><a href=\"/login\">返回登录页</a></p>\n");
        body.append("<div class=\"tag\">NexusIAM 联邦登录</div>\n");
        return shell(title, body.toString());
    }

    private static String shell(String title, String body) {
        return "<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n"
                + "<meta charset=\"UTF-8\">\n"
                + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
                + "<meta name=\"robots\" content=\"noindex,nofollow\">\n"
                + "<meta http-equiv=\"Cache-Control\" content=\"no-store\">\n"
                + "<title>" + html(title) + "</title>\n"
                + STYLE
                + "</head>\n<body>\n<div class=\"card\">\n"
                + body
                + "</div>\n</body>\n</html>\n";
    }

    /** HTML 转义，防止把上游昵称/邮箱/错误信息变成反射型 XSS 载体。 */
    public static String html(String value) {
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
                case '\'' -> sb.append("&#39;");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    /**
     * 异常转人读文本：只保留 message，不带类名与堆栈。
     *
     * <p>上游适配器的报错里可能带端点地址与请求参数，原样渲染到浏览器等于把内部拓扑公开。</p>
     */
    public static String safeMessage(Throwable e) {
        if (e == null) {
            return null;
        }
        String message = e.getMessage();
        if (message == null || message.isBlank()) {
            return null;
        }
        String trimmed = message.trim();
        return trimmed.length() > 300 ? trimmed.substring(0, 300) + "…" : trimmed;
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}

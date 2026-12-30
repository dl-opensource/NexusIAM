package com.nexusiam.sso.cas.support;

/**
 * CAS 端点的人读 HTML 页面。协议端点没有 JSON 错误通道，
 * 出错时必须返回 HTTP 200 + 可读 HTML，且绝不能重定向到未通过白名单校验的 URL
 * （否则就是开放重定向漏洞）。所有回显内容一律 HTML 转义。
 */
public final class CasHtmlPages {

    private static final String STYLE = """
            <style>
            body{margin:0;padding:48px 16px;background:#f5f6f8;color:#1f2329;
                 font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",
                 "PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;}
            .card{max-width:640px;margin:0 auto;background:#fff;border:1px solid #e5e6eb;
                  border-radius:8px;padding:32px;box-shadow:0 1px 3px rgba(0,0,0,.06);}
            h1{font-size:20px;margin:0 0 12px;}
            p{font-size:14px;line-height:1.7;margin:8px 0;color:#4e5969;}
            code{background:#f2f3f5;border:1px solid #e5e6eb;border-radius:4px;padding:1px 6px;
                 font-size:13px;word-break:break-all;color:#c0392b;}
            .tag{display:inline-block;font-size:12px;color:#86909c;margin-top:16px;}
            </style>
            """;

    private CasHtmlPages() {
    }

    /** service 参数未在 CAS 服务注册表中命中，或命中的记录未启用。 */
    public static String unauthorizedService(String serviceUrl, String reason) {
        return shell("服务未授权", """
                <h1>该服务未被授权通过 CAS 登录</h1>
                <p>请求中的 <b>service</b> 地址没有命中当前租户 CAS 服务注册表中的任何启用规则，
                为避免开放重定向风险，系统不会跳转到该地址。</p>
                <p>service：<code>%s</code></p>
                <p>原因：%s</p>
                <p>如果这是你期望访问的应用，请联系管理员在
                <b>单点登录 &rarr; CAS 服务</b> 中登记该地址的匹配规则。</p>
                <div class="tag">NexusIAM CAS Server &middot; UNAUTHORIZED_SERVICE</div>
                """.formatted(html(serviceUrl == null ? "(未提供)" : serviceUrl),
                html(reason == null ? "未匹配到任何规则" : reason)));
    }

    /**
     * 应用授权模式拒绝：service 本身已在注册表中登记并启用，但当前账号进不了它关联的应用。
     *
     * <p>故意不复用 {@link #unauthorizedService}：那一页写的是「service 地址没命中注册表」，
     * 让一个已登记的服务看到这句话会把运维引到错误的方向。</p>
     */
    public static String appAccessDenied(String serviceUrl, String reason) {
        return shell("无权限访问该应用", """
                <h1>你没有访问该应用的权限</h1>
                <p>单点登录本身是通的，但该应用配置的<b>授权模式</b>不允许当前账号进入。
                该应用登记了 CAS 服务，所以问题不在 service 地址上。</p>
                <p>service：<code>%s</code></p>
                <p>原因：%s</p>
                <p>请联系管理员在 <b>应用 &rarr; 应用授权</b> 中为你的账号、所属用户组、角色或组织授权，
                或把该应用的授权模式改为 ALL。</p>
                <div class="tag">NexusIAM CAS Server &middot; ACCESS_DENIED</div>
                """.formatted(html(serviceUrl == null ? "(未提供)" : serviceUrl),
                html(reason == null ? "未通过应用授权判定" : reason)));
    }

    /** /cas/login 未携带 service 参数：没有可回跳的目标，只给出说明页。 */
    public static String missingService() {
        return shell("缺少 service 参数", """
                <h1>请从应用侧发起登录</h1>
                <p>CAS 登录端点需要由下游应用携带 <b>service</b> 参数发起，
                例如 <code>/cas/login?service=https://app.example.com/cas/callback</code>。</p>
                <p>如果你想直接登录管理控制台，请前往
                <a href="/login">控制台登录页</a>。</p>
                <div class="tag">NexusIAM CAS Server &middot; INVALID_REQUEST</div>
                """);
    }

    /** 登出完成页。 */
    public static String logoutSuccess(int notifiedServices, int failedServices) {
        String slo;
        if (notifiedServices == 0 && failedServices == 0) {
            slo = "本次没有需要通知的已登录应用。";
        } else {
            slo = "已向 %d 个应用发送单点登出通知，%d 个未送达（详情见审计日志）。"
                    .formatted(notifiedServices, failedServices);
        }
        return shell("已退出登录", """
                <h1>你已经安全退出</h1>
                <p>票据授予票（TGT）与当前会话已销毁。</p>
                <p>%s</p>
                <p><a href="/login">重新登录</a></p>
                <div class="tag">NexusIAM CAS Server</div>
                """.formatted(html(slo)));
    }

    /** 通用错误页：协议端点内部异常时使用，不泄露堆栈。 */
    public static String error(String title, String message) {
        return shell(title, """
                <h1>%s</h1>
                <p>%s</p>
                <div class="tag">NexusIAM CAS Server</div>
                """.formatted(html(title), html(message)));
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
                + "\n</div>\n</body>\n</html>\n";
    }

    /** HTML 转义，防止把 service/错误信息变成反射型 XSS 载体。 */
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
}

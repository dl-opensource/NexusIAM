package com.nexusiam.sso.saml;

/**
 * 协议端点的统一输出：要么 302，要么返回一段 HTML（自动提交表单或错误页）。
 */
public record SamlHttpOutcome(Kind kind, int status, String location, String body) {

    public enum Kind {
        REDIRECT,
        HTML
    }

    public static SamlHttpOutcome redirect(String location) {
        return new SamlHttpOutcome(Kind.REDIRECT, 302, location, null);
    }

    public static SamlHttpOutcome html(String body) {
        return new SamlHttpOutcome(Kind.HTML, 200, null, body);
    }

    public static SamlHttpOutcome html(int status, String body) {
        return new SamlHttpOutcome(Kind.HTML, status, null, body);
    }
}

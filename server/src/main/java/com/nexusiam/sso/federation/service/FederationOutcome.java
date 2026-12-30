package com.nexusiam.sso.federation.service;

/**
 * 联邦登录端点的统一输出：要么 302，要么返回一段 HTML（账号认领表单或错误页）。
 *
 * <p>与 {@code SamlHttpOutcome} 同构。这些端点直接面向浏览器，返回 R&lt;T&gt; 封套无法渲染，
 * 用户看不到失败原因与后续动作。</p>
 */
public record FederationOutcome(Kind kind, int status, String location, String body) {

    public enum Kind {
        REDIRECT,
        HTML
    }

    public static FederationOutcome redirect(String location) {
        return new FederationOutcome(Kind.REDIRECT, 302, location, null);
    }

    public static FederationOutcome html(String body) {
        return new FederationOutcome(Kind.HTML, 200, null, body);
    }

    public static FederationOutcome html(int status, String body) {
        return new FederationOutcome(Kind.HTML, status, null, body);
    }
}

package com.nexusiam.common.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;

import java.net.URI;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 出站重定向跟随规则（纯函数，无 Spring / 无网络）。
 *
 * <p>联邦链路与同步链路共用本类，所以这里的每一条断言同时是两个模块的验收标准：
 * 一处判错，两侧一起错。测试写在 common 这一层而不是分别写在两个模块里，
 * 就是为了不让「同一个规则有两个版本的期望值」这件事发生。</p>
 */
class OutboundRedirectsTest {

    private static final String START = "https://scim.example.com/Users";

    @Test
    @DisplayName("只有 301/302/303/307/308 会被跟随；304、4xx 原样交回调用方")
    void onlyRealRedirectsAreFollowed() {
        assertNull(OutboundRedirects.target(200, "https://x.example.com", START));
        assertNull(OutboundRedirects.target(304, "https://x.example.com", START));
        assertNull(OutboundRedirects.target(404, "https://x.example.com", START));
        assertEquals(URI.create("https://x.example.com"),
                OutboundRedirects.target(307, "https://x.example.com", START));
    }

    @Test
    @DisplayName("没有 Location、或 Location 解析不出地址时不跟随，而不是替上游编一个目标")
    void missingOrUnparsableLocationIsNotFollowed() {
        assertNull(OutboundRedirects.target(302, null, START));
        assertNull(OutboundRedirects.target(302, "   ", START));
        assertNull(OutboundRedirects.target(302, "http://[bad", START));
    }

    @Test
    @DisplayName("相对 Location 按当前跳解析：多级相对跳转在第二跳仍解析正确")
    void relativeLocationResolvesAgainstTheCurrentHop() {
        URI next = OutboundRedirects.target(302, "next-step", "https://scim.example.com/Users/1");

        assertEquals(URI.create("https://scim.example.com/Users/next-step"), next);
    }

    @Test
    @DisplayName("307/308 保持原方法，301/302/303 才降级：判错方向等于把请求体重放到新地址")
    void onlyTheLegacyStatusesRewritePostToGet() {
        assertTrue(OutboundRedirects.rewritesToGet(301));
        assertTrue(OutboundRedirects.rewritesToGet(302));
        assertTrue(OutboundRedirects.rewritesToGet(303));
        assertFalse(OutboundRedirects.rewritesToGet(307));
        assertFalse(OutboundRedirects.rewritesToGet(308));
    }

    @Test
    @DisplayName("同源判定看协议、主机、端口三者：端口不同就是另一台机器")
    void originComparisonIncludesPortAndScheme() {
        assertTrue(OutboundRedirects.sameOrigin(START, URI.create("https://scim.example.com/other")));
        assertFalse(OutboundRedirects.sameOrigin(START, URI.create("http://scim.example.com/Users")));
        assertFalse(OutboundRedirects.sameOrigin(START, URI.create("https://scim.example.com:8443/Users")));
        assertFalse(OutboundRedirects.sameOrigin(START, URI.create("https://other.example.com/Users")));
        assertFalse(OutboundRedirects.sameOrigin(START, null));
    }

    @Test
    @DisplayName("跨源时只剥凭据头，业务头与 Accept 全部保留")
    void stripCredentialsRemovesOnlyTheCredentialHeaders() {
        HttpHeaders source = new HttpHeaders();
        source.set(HttpHeaders.AUTHORIZATION, "Bearer super-secret");
        source.set(HttpHeaders.COOKIE, "session=abc");
        source.set("X-Api-Key", "key-1");
        source.set(HttpHeaders.CONTENT_TYPE, "application/scim+json");
        source.setAccept(List.of(MediaType.APPLICATION_JSON));

        HttpHeaders stripped = OutboundRedirects.stripCredentials(source);

        assertFalse(stripped.containsKey(HttpHeaders.AUTHORIZATION));
        assertFalse(stripped.containsKey(HttpHeaders.COOKIE));
        assertFalse(stripped.containsKey("X-Api-Key"));
        assertEquals("application/scim+json", stripped.getFirst(HttpHeaders.CONTENT_TYPE));
        assertEquals(List.of(MediaType.APPLICATION_JSON), stripped.getAccept());
        // 原对象不能被改动：调用方手里那份头还可能被下一跳继续用
        assertEquals("Bearer super-secret", source.getFirst(HttpHeaders.AUTHORIZATION));
    }

    @Test
    @DisplayName("头名大小写不敏感：写 Authorization 也仍剥掉")
    void credentialMatchingIsCaseInsensitive() {
        HttpHeaders source = new HttpHeaders();
        source.set("Authorization", "Bearer x");
        source.set("X-API-KEY", "y");

        HttpHeaders stripped = OutboundRedirects.stripCredentials(source);

        assertTrue(stripped.isEmpty(), "大小写变体没被认出来：" + stripped);
    }
}

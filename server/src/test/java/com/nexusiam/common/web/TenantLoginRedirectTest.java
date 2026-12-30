package com.nexusiam.common.web;

import com.nexusiam.common.tenant.TenantContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * 登录跳转上的 {@code tenant} 参数（纯字符串，不起 Spring）。
 *
 * <p>该参数补足一处缺失的租户信号：协议端点触发的登录跳转落在不带前缀的 {@code /login} 上，
 * 前端的两个租户入口（路径前缀、请求头）均不可用，于是 {@code LoginOrchestrator}
 * 对<b>默认租户</b>执行严格的按租户 {@code findByLoginId}，租户 B 的用户得到「用户不存在」。</p>
 *
 * <p>三条必须固定的性质：</p>
 * <ol>
 *   <li><b>值来自服务端解析出的租户，不来自请求中的任何输入。</b>方法签名不含 request，
 *       该约束由编译期保证；以下用例按上下文取值写出参数，在行为层面固定该约束。</li>
 *   <li><b>编码必须转义。</b>租户编码会进入浏览器地址栏与网关日志，未转义的 {@code &}
 *       允许调用方向该 URL 追加任意参数，包括第二个 {@code tenant}，
 *       而前端 {@code URLSearchParams.get} 取第一个。</li>
 *   <li><b>解析不出租户时原样返回。</b>平台上下文没有租户编码，此时不应追加空参数：
 *       前端将 {@code ?tenant=} 读为空串，与不存在该参数表现一致，但地址栏会多出无效片段。</li>
 * </ol>
 */
class TenantLoginRedirectTest {

    private static final String LOGIN_URL = "https://console.example.com/login";

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("上下文里有租户编码就追加 tenant 参数，值与上下文逐字相同")
    void appendsTheTenantResolvedByTheServer() {
        givenTenant("acme");

        assertEquals(LOGIN_URL + "?tenant=acme", TenantLoginRedirect.withTenant(LOGIN_URL));
    }

    @Test
    @DisplayName("地址上已经有查询串时用 & 续接，不会出现第二个问号")
    void usesAnAmpersandWhenTheUrlAlreadyHasAQuery() {
        givenTenant("acme");
        String withRedirect = LOGIN_URL + "?redirect=%2Foauth2%2Fauthorize%3Fclient_id%3Dapp-b";

        String result = TenantLoginRedirect.withTenant(withRedirect);

        assertEquals(withRedirect + "&tenant=acme", result);
        assertEquals(List.of("acme"), tenantParams(result));
        assertEquals(List.of("/oauth2/authorize?client_id=app-b"), queryParams(result, "redirect"),
                "redirect 参数不能被这次追加改动：它是 SSO 走完登录之后唯一的回跳线索");
    }

    @Test
    @DisplayName("没解析出租户（平台上下文）时原样返回，不拼一个空的 tenant= 上去")
    void leavesTheUrlAloneWhenNoTenantIsResolved() {
        // 完全不设上下文，以及设了上下文但没有编码，两种都要原样返回
        assertNull(TenantContext.tenantCode());
        assertEquals(LOGIN_URL, TenantLoginRedirect.withTenant(LOGIN_URL));

        givenTenant("   ");
        assertEquals(LOGIN_URL, TenantLoginRedirect.withTenant(LOGIN_URL));
    }

    @Test
    @DisplayName("空地址原样返回：调用方可能配了一个空的 frontendLoginUrl")
    void aBlankUrlIsReturnedAsIs() {
        givenTenant("acme");

        assertNull(TenantLoginRedirect.withTenant(null));
        assertEquals("", TenantLoginRedirect.withTenant(""));
    }

    @Test
    @DisplayName("编码里的 URL 特殊字符必须转义：否则调用方能往这条跳转上追加第二个 tenant")
    void theCodeIsEscapedSoItCannotSmuggleExtraParameters() {
        givenTenant("a&tenant=evil#frag");

        String result = TenantLoginRedirect.withTenant(LOGIN_URL);

        // 转义之后整串只能是 tenant 这一个参数的值：解析出来必须恰好一个 tenant，且值原样还原
        assertEquals(List.of("a&tenant=evil#frag"), tenantParams(result));
        assertEquals(1, paramCount(result),
                "多出来一个参数就说明编码没转义，调用方可以往登录跳转上塞任意查询参数。实际=" + result);
    }

    @Test
    @DisplayName("超长编码截断到列宽：异常数据不应完整出现在地址栏与网关日志中")
    void anOverlongCodeIsTruncatedToTheColumnWidth() {
        givenTenant("x".repeat(200));

        String result = TenantLoginRedirect.withTenant(LOGIN_URL);

        assertEquals(List.of("x".repeat(64)), tenantParams(result),
                "nxi_tenant.code 是 VARCHAR(64)，超出的部分只可能是脏数据。实际长度="
                        + tenantParams(result).get(0).length());
    }

    private static List<String> tenantParams(String url) {
        return queryParams(url, TenantLoginRedirect.PARAM_TENANT);
    }

    /**
     * 按浏览器 {@code URLSearchParams} 的方式解析：拆原始查询串，再逐个百分号解码。
     *
     * <p>不能使用 {@code UriComponentsBuilder.build().getQueryParams()}：它返回<b>未解码</b>的原文，
     * 与解码后的期望值比较恒不相等，该差异不表示转义错误。</p>
     */
    private static List<String> queryParams(String url, String name) {
        String raw = URI.create(url).getRawQuery();
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        List<String> values = new ArrayList<>();
        for (String pair : raw.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && name.equals(pair.substring(0, eq))) {
                values.add(URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
            }
        }
        return values;
    }

    /** 原始查询串里的参数个数。一个没转义的 {@code &} 会让它多出来，这正是走私测试要看的。 */
    private static int paramCount(String url) {
        String raw = URI.create(url).getRawQuery();
        return raw == null || raw.isBlank() ? 0 : raw.split("&").length;
    }

    private static void givenTenant(String code) {
        TenantContext.Ctx ctx = TenantContext.Ctx.builder().tenantId(7L).build();
        ctx.setTenantCode(code);
        TenantContext.set(ctx);
    }
}

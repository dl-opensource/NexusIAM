package com.nexusiam.sso.federation.provider;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 构造好的上游授权跳转计划。
 *
 * <p>{@code extraState} 是需要随 state 一起存进 Redis、回调时再取出来的临时数据
 * （典型是 PKCE 的 code_verifier）。它绝不能出现在浏览器可见的 URL 上。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class AuthorizePlan {

    /** 302 的目标地址。 */
    private String url;

    /**
     * 需要以 HTML 自动提交表单递交时的页面正文，为 null 表示普通 302。
     *
     * <p>SAML 的 HTTP-POST 绑定用它：报文长度可以轻松超过浏览器的 URL 长度上限，
     * 而规范对这条绑定的定义就是「自动提交一个带隐藏字段的表单」。
     * {@link #url} 仍然必填，它是表单的投递地址，也是调用方判定「适配器真的算出了端点」的依据。</p>
     */
    private String postBody;

    /** 需要与 state 一同保管的附加数据。 */
    @Builder.Default
    private Map<String, String> extraState = new LinkedHashMap<>();

    public static AuthorizePlan of(String url) {
        return AuthorizePlan.builder().url(url).build();
    }

    /** 需要自动提交表单的跳转计划（SAML HTTP-POST 绑定）。 */
    public static AuthorizePlan post(String url, String postBody) {
        return AuthorizePlan.builder().url(url).postBody(postBody).build();
    }

    /** true 表示调用方必须回 HTML 而不是 302。 */
    public boolean isPost() {
        return postBody != null && !postBody.isBlank();
    }
}

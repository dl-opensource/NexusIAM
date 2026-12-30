package com.nexusiam.common.web;

import com.nexusiam.common.tenant.TenantContext;
import org.springframework.web.util.UriUtils;

import java.nio.charset.StandardCharsets;

/**
 * 为跳转到控制台登录页的地址补充 {@code tenant} 查询参数。
 *
 * <p>控制台的租户入口是路径前缀 {@code /t/{code}/…} 与请求头 {@code X-Tenant-Code}，协议端点上两者
 * 均不可用：{@code frontendLoginUrl} 是部署期固定的绝对地址（{@code nexusiam.frontend.login-url}），
 * 按租户模板化需同时修改两层 nginx 的协议 location；浏览器从应用 302 跳转时也不携带自定义请求头。
 * 跳转因此落在不带前缀的 {@code /login} 上，前端 {@code tenantCode()} 为 null、拦截器不设头，
 * {@code LoginOrchestrator} 对<b>默认租户</b>执行严格 {@code findByLoginId}，其它租户的用户得到
 * 「用户不存在」。查询参数是这两个入口之外唯一可行的方式。
 *
 * <p><b>值一律取自 {@link TenantContext}，不反射请求输入</b>：将调用方传入的字符串写入响应即构成
 * 反射通道。此处的编码由 {@code TenantResolveFilter} 从租户表查出（协议端点上由 {@code client_id}
 * 反查应用归属，见 {@code AppTenantDirectory}），属服务端自身数据。
 *
 * <p><b>前提：</b>{@code nexusiam.frontend.login-url} 自身不得带 {@code tenant} 参数，前端读取第一个
 * 同名参数，配置该参数会覆盖此处补充的值。</p>
 */
public final class TenantLoginRedirect {

    /** 与前端 {@code console/src/utils/tenant.ts} 里的 {@code ?tenant=} 同一个字面量。 */
    public static final String PARAM_TENANT = "tenant";

    /**
     * {@code nxi_tenant.code} 是 VARCHAR(64)。截断为防御性措施：超长表示库中存在异常数据，不应将其
     * 完整拼入会出现在浏览器地址栏与网关日志中的 URL。
     */
    private static final int MAX_CODE_LENGTH = 64;

    private TenantLoginRedirect() {
    }

    /** 追加 {@code tenant=<当前解析出的租户编码>}；解析不出租户（平台上下文）时原样返回。 */
    public static String withTenant(String loginUrl) {
        if (loginUrl == null || loginUrl.isBlank()) {
            return loginUrl;
        }
        String code = TenantContext.tenantCode();
        if (code == null || code.isBlank()) {
            return loginUrl;
        }
        String truncated = code.length() > MAX_CODE_LENGTH ? code.substring(0, MAX_CODE_LENGTH) : code;
        String separator = loginUrl.contains("?") ? "&" : "?";
        return loginUrl + separator + PARAM_TENANT + "="
                + UriUtils.encodeQueryParam(truncated, StandardCharsets.UTF_8);
    }
}

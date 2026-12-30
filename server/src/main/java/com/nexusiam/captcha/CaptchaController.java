package com.nexusiam.captcha;

import com.nexusiam.common.api.R;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.IpUtils;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 图形验证码接口。匿名可达，路径已在 {@code SecurityConfig.PUBLIC_PATHS} 与 {@code CSRF_IGNORED} 中放行。
 *
 * <p>仅提供取图端点，不提供匿名校验端点：门户的换图操作即再取一次图，
 * 独立校验接口不会被门户使用（答案随登录/注册请求一起提交并在服务端核销），
 * 且会向脚本返回答案正确性，使一次性票据成为可离线试错的目标。</p>
 */
@Tag(name = "人机校验", description = "登录页 / 注册页图形验证码")
@RestController
@RequestMapping("/api/v1/captcha")
@RequiredArgsConstructor
public class CaptchaController {

    private final CaptchaService captchaService;

    /**
     * 租户从 Host 解析（{@code TenantResolveFilter} 已填充上下文），票据按该租户隔离，
     * 因此 A 租户域名下取得的图无法在 B 租户的登录表单上核销。
     */
    @Operation(summary = "获取图形验证码",
            description = "匿名接口。返回一次性票据与内联 base64 PNG，票据按租户隔离、有效期见 expiresInSeconds；"
                    + "无论随后校验成功还是失败，该票据都会被立即作废，答错必须重新取图")
    @GetMapping("/image")
    public R<CaptchaView> image(HttpServletRequest http, HttpServletResponse response) {
        // 票据为一次性，缓存后即为已作废的图；反向代理与浏览器缓存均需绕过
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store, no-cache, must-revalidate");
        response.setHeader(HttpHeaders.PRAGMA, "no-cache");
        return R.ok(captchaService.issue(TenantContext.tenantId(), IpUtils.clientIp(http)));
    }
}

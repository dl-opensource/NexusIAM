package com.nexusiam.sso.cas.web;

import com.nexusiam.sso.cas.service.CasProtocolService;
import com.nexusiam.sso.cas.service.CasProtocolService.ValidateMode;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

/**
 * CAS 协议端点。这些路径已在 SecurityConfig 的 PUBLIC_PATHS 与 CSRF_IGNORED 中放行，
 * 协议自身的鉴权靠会话与票据完成。
 *
 * <p>响应形态刻意不用 {@code @ResponseBody}：CAS 1.0 要纯文本、2.0/3.0 要 XML、
 * 错误场景要 HTTP 200 + 可读 HTML、成功登录要 302，统一由
 * {@link CasProtocolService.Response} 描述后在这里落盘。</p>
 */
@Slf4j
@Tag(name = "CAS 协议端点", description = "CAS 1.0 / 2.0 / 3.0 登录、票据校验、代理认证与单点登出")
@Controller
@RequestMapping("/cas")
@RequiredArgsConstructor
public class CasController {

    private final CasProtocolService protocolService;

    @Operation(summary = "CAS 登录：未登录跳控制台登录页，已登录签发 ST 并回跳 service")
    @GetMapping("/login")
    public void login(HttpServletRequest request, HttpServletResponse response) throws IOException {
        write(protocolService.login(request, response), response);
    }

    /** 少数 CAS 客户端会用 POST 提交登出，语义与 GET 完全一致。 */
    @Operation(summary = "CAS 登出：销毁 TGT 与会话，并向已登录服务发送 back-channel SLO")
    @PostMapping("/logout")
    public void logoutPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        write(protocolService.logout(request, response), response);
    }

    @Operation(summary = "CAS 登出：销毁 TGT 与会话，并向已登录服务发送 back-channel SLO")
    @GetMapping("/logout")
    public void logout(HttpServletRequest request, HttpServletResponse response) throws IOException {
        write(protocolService.logout(request, response), response);
    }

    @Operation(summary = "CAS 1.0 票据校验，纯文本响应 yes/no")
    @GetMapping("/validate")
    public void validateV1(HttpServletRequest request, HttpServletResponse response) throws IOException {
        write(protocolService.validate(request, ValidateMode.V1_TEXT), response);
    }

    @Operation(summary = "CAS 2.0 票据校验，XML 响应，不含属性块")
    @GetMapping("/serviceValidate")
    public void serviceValidate(HttpServletRequest request, HttpServletResponse response) throws IOException {
        write(protocolService.validate(request, ValidateMode.V2_XML), response);
    }

    @Operation(summary = "CAS 3.0 票据校验，XML 响应，含 cas:attributes 属性块")
    @GetMapping("/p3/serviceValidate")
    public void p3ServiceValidate(HttpServletRequest request, HttpServletResponse response) throws IOException {
        write(protocolService.validate(request, ValidateMode.V3_XML), response);
    }

    @Operation(summary = "代理票据校验：ST 与 PT 都可校验，PT 会输出代理链")
    @GetMapping("/proxyValidate")
    public void proxyValidate(HttpServletRequest request, HttpServletResponse response) throws IOException {
        write(protocolService.validate(request, ValidateMode.PROXY_XML), response);
    }

    @Operation(summary = "用 PGT 换取 targetService 的代理票据 PT")
    @GetMapping("/proxy")
    public void proxy(HttpServletRequest request, HttpServletResponse response) throws IOException {
        write(protocolService.proxy(request), response);
    }

    /**
     * 统一落盘。302 用 Location 头而不是 sendRedirect，避免容器对已编码的
     * service URL 做二次处理；其余一律 HTTP 200，错误码由报文承载。
     */
    private void write(CasProtocolService.Response result, HttpServletResponse response) throws IOException {
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("Pragma", "no-cache");
        if (result.kind() == CasProtocolService.Response.Kind.REDIRECT) {
            response.setStatus(HttpServletResponse.SC_FOUND);
            response.setHeader("Location", result.location());
            return;
        }
        response.setStatus(HttpServletResponse.SC_OK);
        response.setContentType(result.contentType() + ";charset=" + StandardCharsets.UTF_8.name());
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        PrintWriter writer = response.getWriter();
        writer.write(result.body());
        writer.flush();
    }
}

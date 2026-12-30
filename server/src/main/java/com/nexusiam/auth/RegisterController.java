package com.nexusiam.auth;

import com.nexusiam.auth.dto.RegisterOptionsVO;
import com.nexusiam.auth.dto.RegisterRequest;
import com.nexusiam.auth.dto.RegisterResultVO;
import com.nexusiam.auth.dto.RegisterVerificationCodeRequest;
import com.nexusiam.common.api.R;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@Tag(name = "自助注册", description = "注册页配置下发、联系方式验证码、注册提交")
@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class RegisterController {

    private final RegisterService registerService;

    @Operation(summary = "注册页配置", description = "匿名接口：返回是否开放注册、表单字段定义、核验通道与协议文案")
    @GetMapping("/register-options")
    public R<RegisterOptionsVO> registerOptions(HttpServletRequest http) {
        return R.ok(registerService.registerOptions(http));
    }

    @Operation(summary = "下发注册验证码",
            description = "匿名接口。无论目标地址是否已被占用都返回同样的成功响应，避免账号枚举")
    @PostMapping("/register/verification-code")
    public R<Void> registerVerificationCode(@Valid @RequestBody RegisterVerificationCodeRequest request,
                                            HttpServletRequest http) {
        registerService.requestVerificationCode(request, http);
        return R.ok(null, "验证码已发送，请注意查收");
    }

    @Operation(summary = "提交注册", description = "匿名接口。成功返回新用户与账号状态，失败一律走业务错误码")
    @PostMapping("/register")
    public R<RegisterResultVO> register(@Valid @RequestBody RegisterRequest request, HttpServletRequest http) {
        return R.ok(registerService.register(request, http));
    }
}

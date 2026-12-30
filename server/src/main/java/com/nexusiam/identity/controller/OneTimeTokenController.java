package com.nexusiam.identity.controller;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.identity.dto.TokenConsumeRequest;
import com.nexusiam.identity.dto.TokenIssueRequest;
import com.nexusiam.identity.dto.TokenPasswordResetRequest;
import com.nexusiam.identity.service.OneTimeTokenService;
import com.nexusiam.identity.service.PasswordService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@Tag(name = "一次性令牌", description = "邮箱/手机验证、找回密码、管理员邀请、魔法链接与升级认证令牌的签发与核销")
@RestController
@RequestMapping("/api/v1/one-time-tokens")
@RequiredArgsConstructor
public class OneTimeTokenController {

    private final OneTimeTokenService tokenService;
    private final PasswordService passwordService;

    @Operation(summary = "签发一次性令牌，明文只在本次响应中返回，服务端仅存哈希")
    @PostMapping("/issue")
    public R<OneTimeTokenService.IssuedToken> issue(@Valid @RequestBody TokenIssueRequest request) {
        return R.ok(tokenService.issue(SecurityUtils.currentTenantId(), request.getTokenType(), request.getUserId(),
                request.getTarget(), request.getChannel(), request.getPayload(),
                request.getTtlSeconds(), request.getMaxUses()));
    }

    @Operation(summary = "核销一次性令牌，类型与绑定用户不匹配、过期、超次均拒绝")
    @PostMapping("/consume")
    public R<OneTimeTokenService.ConsumedToken> consume(@Valid @RequestBody TokenConsumeRequest request) {
        return R.ok(tokenService.consume(request.getToken(), request.getTokenType(), request.getUserId()));
    }

    @Operation(summary = "只校验不核销，用于前端预检令牌有效性")
    @PostMapping("/peek")
    public R<OneTimeTokenService.ConsumedToken> peek(@Valid @RequestBody TokenConsumeRequest request) {
        return R.ok(tokenService.peek(request.getToken(), request.getTokenType()));
    }

    @Operation(summary = "凭 PASSWORD_RESET 令牌设置新口令")
    @PostMapping("/password-reset")
    public R<Void> resetPassword(@Valid @RequestBody TokenPasswordResetRequest request) {
        OneTimeTokenService.ConsumedToken consumed = tokenService.consume(request.getToken(),
                OneTimeTokenService.TYPE_PASSWORD_RESET, null);
        if (consumed.getUserId() == null) {
            throw new BizException(ErrorCode.TOKEN_INVALID, "令牌未绑定用户，无法重置口令");
        }
        passwordService.resetPasswordByUser(consumed.getTenantId(), consumed.getUserId(), request.getNewPassword());
        return R.ok();
    }
}

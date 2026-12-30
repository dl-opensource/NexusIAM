package com.nexusiam.mfa.impl;

import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.mfa.impl.dto.MfaAdminResetRequest;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * 管理员侧的 MFA 处置入口。
 *
 * <p><b>路径挂在 {@code /api/v1/users} 下而控制器留在 mfa 模块。</b>URL 表达资源归属
 * （被重置的是某个用户的因子），代码归属表达能力归属（因子的作废逻辑全在 mfa 模块内）。
 * 写入 {@code UserController} 会使 identity 反向依赖 {@code mfa.impl}；现有依赖方向是
 * mfa 通过 {@code UserDirectoryPort} 依赖 identity，反向即构成包级环。
 * 同一前缀由多个控制器分担已有先例（{@code AppController} 与
 * {@code AppProvisioningController} 都挂在 {@code /api/v1/apps}）。</p>
 *
 * <p>权限两层同码 {@code mfa:reset}：过滤链在 {@code ApiAccessRules} 里显式登记，
 * 控制器再校验一次。按前缀推导会得到 {@code user:write}，使「修改用户资料」的权限
 * 自动包含「移除他人第二因子」。</p>
 */
@Tag(name = "MFA 管理处置", description = "管理员重置用户的全部 MFA 因子（服务台场景）")
@RestController
@RequestMapping("/api/v1/users")
@RequiredArgsConstructor
public class MfaAdminResetController {

    private static final String PERMISSION = "mfa:reset";

    private final MfaAdminResetService mfaAdminResetService;

    @Operation(summary = "重置用户的全部 MFA 因子",
            description = "作废该用户的 TOTP、WebAuthn / Passkey、推送设备与恢复码，适用于设备丢失、认证器移除或恢复码耗尽。"
                    + "不修改口令、不吊销会话、不变更 MFA 策略，三者各有独立权限点与审计。"
                    + "理由必填，按 WARN 级留痕；平台管理员账号仅可由平台管理员重置。")
    @PostMapping("/{id}/mfa/reset")
    public R<Map<String, Object>> reset(@PathVariable Long id,
                                        @Valid @RequestBody MfaAdminResetRequest request) {
        SecurityUtils.requirePermission(PERMISSION);
        return R.ok(mfaAdminResetService.reset(SecurityUtils.currentTenantId(), id, request.getReason()),
                "MFA 已重置，请让用户重新绑定认证器并重新生成恢复码");
    }
}
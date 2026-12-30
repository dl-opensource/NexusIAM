package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

/**
 * 为新建租户初始化<b>首个管理员</b>的请求。
 *
 * <p><b>刻意没有密码字段。</b>口令由系统生成，只在这一次响应中以明文出现一次（见
 * {@link TenantAdminBootstrapVO}），调用方无法指定，因此无法在此传入弱口令、
 * 传入与其它租户相同的口令，或将口令写入请求日志。更换口令须使用用户管理中的
 * 「重置密码」，该路径同样只回显一次。</p>
 *
 * <p>用户名校验与 {@link UserCreateRequest} 逐字一致：两者写入同一个 {@code nxi_user.username} 列，
 * 规则不同会使同一列存在两个宽严不一的入口。</p>
 */
@Data
@Schema(description = "租户首个管理员初始化请求")
public class TenantAdminBootstrapRequest {

    @NotBlank(message = "用户名不能为空")
    @Pattern(regexp = "^[A-Za-z0-9._@-]{2,64}$", message = "用户名只允许字母、数字及 . _ @ -，长度 2-64")
    @Schema(description = "管理员用户名，租户内唯一")
    private String username;

    @Email(message = "邮箱格式不正确")
    @Size(max = 128)
    @Schema(description = "邮箱，可选；填写后执行租户内邮箱唯一校验，也便于后续找回密码")
    private String email;

    @Size(max = 128)
    @Schema(description = "显示名，可选，默认取用户名")
    private String displayName;

    @NotBlank(message = "请填写操作理由")
    @Size(max = 512)
    @Schema(description = "操作理由，进入审计明细。租户管理员是租户内最高权限，必须留痕")
    private String reason;
}

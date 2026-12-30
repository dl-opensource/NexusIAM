package com.nexusiam.nhi.controller;

import com.nexusiam.authz.vo.SubjectRoleVO;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.nhi.dto.ServiceAccountQuery;
import com.nexusiam.nhi.dto.ServiceAccountSaveRequest;
import com.nexusiam.nhi.dto.ServiceAccountSecretRotateRequest;
import com.nexusiam.nhi.dto.ServiceAccountStatusRequest;
import com.nexusiam.nhi.dto.SubjectRoleBindRequest;
import com.nexusiam.nhi.service.NhiServiceAccountService;
import com.nexusiam.nhi.service.NhiServiceAccountService.CreatedServiceAccount;
import com.nexusiam.nhi.vo.ServiceAccountSecretVO;
import com.nexusiam.nhi.vo.ServiceAccountVO;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 服务账号（{@code nxi_service_account}）管理接口。
 *
 * <p>租户一律取自登录上下文，不接受请求参数，否则改一个 query 就能接管其他租户的机器身份。
 * 列表与详情返回的 {@link ServiceAccountVO} 只有 {@code secretConfigured} 布尔位，
 * 明文只可能出现在创建、轮换与找回三个响应里，且每次都由服务层写审计。</p>
 */
@Tag(name = "服务账号", description = "非人类身份的 CRUD、启停、密钥轮换/找回与角色绑定；明文密钥仅在签发与轮换响应中出现一次")
@RestController
@RequestMapping("/api/v1/service-accounts")
@RequiredArgsConstructor
public class NhiServiceAccountController {

    /** service-account 在权限点目录里没有独立的 rotate 动作，密钥轮换与找回一并归入 write。 */
    private static final String PERM_READ = "service-account:read";
    private static final String PERM_WRITE = "service-account:write";
    private static final String PERM_DELETE = "service-account:delete";

    private final NhiServiceAccountService serviceAccountService;

    @Operation(summary = "分页查询服务账号，支持按类型/环境/状态/责任人/临期与轮换逾期过滤")
    @GetMapping
    public R<PageResult<ServiceAccountVO>> page(ServiceAccountQuery query) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(serviceAccountService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "按 client_id 查询服务账号详情")
    @GetMapping("/by-client-id/{clientId}")
    public R<ServiceAccountVO> getByClientId(@PathVariable String clientId) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(serviceAccountService.getByClientId(SecurityUtils.currentTenantId(), clientId));
    }

    @Operation(summary = "服务账号详情，密钥字段只回「是否已配置」与上次轮换时间")
    @GetMapping("/{id}")
    public R<ServiceAccountVO> get(@PathVariable Long id) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(serviceAccountService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "该服务账号当前生效的角色绑定")
    @GetMapping("/{id}/roles")
    public R<List<SubjectRoleVO>> roles(@PathVariable Long id) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(serviceAccountService.roles(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "创建服务账号，可选同时生成客户端密钥",
            description = "generateSecret=true 时，明文 clientSecret 只在本响应中出现一次；"
                    + "库里存的是租户 DEK 信封加密后的密文，列表与详情接口永远不会再回显明文。")
    @PostMapping
    public R<CreatedServiceAccount> create(@Valid @RequestBody ServiceAccountSaveRequest request) {
        SecurityUtils.requirePermission(PERM_WRITE);
        return R.ok(serviceAccountService.create(SecurityUtils.currentTenantId(), request,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "更新服务账号基础属性、责任人、有效期、mTLS 与角色；不会触碰已存的密钥密文")
    @PutMapping("/{id}")
    public R<ServiceAccountVO> update(@PathVariable Long id,
                                      @Valid @RequestBody ServiceAccountSaveRequest request) {
        SecurityUtils.requirePermission(PERM_WRITE);
        return R.ok(serviceAccountService.update(SecurityUtils.currentTenantId(), id, request,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "启用 / 停用服务账号",
            description = "停用立即在认证路径生效，但保留数据与角色绑定以便恢复；停用不是删除。")
    @PatchMapping("/{id}/status")
    public R<Void> changeStatus(@PathVariable Long id,
                                @Valid @RequestBody ServiceAccountStatusRequest request) {
        SecurityUtils.requirePermission(PERM_WRITE);
        serviceAccountService.changeStatus(SecurityUtils.currentTenantId(), id, request.getStatus(),
                request.getReason(), SecurityUtils.currentUsername());
        return R.ok();
    }

    @Operation(summary = "轮换客户端密钥",
            description = "新明文只在本响应中出现一次，之后无法再次获取。旧密钥立即失效、无宽限期 ——"
                    + "需要新旧并存的过渡窗口时，请为同一工作负载并存两个服务账号，或改用带宽限期的 API Key。")
    @PostMapping("/{id}/rotate-secret")
    public R<ServiceAccountSecretVO> rotateSecret(@PathVariable Long id,
                                                  @Valid @RequestBody(required = false)
                                                  ServiceAccountSecretRotateRequest request) {
        SecurityUtils.requirePermission(PERM_WRITE);
        String reason = request == null ? null : request.getReason();
        return R.ok(serviceAccountService.rotateSecret(SecurityUtils.currentTenantId(), id, reason,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "找回当前密钥明文",
            description = "密文可解，因此这是运维丢失凭证后的唯一找回途径；代价是每次调用都会留下一条 "
                    + "SECRET_REVEALED 审计记录，明文仍只在本次响应中出现。")
    @PostMapping("/{id}/reveal-secret")
    public R<ServiceAccountSecretVO> revealSecret(@PathVariable Long id) {
        SecurityUtils.requirePermission(PERM_WRITE);
        return R.ok(serviceAccountService.revealSecret(SecurityUtils.currentTenantId(), id,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "注销服务账号（逻辑删除）",
            description = "force=false 时，仍被 Agent 引用或仍持有未吊销 API Key 的账号拒绝删除。"
                    + "静默级联会同时中断线上 Agent 的调用。")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id,
                          @RequestParam(required = false, defaultValue = "false") boolean force) {
        SecurityUtils.requirePermission(PERM_DELETE);
        serviceAccountService.delete(SecurityUtils.currentTenantId(), id, force, SecurityUtils.currentUsername());
        return R.ok();
    }

    @Operation(summary = "授予角色，返回绑定后的生效角色列表；冲突的职责分离约束会被拒绝并审计")
    @PostMapping("/{id}/roles")
    public R<List<SubjectRoleVO>> bindRoles(@PathVariable Long id,
                                            @Valid @RequestBody SubjectRoleBindRequest request) {
        SecurityUtils.requirePermission(PERM_WRITE);
        return R.ok(serviceAccountService.bindRoles(SecurityUtils.currentTenantId(), id, request,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "回收单个角色绑定，返回受影响行数")
    @DeleteMapping("/{id}/roles/{roleId}")
    public R<Integer> unbindRole(@PathVariable Long id,
                                 @PathVariable Long roleId,
                                 @RequestParam(required = false) String reason) {
        SecurityUtils.requirePermission(PERM_WRITE);
        return R.ok(serviceAccountService.unbindRole(SecurityUtils.currentTenantId(), id, roleId, reason,
                SecurityUtils.currentUsername()));
    }
}

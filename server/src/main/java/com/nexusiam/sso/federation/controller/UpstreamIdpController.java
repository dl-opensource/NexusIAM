package com.nexusiam.sso.federation.controller;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.sso.federation.dto.UpstreamIdpQuery;
import com.nexusiam.sso.federation.dto.UpstreamIdpSaveRequest;
import com.nexusiam.sso.federation.dto.UpstreamIdpStatusRequest;
import com.nexusiam.sso.federation.service.UpstreamIdpService;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.sso.federation.vo.UpstreamIdpVO;
import com.nexusiam.sso.federation.vo.UpstreamTestResultVO;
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
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 上游身份提供方（{@code nxi_upstream_idp}）管理接口。
 *
 * <p>租户一律取自登录上下文，不接受请求参数——否则改一个 query 就能读到别家的 client_secret。
 * 响应里的 {@code config} 是掩码后的副本，密文与明文都不出这一层；
 * 回传 {@code ******} 或整个键不传都表示「沿用库里已存的密文」。</p>
 *
 * <p>这些端点在 {@code ApiAccessRules} 里归属 {@code upstream} 模块，
 * 连通性自检单独映射到 {@code upstream:test}。</p>
 */
@Tag(name = "上游身份提供方", description = "联邦登录用的上游 IdP：CRUD、启停、配置契约与连通性自检；凭据字段一律掩码返回")
@RestController
@RequestMapping("/api/v1/upstream-idps")
@RequiredArgsConstructor
public class UpstreamIdpController {

    private final UpstreamIdpService upstreamIdpService;

    @Operation(summary = "分页查询上游身份提供方，含登录页可见性与最近使用时间")
    @GetMapping
    public R<PageResult<UpstreamIdpVO>> page(UpstreamIdpQuery query) {
        return R.ok(upstreamIdpService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "全部上游类型的配置契约；available=false 的类型会带上不支持的原因")
    @GetMapping("/catalogs")
    public R<List<ProviderCatalogVO>> catalogs() {
        return R.ok(upstreamIdpService.catalogs());
    }

    @Operation(summary = "上游身份提供方详情，config 中的凭据键以 ****** 掩码返回")
    @GetMapping("/{id}")
    public R<UpstreamIdpVO> get(@PathVariable Long id) {
        return R.ok(upstreamIdpService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "创建上游身份提供方，按类型契约校验 config，凭据加密落库")
    @PostMapping
    public R<Long> create(@Valid @RequestBody UpstreamIdpSaveRequest request) {
        SecurityUtils.requirePermission("upstream:write");
        return R.ok(upstreamIdpService.create(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "更新上游身份提供方；凭据键回传 ****** 或不传表示沿用库中已存的密文")
    @PutMapping("/{id}")
    public R<Void> update(@PathVariable Long id, @Valid @RequestBody UpstreamIdpSaveRequest request) {
        SecurityUtils.requirePermission("upstream:write");
        upstreamIdpService.update(SecurityUtils.currentTenantId(), id, request);
        return R.ok();
    }

    @Operation(summary = "启用/停用；停用后登录页不再展示该按钮，已发起的登录回调也会被拒绝")
    @PatchMapping("/{id}/status")
    public R<Void> changeStatus(@PathVariable Long id,
                                @Valid @RequestBody UpstreamIdpStatusRequest request) {
        SecurityUtils.requirePermission("upstream:write");
        upstreamIdpService.changeStatus(SecurityUtils.currentTenantId(), id, request.getStatus());
        return R.ok();
    }

    @Operation(summary = "删除上游身份提供方（逻辑删除）；已建立的账号关联不会被一并删除")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        SecurityUtils.requirePermission("upstream:delete");
        upstreamIdpService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }

    @Operation(summary = "对已保存的上游做真实连通性自检；连不通不算异常，返回上游的原始说法与处置建议")
    @PostMapping("/{id}/test")
    public R<UpstreamTestResultVO> test(@PathVariable Long id) {
        SecurityUtils.requirePermission("upstream:test");
        return R.ok(upstreamIdpService.test(SecurityUtils.currentTenantId(), id));
    }
}

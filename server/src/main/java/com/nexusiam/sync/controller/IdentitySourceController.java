package com.nexusiam.sync.controller;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.sync.dto.IdentitySourceQuery;
import com.nexusiam.sync.dto.IdentitySourceSaveRequest;
import com.nexusiam.sync.dto.IdentitySourceStatusRequest;
import com.nexusiam.sync.dto.IdentitySourceTestRequest;
import com.nexusiam.sync.service.IdentitySourceService;
import com.nexusiam.sync.vo.ConnectionTestVO;
import com.nexusiam.sync.vo.IdentitySourceVO;
import com.nexusiam.sync.vo.ScheduledJobVO;
import com.nexusiam.sync.vo.SourceTypeVO;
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
 * 身份源（{@code nxi_id_source}）对外接口。
 *
 * <p>租户一律取自登录上下文，不接受请求参数——否则改一个 query 就能读到别家的 LDAP 配置。
 * 所有响应里的 {@code config} / {@code reversePushConfig} 都是掩码后的副本，
 * {@code webhookSecret} 只回一个「是否已设置」的布尔位，密文与明文都不出这个方法所在的层。</p>
 */
@Tag(name = "身份源", description = "身份源 CRUD、启停、连通性自检与定时同步计划查询；凭据字段一律掩码返回")
@RestController
@RequestMapping("/api/v1/identity-sources")
@RequiredArgsConstructor
public class IdentitySourceController {

    private final IdentitySourceService identitySourceService;

    @Operation(summary = "分页查询身份源，含上次同步结果、是否正在同步、cron 下次触发时间")
    @GetMapping
    public R<PageResult<IdentitySourceVO>> page(IdentitySourceQuery query) {
        return R.ok(identitySourceService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "全部可用身份源类型及其配置契约（必填项、已知键、敏感键、连接器能力）")
    @GetMapping("/types")
    public R<List<SourceTypeVO>> types() {
        return R.ok(identitySourceService.types());
    }

    @Operation(summary = "身份源详情，config 中的凭据键以 ****** 掩码返回")
    @GetMapping("/{id}")
    public R<IdentitySourceVO> get(@PathVariable Long id) {
        return R.ok(identitySourceService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "该身份源的定时同步注册行；data 为 null 表示从未配置过 cron")
    @GetMapping("/{id}/schedule")
    public R<ScheduledJobVO> schedule(@PathVariable Long id) {
        return R.ok(identitySourceService.schedule(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "创建身份源，按类型契约校验 config，凭据加密落库")
    @PostMapping
    public R<Long> create(@Valid @RequestBody IdentitySourceSaveRequest request) {
        SecurityUtils.requirePermission("idsource:write");
        return R.ok(identitySourceService.create(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "更新身份源；凭据键回传 ****** 或留空表示沿用库中已存的密文")
    @PutMapping("/{id}")
    public R<Void> update(@PathVariable Long id, @Valid @RequestBody IdentitySourceSaveRequest request) {
        SecurityUtils.requirePermission("idsource:write");
        identitySourceService.update(SecurityUtils.currentTenantId(), id, request);
        return R.ok();
    }

    @Operation(summary = "启用/停用身份源；停用会同时解除 cron 定时触发，但不会打断已在跑的任务")
    @PatchMapping("/{id}/status")
    public R<Void> changeStatus(@PathVariable Long id,
                                @Valid @RequestBody IdentitySourceStatusRequest request) {
        SecurityUtils.requirePermission("idsource:write");
        identitySourceService.changeStatus(SecurityUtils.currentTenantId(), id, request.getStatus());
        return R.ok();
    }

    @Operation(summary = "删除身份源（逻辑删除）；正在同步时拒绝，需先取消任务")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        SecurityUtils.requirePermission("idsource:delete");
        identitySourceService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }

    @Operation(summary = "对已保存的身份源做连通性自检；连不上不算异常，返回结构化的原因与处置建议")
    @PostMapping("/{id}/test")
    public R<ConnectionTestVO> test(@PathVariable Long id,
                                    @Valid @RequestBody(required = false) IdentitySourceTestRequest request) {
        SecurityUtils.requirePermission("idsource:test");
        IdentitySourceTestRequest probe = request == null ? new IdentitySourceTestRequest() : request;
        // 路径上的 id 覆盖请求体里的 id：否则 POST /12/test 可能实际去测了 body 里写的 34 号
        probe.setId(id);
        return R.ok(identitySourceService.test(SecurityUtils.currentTenantId(), probe));
    }

    @Operation(summary = "保存前试连：用请求体里的 type + config 做一次连通性自检，凭据只在内存中使用")
    @PostMapping("/test")
    public R<ConnectionTestVO> testInline(@Valid @RequestBody IdentitySourceTestRequest request) {
        SecurityUtils.requirePermission("idsource:test");
        return R.ok(identitySourceService.test(SecurityUtils.currentTenantId(), request));
    }
}

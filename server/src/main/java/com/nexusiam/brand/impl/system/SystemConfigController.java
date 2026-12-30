package com.nexusiam.brand.impl.system;

import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.meta.ExtensionCatalog;
import com.nexusiam.meta.ExtensionPointVO;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@Tag(name = "系统配置", description = "键值配置管理，加密值脱敏返回")
@RestController
@RequestMapping("/api/v1/system-configs")
@RequiredArgsConstructor
public class SystemConfigController {

    private final SystemConfigService systemConfigService;
    private final ExtensionCatalog extensionCatalog;

    /**
     * 扩展点目录。
     *
     * <p>挂在 {@code /api/v1/system-configs} 下而不是另起一个 {@code /api/v1/extensions}：
     * 它回答的是「本部署的配置能力边界」，与系统配置同一类问题，于是直接沿用前缀推出来的
     * {@code system:read}，不必新播种一个权限点、也不必给内置角色再绑一次。
     * 内容全是类型码、中文名与能力标签，不含任何租户数据与凭据。</p>
     */
    @Operation(summary = "扩展点目录：本进程注册了哪些可插拔实现，哪些刻意留空")
    @GetMapping("/extensions")
    public R<List<ExtensionPointVO>> extensions() {
        return R.ok(extensionCatalog.points());
    }

    @Operation(summary = "分页查询配置")
    @GetMapping
    public R<PageResult<SystemConfigService.ConfigVO>> page(@RequestParam(required = false) String group,
                                                            PageQuery query) {
        return R.ok(systemConfigService.page(SecurityUtils.currentTenantId(), group, query));
    }

    @Operation(summary = "配置分组列表")
    @GetMapping("/groups")
    public R<List<String>> groups() {
        return R.ok(systemConfigService.groups(SecurityUtils.currentTenantId()));
    }

    @Operation(summary = "新建/更新配置")
    @PostMapping
    public R<SystemConfigService.ConfigVO> save(@Valid @RequestBody SystemConfigService.SaveRequest request) {
        return R.ok(systemConfigService.save(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "删除配置")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        systemConfigService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }
}

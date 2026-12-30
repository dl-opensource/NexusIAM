package com.nexusiam.sso.saml;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * SAML 2.0 SP 注册表管理 API。
 *
 * <p>权限点 sso:read / sso:write / sso:delete 已在 ApiAccessRules 按路径前缀登记，
 * 这里再显式声明一次，避免规则表被调整后接口静默变成公开。</p>
 */
@Tag(name = "SAML SP 注册", description = "SAML 2.0 服务方配置、元数据导入")
@RestController
@RequestMapping("/api/v1/saml-sps")
@RequiredArgsConstructor
public class SamlSpController {

    private static final String READ = "sso:read";
    private static final String WRITE = "sso:write";
    private static final String DELETE = "sso:delete";

    private final SamlSpService samlSpService;

    @Operation(summary = "分页查询 SP 配置")
    @GetMapping
    public R<PageResult<SamlSpVO>> page(SamlSpQuery query) {
        SecurityUtils.requirePermission(READ);
        return R.ok(samlSpService.page(query));
    }

    @Operation(summary = "查看单个 SP 配置详情（含元数据原文与 SP 证书）")
    @GetMapping("/{id}")
    public R<SamlSpVO> get(@PathVariable Long id) {
        SecurityUtils.requirePermission(READ);
        return R.ok(samlSpService.get(id));
    }

    @Operation(summary = "新增 SP")
    @PostMapping
    public R<SamlSpVO> create(@Valid @RequestBody SamlSpUpsertRequest request) {
        SecurityUtils.requirePermission(WRITE);
        return R.ok(samlSpService.create(request));
    }

    @Operation(summary = "修改 SP")
    @PutMapping("/{id}")
    public R<SamlSpVO> update(@PathVariable Long id, @Valid @RequestBody SamlSpUpsertRequest request) {
        SecurityUtils.requirePermission(WRITE);
        return R.ok(samlSpService.update(id, request));
    }

    @Operation(summary = "删除 SP（逻辑删）")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        SecurityUtils.requirePermission(DELETE);
        samlSpService.delete(id);
        return R.ok();
    }

    @Operation(summary = "解析 SP 元数据 XML 并回填 entityID / ACS / SLO / NameIDFormat / 证书；apply=false 只预览不落库")
    @PostMapping("/{id}/parse-metadata")
    public R<SamlSpMetadataVO> parseMetadata(@PathVariable Long id,
                                             @Valid @RequestBody SamlSpMetadataParseRequest request) {
        SecurityUtils.requirePermission(WRITE);
        return R.ok(samlSpService.parseMetadata(id, request));
    }
}

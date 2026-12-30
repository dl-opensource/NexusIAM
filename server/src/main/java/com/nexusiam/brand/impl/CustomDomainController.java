package com.nexusiam.brand.impl;

import com.nexusiam.brand.impl.dto.CertUploadRequest;
import com.nexusiam.brand.impl.dto.CustomDomainRequest;
import com.nexusiam.brand.impl.entity.CustomDomainEntity;
import com.nexusiam.common.api.PageQuery;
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

import java.util.Map;

@Tag(name = "自定义域名", description = "域名 CRUD、CNAME/TXT 校验、证书上传（私钥加密存储）")
@RestController
@RequestMapping("/api/v1/custom-domains")
@RequiredArgsConstructor
public class CustomDomainController {

    private final CustomDomainService customDomainService;

    @Operation(summary = "分页查询")
    @GetMapping
    public R<PageResult<Map<String, Object>>> page(PageQuery query) {
        return R.ok(customDomainService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "新增域名，下发 CNAME 目标与 TXT 校验值")
    @PostMapping
    public R<Map<String, Object>> create(@Valid @RequestBody CustomDomainRequest request) {
        CustomDomainEntity entity = customDomainService.create(SecurityUtils.currentTenantId(), request);
        return R.ok(customDomainService.verifyInfo(SecurityUtils.currentTenantId(), entity.getId()));
    }

    @Operation(summary = "更新域名属性")
    @PutMapping("/{id}")
    public R<Void> update(@PathVariable Long id, @Valid @RequestBody CustomDomainRequest request) {
        customDomainService.update(SecurityUtils.currentTenantId(), id, request);
        return R.ok();
    }

    @Operation(summary = "获取 DNS 校验信息")
    @GetMapping("/{id}/verify-info")
    public R<Map<String, Object>> verifyInfo(@PathVariable Long id) {
        return R.ok(customDomainService.verifyInfo(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "执行 DNS TXT 校验")
    @PostMapping("/{id}/verify")
    public R<Map<String, Object>> verify(@PathVariable Long id) {
        return R.ok(customDomainService.verify(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "上传证书（私钥加密存储）")
    @PostMapping("/{id}/certificate")
    public R<Map<String, Object>> uploadCert(@PathVariable Long id, @Valid @RequestBody CertUploadRequest request) {
        return R.ok(customDomainService.uploadCert(SecurityUtils.currentTenantId(), id, request));
    }

    @Operation(summary = "取回证书与私钥明文",
            description = "平台自身不终结 TLS（部署里由 nginx 持有证书），上传的证书要生效必须由运维取回 PEM 装到反代上。"
                    + "明文只在本次响应中出现，审计只落私钥指纹。权限与上传同级：custom-domain:write。")
    @PostMapping("/{id}/certificate/reveal")
    public R<Map<String, Object>> revealCert(@PathVariable Long id) {
        SecurityUtils.requirePermission("custom-domain:write");
        return R.ok(customDomainService.revealCert(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "删除域名")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        customDomainService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }
}

package com.nexusiam.sso.cas.web;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.sso.cas.dto.CasServiceQuery;
import com.nexusiam.sso.cas.dto.CasServiceSaveRequest;
import com.nexusiam.sso.cas.service.CasServiceRegistry;
import com.nexusiam.sso.cas.vo.CasServiceUrlCheckVO;
import com.nexusiam.sso.cas.vo.CasServiceVO;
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
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * CAS 服务注册表管理。权限由 ApiAccessRules 按路径前缀统一裁决
 * （/api/v1/cas-services -&gt; sso:read / sso:write / sso:delete），
 * 变更类接口在方法内再显式声明一次，避免规则表被调整后失去保护。
 */
@Tag(name = "CAS 服务管理", description = "CAS 服务注册、匹配正则维护、属性释放白名单与代理白名单")
@RestController
@RequestMapping("/api/v1/cas-services")
@RequiredArgsConstructor
public class CasServiceController {

    private static final String PERMISSION_WRITE = "sso:write";
    private static final String PERMISSION_DELETE = "sso:delete";

    private final CasServiceRegistry registry;

    @Operation(summary = "分页查询 CAS 服务")
    @GetMapping
    public R<PageResult<CasServiceVO>> page(CasServiceQuery query) {
        return R.ok(registry.page(query));
    }

    @Operation(summary = "查询 CAS 服务详情")
    @GetMapping("/{id}")
    public R<CasServiceVO> detail(@PathVariable Long id) {
        return R.ok(registry.detail(id));
    }

    @Operation(summary = "用真实 service URL 试匹配该条规则，返回是否命中与原因")
    @PostMapping("/{id}/validate-url")
    public R<CasServiceUrlCheckVO> validateUrl(@PathVariable Long id, @RequestParam("service") String service) {
        SecurityUtils.requirePermission(PERMISSION_WRITE);
        return R.ok(registry.validateUrl(id, service));
    }

    @Operation(summary = "创建 CAS 服务，service 正则会当场编译并做回溯探针校验")
    @PostMapping
    public R<CasServiceVO> create(@Valid @RequestBody CasServiceSaveRequest request) {
        SecurityUtils.requirePermission(PERMISSION_WRITE);
        return R.ok(registry.create(request));
    }

    @Operation(summary = "更新 CAS 服务")
    @PutMapping("/{id}")
    public R<CasServiceVO> update(@PathVariable Long id, @Valid @RequestBody CasServiceSaveRequest request) {
        SecurityUtils.requirePermission(PERMISSION_WRITE);
        return R.ok(registry.update(id, request));
    }

    @Operation(summary = "删除 CAS 服务（逻辑删除），删除后该服务的票据立即无法通过校验")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        SecurityUtils.requirePermission(PERMISSION_DELETE);
        registry.delete(id);
        return R.ok();
    }
}

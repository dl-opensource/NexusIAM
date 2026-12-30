package com.nexusiam.openapi.web;

import com.nexusiam.app.dto.AppQuery;
import com.nexusiam.app.service.AppService;
import com.nexusiam.app.support.AppProtocol;
import com.nexusiam.app.vo.AppListVO;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.openapi.catalog.FactoryApiCatalog;
import com.nexusiam.openapi.dto.OpenApiCustomSaveRequest;
import com.nexusiam.openapi.dto.OpenApiGrantSaveRequest;
import com.nexusiam.openapi.service.OpenApiCustomService;
import com.nexusiam.openapi.service.OpenApiDocBuilder;
import com.nexusiam.openapi.service.OpenApiGrantService;
import com.nexusiam.openapi.support.OpenApiOperation;
import com.nexusiam.openapi.vo.OpenApiAppGrantVO;
import com.nexusiam.openapi.vo.OpenApiCustomVO;
import com.nexusiam.openapi.vo.OpenApiDocVO;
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

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 开放 API 的控制台管理端点：文档、应用授权、自定义接口。
 *
 * <p>本组端点与 {@code /open/v1/**} 是两套不同的身份约定：此处是登录用户在控制台配置，
 * 走主安全链的 {@code openapi:read|write|delete}；后者是应用携带访问令牌调用。
 * 合并为一条链会使配置授权的主体与被授权调用的主体共用一套凭据，
 * 形成不易察觉的越权。</p>
 */
@RestController
@RequiredArgsConstructor
@RequestMapping("/api/v1/open-apis")
public class OpenApiAdminController {

    private final FactoryApiCatalog catalog;
    private final OpenApiGrantService grantService;
    private final OpenApiCustomService customService;
    private final OpenApiDocBuilder docBuilder;
    private final AppService appService;

    // ============================== 文档 ==============================

    /** 文档页数据：出厂操作目录与本租户的自定义接口。 */
    @GetMapping("/docs")
    public R<OpenApiDocVO> docs() {
        SecurityUtils.requirePermission("openapi:read");
        return R.ok(docBuilder.build(TenantContext.effectiveTenantId()));
    }

    /** 自定义接口表单中绑定出厂操作的下拉选项。 */
    @GetMapping("/operations")
    public R<List<Map<String, Object>>> operations() {
        SecurityUtils.requirePermission("openapi:read");
        List<Map<String, Object>> items = new ArrayList<>();
        for (OpenApiOperation operation : catalog.operations()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("code", operation.code());
            item.put("name", operation.name());
            item.put("group", operation.group());
            item.put("method", operation.method().name());
            item.put("path", operation.fullPath());
            item.put("permission", operation.permission());
            item.put("pathVariables", operation.pathVariables());
            items.add(item);
        }
        return R.ok(items);
    }

    /** 授权界面可勾选的权限码。 */
    @GetMapping("/permissions")
    public R<List<FactoryApiCatalog.PermissionView>> permissions() {
        SecurityUtils.requirePermission("openapi:read");
        return R.ok(catalog.permissionViews());
    }

    // ============================== 应用授权 ==============================

    /** 应用分页，附带各自的授权码。 */
    @GetMapping("/apps")
    public R<PageResult<OpenApiAppGrantVO>> apps(AppQuery query) {
        SecurityUtils.requirePermission("openapi:read");
        PageResult<AppListVO> page = appService.page(query == null ? new AppQuery() : query);
        // 授权码必须按每一行自身的 tenant_id 查询，而非按当前上下文：
        // 平台管理员可以用 query.tenantId 跨租户列应用（AppService.resolveTenantScope 放行），
        // 此时上下文租户与列表中的应用不是同一个。按上下文查询会一律查空；
        // 且随后的保存会把授权写到上下文租户下，调用方无法查到该行。
        Map<Long, Map<Long, List<String>>> grantsByTenant = new HashMap<>();
        for (AppListVO app : page.getRecords()) {
            Long tenantId = app.getTenantId();
            if (tenantId != null) {
                grantsByTenant.computeIfAbsent(tenantId, grantService::codesByApp);
            }
        }
        return R.ok(page.map(app -> toVO(app,
                grantsByTenant.getOrDefault(app.getTenantId(), Map.of()).get(app.getId()))));
    }

    @GetMapping("/apps/{appId}/grants")
    public R<List<String>> grants(@PathVariable Long appId) {
        SecurityUtils.requirePermission("openapi:read");
        // 授权行按应用自身的租户存储。require() 中还有一道 requireSameTenant：
        // 租户管理员无法取得其他租户的应用，仅平台管理员放行
        Long tenantId = appService.require(appId).getTenantId();
        return R.ok(List.copyOf(grantService.codesOf(tenantId, appId)));
    }

    @PutMapping("/apps/{appId}/grants")
    public R<List<String>> saveGrants(@PathVariable Long appId,
                                      @Valid @RequestBody OpenApiGrantSaveRequest request) {
        SecurityUtils.requirePermission("openapi:write");
        Long tenantId = appService.require(appId).getTenantId();
        return R.ok(grantService.replace(tenantId, appId,
                request.getPermissionCodes(), SecurityUtils.currentUsername()));
    }

    // ============================== 自定义接口 ==============================

    @GetMapping("/custom")
    public R<PageResult<OpenApiCustomVO>> custom(PageQuery query) {
        SecurityUtils.requirePermission("openapi:read");
        return R.ok(customService.page(TenantContext.effectiveTenantId(), query));
    }

    @PostMapping("/custom")
    public R<Map<String, Object>> createCustom(@Valid @RequestBody OpenApiCustomSaveRequest request) {
        SecurityUtils.requirePermission("openapi:write");
        Long id = customService.create(TenantContext.effectiveTenantId(), request, SecurityUtils.currentUsername());
        return R.ok(Map.of("id", id));
    }

    @PutMapping("/custom/{id}")
    public R<Map<String, Object>> updateCustom(@PathVariable Long id,
                                               @Valid @RequestBody OpenApiCustomSaveRequest request) {
        SecurityUtils.requirePermission("openapi:write");
        customService.update(TenantContext.effectiveTenantId(), id, request);
        return R.ok(Map.of("id", id));
    }

    @DeleteMapping("/custom/{id}")
    public R<Map<String, Object>> deleteCustom(@PathVariable Long id) {
        SecurityUtils.requirePermission("openapi:delete");
        customService.delete(TenantContext.effectiveTenantId(), id);
        return R.ok(Map.of("id", id, "deleted", true));
    }

    private OpenApiAppGrantVO toVO(AppListVO app, List<String> grantCodes) {
        OpenApiAppGrantVO vo = new OpenApiAppGrantVO();
        vo.setAppId(app.getId());
        vo.setCode(app.getCode());
        vo.setName(app.getName());
        vo.setProtocol(app.getProtocol());
        vo.setStatus(app.getStatus());
        vo.setClientId(app.getClientId());
        vo.setPermissionCodes(grantCodes == null ? List.of() : List.copyOf(grantCodes));
        vo.setCallable(callable(app.getProtocol()));
        return vo;
    }

    /**
     * 协议是否支持用访问令牌调用开放 API。
     *
     * <p>SAML / CAS / PROXY 这几类应用在授权服务器上没有可校验的客户端凭据，
     * 界面将其标记为不可调用，避免管理员配置授权后仍收到 403。</p>
     */
    private boolean callable(String protocol) {
        try {
            return AppProtocol.parse(protocol).requiresClientCredential();
        } catch (RuntimeException e) {
            return false;
        }
    }
}

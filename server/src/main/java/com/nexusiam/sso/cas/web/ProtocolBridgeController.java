package com.nexusiam.sso.cas.web;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.sso.cas.dto.ProtocolBridgeQuery;
import com.nexusiam.sso.cas.dto.ProtocolBridgeSaveRequest;
import com.nexusiam.sso.cas.service.ProtocolBridgeService;
import com.nexusiam.sso.cas.vo.ProtocolBridgeVO;
import com.nexusiam.sso.cas.vo.UpstreamIdpOptionVO;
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

import java.util.List;

/**
 * 协议转换网关管理。权限由 ApiAccessRules 按路径前缀统一裁决
 * （/api/v1/protocol-bridges -&gt; sso:read / sso:write / sso:delete）。
 */
@Tag(name = "协议转换网关", description = "下游应用协议与上游身份源协议不一致时的 claim 改名规则")
@RestController
@RequestMapping("/api/v1/protocol-bridges")
@RequiredArgsConstructor
public class ProtocolBridgeController {

    private static final String PERMISSION_WRITE = "sso:write";
    private static final String PERMISSION_DELETE = "sso:delete";

    private final ProtocolBridgeService bridgeService;

    @Operation(summary = "分页查询桥接规则")
    @GetMapping
    public R<PageResult<ProtocolBridgeVO>> page(ProtocolBridgeQuery query) {
        return R.ok(bridgeService.page(query));
    }

    @Operation(summary = "上游身份源下拉数据，用于配置桥接规则时选择源协议端")
    @GetMapping("/upstream-idps")
    public R<List<UpstreamIdpOptionVO>> upstreamIdps() {
        return R.ok(bridgeService.upstreamOptions());
    }

    @Operation(summary = "查询桥接规则详情")
    @GetMapping("/{id}")
    public R<ProtocolBridgeVO> detail(@PathVariable Long id) {
        return R.ok(bridgeService.detail(id));
    }

    @Operation(summary = "创建桥接规则，app_id 与 upstream_idp_id 会当场校验存在性与租户归属")
    @PostMapping
    public R<ProtocolBridgeVO> create(@Valid @RequestBody ProtocolBridgeSaveRequest request) {
        SecurityUtils.requirePermission(PERMISSION_WRITE);
        return R.ok(bridgeService.create(request));
    }

    @Operation(summary = "更新桥接规则")
    @PutMapping("/{id}")
    public R<ProtocolBridgeVO> update(@PathVariable Long id,
                                      @Valid @RequestBody ProtocolBridgeSaveRequest request) {
        SecurityUtils.requirePermission(PERMISSION_WRITE);
        return R.ok(bridgeService.update(id, request));
    }

    @Operation(summary = "删除桥接规则（逻辑删除），删除后属性按透传处理")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        SecurityUtils.requirePermission(PERMISSION_DELETE);
        bridgeService.delete(id);
        return R.ok();
    }
}

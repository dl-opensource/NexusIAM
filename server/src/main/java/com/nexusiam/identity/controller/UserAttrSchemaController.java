package com.nexusiam.identity.controller;

import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.identity.dto.UserAttrSchemaSaveRequest;
import com.nexusiam.identity.dto.UserAttrSchemaStatusRequest;
import com.nexusiam.identity.dto.UserAttrSchemaVO;
import com.nexusiam.identity.service.UserAttributeService;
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

import java.util.List;

@Tag(name = "用户扩展字段", description = "扩展字段 Schema 定义：类型/必填/唯一/脱敏/正则")
@RestController
@RequestMapping("/api/v1/user-attr-schemas")
@RequiredArgsConstructor
public class UserAttrSchemaController {

    private final UserAttributeService attributeService;

    @Operation(summary = "扩展字段列表",
            description = "默认只返回启用中的字段；includeDisabled=true 时一并返回已停用的（停用后只能靠它找回来）")
    @GetMapping
    public R<List<UserAttrSchemaVO>> list(
            @RequestParam(required = false, defaultValue = "false") boolean includeDisabled) {
        return R.ok(attributeService.listSchemas(SecurityUtils.currentTenantId(), includeDisabled));
    }

    @Operation(summary = "创建扩展字段")
    @PostMapping
    public R<Long> create(@Valid @RequestBody UserAttrSchemaSaveRequest request) {
        return R.ok(attributeService.createSchema(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "扩展字段详情")
    @GetMapping("/{id}")
    public R<UserAttrSchemaVO> get(@PathVariable Long id) {
        return R.ok(attributeService.getSchema(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "更新扩展字段")
    @PutMapping("/{id}")
    public R<Void> update(@PathVariable Long id, @Valid @RequestBody UserAttrSchemaSaveRequest request) {
        attributeService.updateSchema(SecurityUtils.currentTenantId(), id, request);
        return R.ok();
    }

    @Operation(summary = "停用 / 恢复扩展字段",
            description = "写审计（字段编码、前后状态、原因）。停用后该字段从表单与接口消失，用户已存的历史值仍然保留")
    @PostMapping("/{id}/status")
    public R<Void> changeStatus(@PathVariable Long id,
                                @Valid @RequestBody UserAttrSchemaStatusRequest request) {
        attributeService.changeStatus(SecurityUtils.currentTenantId(), id, request.getStatus(), request.getReason());
        return R.ok();
    }

    @Operation(summary = "删除扩展字段")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        attributeService.deleteSchema(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }
}

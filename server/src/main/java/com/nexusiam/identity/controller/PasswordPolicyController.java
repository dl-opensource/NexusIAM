package com.nexusiam.identity.controller;

import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.identity.dto.PasswordPolicySaveRequest;
import com.nexusiam.identity.dto.PasswordPolicyVO;
import com.nexusiam.identity.dto.PasswordValidateRequest;
import com.nexusiam.identity.service.PasswordPolicyService;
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

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Tag(name = "密码策略", description = "口令策略 CRUD、生效策略查询与口令合规校验")
@RestController
@RequestMapping("/api/v1/password-policies")
@RequiredArgsConstructor
public class PasswordPolicyController {

    private final PasswordPolicyService policyService;

    @Operation(summary = "分页查询密码策略")
    @GetMapping
    public R<PageResult<PasswordPolicyVO>> page(PageQuery query) {
        return R.ok(policyService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "创建密码策略")
    @PostMapping
    public R<Long> create(@Valid @RequestBody PasswordPolicySaveRequest request) {
        return R.ok(policyService.create(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "当前租户生效的密码策略（租户级 → 平台级回退）")
    @GetMapping("/effective")
    public R<PasswordPolicyVO> effective() {
        return R.ok(PasswordPolicyVO.from(policyService.getEffectivePolicy(SecurityUtils.currentTenantId())));
    }

    @Operation(summary = "校验口令是否符合生效策略，返回违规项列表")
    @PostMapping("/validate")
    public R<Map<String, Object>> validate(@Valid @RequestBody PasswordValidateRequest request) {
        List<String> violations = policyService.validate(SecurityUtils.currentTenantId(),
                request.getPassword(), request.getUsername());
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("valid", violations.isEmpty());
        result.put("violations", violations);
        return R.ok(result);
    }

    @Operation(summary = "密码策略详情")
    @GetMapping("/{id}")
    public R<PasswordPolicyVO> get(@PathVariable Long id) {
        return R.ok(policyService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "更新密码策略")
    @PutMapping("/{id}")
    public R<Void> update(@PathVariable Long id, @Valid @RequestBody PasswordPolicySaveRequest request) {
        policyService.update(SecurityUtils.currentTenantId(), id, request);
        return R.ok();
    }

    @Operation(summary = "删除密码策略（平台内置与默认策略不可删）")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        policyService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }
}

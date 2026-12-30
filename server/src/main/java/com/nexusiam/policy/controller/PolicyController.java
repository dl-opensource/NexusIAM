package com.nexusiam.policy.controller;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.policy.dto.DslGrammarVO;
import com.nexusiam.policy.dto.PolicyConvertRequest;
import com.nexusiam.policy.dto.PolicyConvertResult;
import com.nexusiam.policy.dto.PolicyDiffVO;
import com.nexusiam.policy.dto.PolicyExportBundle;
import com.nexusiam.policy.dto.PolicyImportResult;
import com.nexusiam.policy.dto.PolicyJsonSchema;
import com.nexusiam.policy.dto.PolicyQuery;
import com.nexusiam.policy.dto.PolicySimulateRequest;
import com.nexusiam.policy.dto.PolicySimulateResult;
import com.nexusiam.policy.dto.PolicyUpsertRequest;
import com.nexusiam.policy.dto.PolicyVO;
import com.nexusiam.policy.dto.PolicyValidateRequest;
import com.nexusiam.policy.dto.PolicyValidateResult;
import com.nexusiam.policy.dto.PolicyVersionVO;
import com.nexusiam.policy.engine.PolicyEngine;
import com.nexusiam.policy.service.PolicyService;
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
import java.util.Map;

@Tag(name = "策略即代码", description = "PBAC 策略 CRUD、版本管理与回滚、语法校验、DSL ⇄ JSON 互转、试跑、导入导出")
@RestController
@RequestMapping("/api/v1/policies")
@RequiredArgsConstructor
public class PolicyController {

    private final PolicyService policyService;
    private final PolicyEngine policyEngine;

    @Operation(summary = "策略分页检索，支持按编码/名称/模型/启用状态过滤")
    @GetMapping
    public R<PageResult<PolicyVO>> page(PolicyQuery query) {
        return R.ok(policyService.page(query));
    }

    @Operation(summary = "DSL 完整语法说明，供前端策略编辑器做高亮与补全")
    @GetMapping("/dsl-grammar")
    public R<DslGrammarVO> dslGrammar() {
        return R.ok(DslGrammarVO.current());
    }

    @Operation(summary = "结构化策略定义的 JSON Schema，供可视化编辑器渲染表单")
    @GetMapping("/json-schema")
    public R<Map<String, Object>> jsonSchema() {
        return R.ok(PolicyJsonSchema.document());
    }

    @Operation(summary = "引擎运行态：配置项、RBAC 端口是否就位、缓存命中率")
    @GetMapping("/engine")
    public R<Map<String, Object>> engine() {
        return R.ok(policyEngine.describe());
    }

    @Operation(summary = "创建策略；definitionType=JSON 时以 definitionJson 为准，两种形式都会互补落库")
    @PostMapping
    public R<PolicyVO> create(@Valid @RequestBody PolicyUpsertRequest request) {
        return R.ok(policyService.create(request, null, false));
    }

    @Operation(summary = "策略语法校验，返回带行列号的错误清单")
    @PostMapping("/validate")
    public R<PolicyValidateResult> validate(@Valid @RequestBody PolicyValidateRequest request) {
        return R.ok(policyService.validate(request));
    }

    @Operation(summary = "DSL ⇄ 结构化 JSON 双向转换")
    @PostMapping("/convert")
    public R<PolicyConvertResult> convert(@Valid @RequestBody PolicyConvertRequest request) {
        return R.ok(policyService.convert(request));
    }

    @Operation(summary = "策略试跑：返回决策与完整命中链，不写决策日志")
    @PostMapping("/simulate")
    public R<PolicySimulateResult> simulate(@Valid @RequestBody PolicySimulateRequest request) {
        return R.ok(policyService.simulate(request));
    }

    @Operation(summary = "导出策略（JSON），用于多环境迁移；ids 为空时按 filter 导出")
    @PostMapping("/export")
    public R<PolicyExportBundle> export(@RequestParam(required = false) List<Long> ids,
                                        @RequestBody(required = false) PolicyQuery filter) {
        return R.ok(policyService.export(ids, filter));
    }

    @Operation(summary = "批量导入策略；overwrite=true 时按 code 覆盖更新，否则跳过已存在项")
    @PostMapping("/import")
    public R<PolicyImportResult> importBundle(@RequestBody PolicyExportBundle bundle,
                                              @RequestParam(defaultValue = "false") boolean overwrite) {
        return R.ok(policyService.importBundle(bundle, overwrite));
    }

    @Operation(summary = "查询策略详情")
    @GetMapping("/{id}")
    public R<PolicyVO> detail(@PathVariable Long id) {
        return R.ok(policyService.detail(id));
    }

    @Operation(summary = "更新策略；current_version 自增并写入版本快照与 diff")
    @PutMapping("/{id}")
    public R<PolicyVO> update(@PathVariable Long id, @Valid @RequestBody PolicyUpsertRequest request) {
        return R.ok(policyService.update(id, request));
    }

    @Operation(summary = "删除策略（系统内置策略禁止删除，请改为停用）")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        policyService.delete(id);
        return R.ok();
    }

    @Operation(summary = "启用策略，发布事件 POLICY_PUBLISHED")
    @PostMapping("/{id}/enable")
    public R<PolicyVO> enable(@PathVariable Long id,
                              @RequestParam(required = false) String reason) {
        return R.ok(policyService.setEnabled(id, true, reason));
    }

    @Operation(summary = "停用策略")
    @PostMapping("/{id}/disable")
    public R<PolicyVO> disable(@PathVariable Long id,
                               @RequestParam(required = false) String reason) {
        return R.ok(policyService.setEnabled(id, false, reason));
    }

    @Operation(summary = "切换影子模式：dry_run=1 的策略只记录命中链，不参与最终决策")
    @PostMapping("/{id}/dry-run")
    public R<PolicyVO> dryRun(@PathVariable Long id, @RequestParam boolean enabled) {
        return R.ok(policyService.setDryRun(id, enabled));
    }

    @Operation(summary = "版本列表（倒序，只含版本号、变更说明、修改人等元信息；正文与 diff 走单版本接口）")
    @GetMapping("/{id}/versions")
    public R<List<PolicyVersionVO>> versions(@PathVariable Long id) {
        return R.ok(policyService.versions(id));
    }

    @Operation(summary = "查看指定版本的策略内容")
    @GetMapping("/{id}/versions/{version}")
    public R<PolicyVersionVO> version(@PathVariable Long id, @PathVariable Integer version) {
        return R.ok(policyService.version(id, version));
    }

    @Operation(summary = "两个版本之间的差异对比；from 缺省为 to 的上一个版本")
    @GetMapping("/{id}/diff")
    public R<PolicyDiffVO> diff(@PathVariable Long id,
                                @RequestParam(required = false) Integer from,
                                @RequestParam(required = false) Integer to) {
        return R.ok(policyService.diff(id, from, to));
    }

    @Operation(summary = "回滚到指定版本；回滚本身也会产生一个新版本，历史不可变")
    @PostMapping("/{id}/rollback")
    public R<PolicyVO> rollback(@PathVariable Long id,
                                @RequestParam Integer version,
                                @RequestParam(required = false) String summary) {
        return R.ok(policyService.rollback(id, version, summary));
    }
}

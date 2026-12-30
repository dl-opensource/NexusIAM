package com.nexusiam.ueba.controller;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.ueba.dto.AlertRuleQuery;
import com.nexusiam.ueba.dto.AlertRuleSaveRequest;
import com.nexusiam.ueba.dto.BaselineQuery;
import com.nexusiam.ueba.dto.DetectionRunRequest;
import com.nexusiam.ueba.service.AlertRuleService;
import com.nexusiam.ueba.service.AnomalyDetectionService;
import com.nexusiam.ueba.service.BaselineService;
import com.nexusiam.ueba.vo.AlertRuleVO;
import com.nexusiam.ueba.vo.BaselineRebuildVO;
import com.nexusiam.ueba.vo.BaselineVO;
import com.nexusiam.ueba.vo.DetectionRunVO;
import com.nexusiam.ueba.vo.DetectionTypeVO;
import com.nexusiam.ueba.vo.SubjectBehaviorVO;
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
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDateTime;
import java.util.List;

/**
 * UEBA 行为分析接口：基线、检测规则与检测触发。
 *
 * <p>规则挂在 {@code /api/v1/ueba/**} 而不是 {@code /api/v1/alert-rules}：{@code ApiAccessRules}
 * 里只登记了 {@code /api/v1/ueba → ueba} 与 {@code /api/v1/alerts → alert} 两个前缀，
 * 而它的前缀匹配是 {@code equals || startsWith(prefix + "/")}，{@code /api/v1/alert-rules}
 * 既不会命中 {@code alert} 也没有自己的模块，结果是整条路径被判 DENIED。
 * 语义上也更顺：告警是检测的<b>产物</b>（{@code alert} 模块），规则与基线是检测引擎的<b>配置与地基</b>
 * （{@code ueba} 模块），两者本来就分属 {@code BuiltInCatalog} 里的两个权限前缀。</p>
 *
 * <p>门禁：GET → {@code ueba:read}，POST/PUT/PATCH → {@code ueba:write}，DELETE → {@code ueba:delete}。
 * 平台内置规则（{@code tenant_id = 0}）的写操作由 {@code AlertRuleService.requireMutable} 拒绝，
 * 租户要改判据就建一条同编码的覆盖规则——这道限制在服务层，控制器不重复。</p>
 */
@Tag(name = "UEBA 行为分析", description = "行为基线查询与重建、检测规则管理、手动触发异常扫描")
@RestController
@RequestMapping("/api/v1/ueba")
@RequiredArgsConstructor
public class UebaController {

    private final BaselineService baselineService;
    private final AlertRuleService ruleService;
    private final AnomalyDetectionService detectionService;

    // ============================== 基线 ==============================

    @Operation(summary = "分页查询行为基线桶，一行 = 一个主体在一个维度上的一个取值（如某用户的 H07 时段、CN 地区）")
    @GetMapping("/baselines")
    public R<PageResult<BaselineVO>> baselines(@Valid BaselineQuery query) {
        return R.ok(baselineService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "单个主体的完整行为画像：常用时段/地点/设备/资源/工具的分布，以及日均登录次数与标准差")
    @GetMapping("/baselines/subject")
    public R<SubjectBehaviorVO> subjectProfile(@RequestParam Long subjectId,
                                              @RequestParam(required = false) String subjectType) {
        return R.ok(baselineService.subjectProfile(SecurityUtils.currentTenantId(), subjectType, subjectId));
    }

    @Operation(summary = "本租户基线最近一次计算时间；为 null 表示尚未计算，此时所有依赖基线的检测都会静默跳过")
    @GetMapping("/baselines/last-computed-at")
    public R<LocalDateTime> lastComputedAt() {
        return R.ok(baselineService.lastComputedAt(SecurityUtils.currentTenantId()));
    }

    /**
     * 手动重建基线。
     *
     * <p>给出 {@code subjectId} 时只重算该主体（新账号入网后立刻可用，不必等夜间任务）；
     * 不给时重算整个租户。刻意不提供「重算全部租户」的手动入口——那是夜间任务的职责，
     * 让一次 HTTP 请求同步扫完所有租户的审计历史，会使任一租户管理员可借此耗尽全站资源。</p>
     */
    @Operation(summary = "手动重建基线：给出 subjectId 只重算该主体，不给则重算整个租户（同步执行，可能耗时数十秒）")
    @PostMapping("/baselines/rebuild")
    public R<BaselineRebuildVO> rebuild(@RequestParam(required = false) Long subjectId,
                                       @RequestParam(required = false) String subjectType) {
        long tenantId = SecurityUtils.currentTenantId();
        BaselineRebuildVO result = subjectId == null
                ? baselineService.rebuildTenant(tenantId)
                : baselineService.rebuildSubject(tenantId, subjectType, subjectId);
        return R.ok(result);
    }

    // ============================== 检测规则 ==============================

    @Operation(summary = "分页查询告警规则，默认同时返回本租户规则与生效中的平台内置规则（onlyOwn=true 只看自定义）")
    @GetMapping("/rules")
    public R<PageResult<AlertRuleVO>> rules(@Valid AlertRuleQuery query) {
        return R.ok(ruleService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "检测类型目录：每种检测的含义、默认严重度/窗口/自动处置、是否需要基线、是否实时，以及可用的阈值键")
    @GetMapping("/detection-types")
    public R<List<DetectionTypeVO>> detectionTypes() {
        return R.ok(ruleService.catalog());
    }

    @Operation(summary = "规则详情；platform=true 表示平台内置只读，overridden=true 表示本租户已有同编码覆盖")
    @GetMapping("/rules/{id}")
    public R<AlertRuleVO> rule(@PathVariable Long id) {
        return R.ok(ruleService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "新建规则；与平台内置规则同编码时表示覆盖平台默认值")
    @PostMapping("/rules")
    public R<Long> createRule(@Valid @RequestBody AlertRuleSaveRequest request) {
        return R.ok(ruleService.create(SecurityUtils.currentTenantId(), request,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "更新规则；平台内置规则不可改，需要改判据请新建一条同编码的租户覆盖规则")
    @PutMapping("/rules/{id}")
    public R<Void> updateRule(@PathVariable Long id, @Valid @RequestBody AlertRuleSaveRequest request) {
        ruleService.update(SecurityUtils.currentTenantId(), id, request);
        return R.ok();
    }

    @Operation(summary = "启用/停用规则。停用立即生效：下一轮检测不再加载它，但已产生的告警不受影响")
    @PatchMapping("/rules/{id}/enabled")
    public R<Void> changeRuleEnabled(@PathVariable Long id, @RequestParam boolean enabled) {
        ruleService.changeEnabled(SecurityUtils.currentTenantId(), id, enabled);
        return R.ok();
    }

    @Operation(summary = "删除规则；平台内置规则不可删，只能停用其租户覆盖")
    @DeleteMapping("/rules/{id}")
    public R<Void> deleteRule(@PathVariable Long id) {
        ruleService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }

    // ============================== 检测触发 ==============================

    /**
     * 手动触发一轮批量检测。
     *
     * <p>这个入口是必需的，不是锦上添花：调阈值时若不能立刻看到效果，规则调优就只能等第二天凌晨
     * 或者去翻日志，两者都会变成盲调。{@code dryRun=true} 走完全部判定与解释生成但不落库、不通知、
     * 不执行自动处置，并且同样报告「这条在冷却期内」，因此试运行显示的条数与真跑一致。</p>
     *
     * <p>同步执行且只作用于当前租户：单租户一次扫描受 {@code max-scan-records-per-tenant} 与
     * {@code max-alerts-per-scan} 双重限额，请求耗时是有界的。跨租户的整轮扫描由夜间任务负责，
     * 这里不提供入口。</p>
     */
    @Operation(summary = "手动触发一轮批量检测（同步，仅当前租户）；dryRun=true 只返回将要产生的告警，不落库不通知不处置")
    @PostMapping("/detection-runs")
    public R<DetectionRunVO> runDetection(@Valid @RequestBody(required = false) DetectionRunRequest request) {
        return R.ok(detectionService.detectManually(SecurityUtils.currentTenantId(),
                request == null ? new DetectionRunRequest() : request));
    }
}

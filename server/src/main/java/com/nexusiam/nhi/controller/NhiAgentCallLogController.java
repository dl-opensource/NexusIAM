package com.nexusiam.nhi.controller;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.nhi.dto.AgentCallLogQuery;
import com.nexusiam.nhi.dto.AgentCallLogRequest;
import com.nexusiam.nhi.service.NhiAgentCallLogService;
import com.nexusiam.nhi.vo.AgentCallLogVO;
import com.nexusiam.nhi.vo.AgentCallReportVO;
import com.nexusiam.nhi.vo.AgentCallStatVO;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Agent 工具调用审计（{@code nxi_agent_call_log}）接口。
 *
 * <p>写入面向协议层与 Agent 自报，读取面向安全运营。两类调用都不返回工具入参与
 * 返回值的原文 —— 库里本来就只有摘要，这不是接口层的裁剪，而是数据层就不存在。</p>
 *
 * <p>审计明细没有删除接口：调用流水是证据，清理只按保留期由内部任务执行。</p>
 */
@Tag(name = "Agent 调用审计", description = "哪个 Agent、代表谁、调用了什么工具、策略如何裁决、结果如何；只存摘要，不存原文")
@RestController
@RequestMapping("/api/v1/agent-call-logs")
@RequiredArgsConstructor
public class NhiAgentCallLogController {

    private static final String PERM_READ = "agent:read";
    private static final String PERM_INVOKE = "agent:invoke";

    private final NhiAgentCallLogService callLogService;

    @Operation(summary = "分页查询调用明细，支持按 Agent/调用类型/工具/裁决/结果/traceId/委派/会话过滤",
            description = "默认统计最近 30 天；deniedOnly=true 只看被拒绝的调用，是排查越权尝试的第一入口。")
    @GetMapping
    public R<PageResult<AgentCallLogVO>> page(AgentCallLogQuery query) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(callLogService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "租户维度各 Agent 调用量排行，用于全局态势与配额巡检")
    @GetMapping("/top-agents")
    public R<List<AgentCallStatVO>> topAgents(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime to,
            @RequestParam(required = false, defaultValue = "10") int limit) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(callLogService.topAgents(SecurityUtils.currentTenantId(), from, to, limit));
    }

    @Operation(summary = "单个 Agent 的调用画像：总览 + 按天趋势 + 工具排行 + 最近明细")
    @GetMapping("/agents/{agentId}/report")
    public R<AgentCallReportVO> report(@PathVariable Long agentId, AgentCallLogQuery query) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(callLogService.report(SecurityUtils.currentTenantId(), agentId, query));
    }

    @Operation(summary = "单个 Agent 的调用总览：裁决分布、结果分布、时延与代表用户数")
    @GetMapping("/agents/{agentId}/stats")
    public R<AgentCallStatVO> stats(
            @PathVariable Long agentId,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime to) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(callLogService.statOfAgent(SecurityUtils.currentTenantId(), agentId, from, to));
    }

    @Operation(summary = "单个 Agent 的工具排行：调用量、拒绝量与平均时延")
    @GetMapping("/agents/{agentId}/top-tools")
    public R<List<AgentCallStatVO>> topTools(
            @PathVariable Long agentId,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime to,
            @RequestParam(required = false, defaultValue = "10") int limit) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(callLogService.topTools(SecurityUtils.currentTenantId(), agentId, from, to, limit));
    }

    @Operation(summary = "单个 Agent 的按天调用趋势，bucket 为 yyyy-MM-dd")
    @GetMapping("/agents/{agentId}/daily")
    public R<List<AgentCallStatVO>> daily(
            @PathVariable Long agentId,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime to) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(callLogService.dailySeries(SecurityUtils.currentTenantId(), agentId, from, to));
    }

    @Operation(summary = "调用明细详情")
    @GetMapping("/{id}")
    public R<AgentCallLogVO> get(@PathVariable Long id) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(callLogService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "上报一次工具调用",
            description = "供协议层与 Agent 自报使用。arguments 与 result 只用于在服务端算出"
                    + "长度与 SHA-256 摘要，原文不会落库、也不会在任何响应里回显；调用方若已经算好摘要，"
                    + "可直接传 argumentsDigest / resultDigest 让原文完全不进请求体。"
                    + "未给出 agentId 时取当前认证主体（要求是 Agent 凭证）。")
    @PostMapping
    public R<AgentCallLogVO> record(@Valid @RequestBody AgentCallLogRequest request) {
        SecurityUtils.requirePermission(PERM_INVOKE);
        return R.ok(callLogService.record(SecurityUtils.currentTenantId(), request));
    }
}

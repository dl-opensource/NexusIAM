package com.nexusiam.sync.controller;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.sync.dto.ScheduledJobQuery;
import com.nexusiam.sync.dto.SyncJobQuery;
import com.nexusiam.sync.dto.SyncLogQuery;
import com.nexusiam.sync.dto.SyncStartRequest;
import com.nexusiam.sync.service.SyncJobService;
import com.nexusiam.sync.vo.ScheduledJobVO;
import com.nexusiam.sync.vo.SyncDryRunVO;
import com.nexusiam.sync.vo.SyncJobVO;
import com.nexusiam.sync.vo.SyncLogVO;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 同步任务（{@code nxi_sync_job} / {@code nxi_sync_log} / {@code nxi_scheduled_job}）对外接口。
 *
 * <p>触发是异步的：{@code POST /api/v1/sync-jobs} 立刻返回任务 ID，实际拉取跑在
 * {@code syncExecutor} 上，前端应轮询任务详情看计数器。取消是协作式的（写 Redis 取消信号，
 * 同步循环在下一页边界退出），因此取消接口返回成功不等于任务已停。</p>
 *
 * <p>同一身份源同时只允许一个运行中任务：并发保护由 {@code SyncLock}（Redis SETNX）与
 * 服务层的运行中检查共同完成，重复触发返回 409 而不是排队。</p>
 */
@Tag(name = "同步任务", description = "身份源同步的触发、试跑、取消与历史/明细查询")
@RestController
@RequestMapping("/api/v1/sync-jobs")
@RequiredArgsConstructor
public class SyncJobController {

    private final SyncJobService syncJobService;

    @Operation(summary = "分页查询同步任务历史，按开始时间倒序，含各项计数器")
    @GetMapping
    public R<PageResult<SyncJobVO>> page(SyncJobQuery query) {
        return R.ok(syncJobService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "当前正在运行的同步任务（含定时触发起来的），用于总览页的实时状态")
    @GetMapping("/running")
    public R<List<SyncJobVO>> running() {
        return R.ok(syncJobService.running(SecurityUtils.currentTenantId()));
    }

    @Operation(summary = "分页查询定时同步计划及其上次/下次执行时间与累计失败次数")
    @GetMapping("/schedules")
    public R<PageResult<ScheduledJobVO>> schedules(ScheduledJobQuery query) {
        return R.ok(syncJobService.schedules(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "同步任务详情，含读取/新建/更新/停用/删除/跳过/失败计数器与明细条数")
    @GetMapping("/{id}")
    public R<SyncJobVO> get(@PathVariable Long id) {
        return R.ok(syncJobService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "同步明细日志分页查询，可按外部 ID / 对象 ID 定位单个用户并展开字段级 diff")
    @GetMapping("/{id}/logs")
    public R<PageResult<SyncLogVO>> logs(@PathVariable Long id, SyncLogQuery query) {
        return R.ok(syncJobService.logs(SecurityUtils.currentTenantId(), id, query));
    }

    @Operation(summary = "手动触发一次同步：direction 留空则按身份源配置的方向执行，"
            + "BIDIRECTIONAL 会产生入站与出站两条任务；返回第一条任务 ID，执行在后台异步进行")
    @PostMapping
    public R<Long> start(@Valid @RequestBody SyncStartRequest request) {
        SecurityUtils.requirePermission("sync:run");
        return R.ok(syncJobService.start(SecurityUtils.currentTenantId(), request,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "试跑：完整走一遍拉取+字段映射+匹配键解析但不写任何业务数据，同步返回统计（会阻塞数秒）")
    @PostMapping("/dry-run")
    public R<SyncDryRunVO> dryRun(@RequestParam Long sourceId) {
        SecurityUtils.requirePermission("sync:run");
        return R.ok(syncJobService.dryRun(SecurityUtils.currentTenantId(), sourceId,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "请求取消一个仍在运行的任务；协作式取消，返回成功不等于任务已停，需轮询任务状态")
    @PostMapping("/{id}/cancel")
    public R<Void> cancel(@PathVariable Long id) {
        SecurityUtils.requirePermission("sync:cancel");
        syncJobService.cancel(SecurityUtils.currentTenantId(), id, SecurityUtils.currentUsername());
        return R.ok();
    }
}

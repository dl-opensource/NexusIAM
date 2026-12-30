package com.nexusiam.ueba.controller;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.ueba.dto.AlertActionRequest;
import com.nexusiam.ueba.dto.AlertQuery;
import com.nexusiam.ueba.service.AlertService;
import com.nexusiam.ueba.support.UebaTime;
import com.nexusiam.ueba.vo.AlertStatsVO;
import com.nexusiam.ueba.vo.AlertVO;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDateTime;

/**
 * 安全告警处置接口（{@code nxi_alert}）。
 *
 * <p>门禁由 {@code ApiAccessRules} 的前缀映射统一给出：GET → {@code alert:read}、
 * POST/PUT/PATCH → {@code alert:write}、DELETE → {@code alert:delete}。
 * 控制器不重复做权限判断，避免两处规则漂移。</p>
 *
 * <p>控制器也不写审计：告警的每一次状态推进、补发与删除都由 {@link AlertService} 在事务内落审计，
 * 并且 {@code AuditService.enrich} 会从当前 {@code SecurityContext} 补齐操作人——
 * 控制器再记一遍只会让同一动作在审计链里出现两条。这里要做的只是把操作人显式传给服务层。</p>
 *
 * <p>租户一律取自登录上下文，不接受请求参数：改一个 query 就能看到其他租户的安全事件，
 * 是这个接口能犯的最严重错误。</p>
 */
@Tag(name = "安全告警", description = "UEBA 与阈值检测产生的告警的检索、处置、补发与删除")
@RestController
@RequestMapping("/api/v1/alerts")
@RequiredArgsConstructor
public class AlertController {

    private final AlertService alertService;

    @Operation(summary = "分页检索告警，按 ID 倒序；支持状态、严重度、检测类型、规则、主体、处置人、通知状态与时间范围过滤")
    @GetMapping
    public R<PageResult<AlertVO>> page(AlertQuery query) {
        return R.ok(alertService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "未归档告警数（OPEN + ACKNOWLEDGED + INVESTIGATING），供导航栏角标与态势大屏使用")
    @GetMapping("/count-open")
    public R<Long> countOpen() {
        return R.ok(alertService.countOpen(SecurityUtils.currentTenantId()));
    }

    @Operation(summary = "告警态势统计：按状态/严重度/检测类型的分布、Top 主体与 Top 规则、平均处置时长与误报率")
    @GetMapping("/stats")
    public R<AlertStatsVO> stats(@RequestParam(required = false) String from,
                                 @RequestParam(required = false) String to) {
        LocalDateTime start = UebaTime.parse(from);
        LocalDateTime end = UebaTime.parseEnd(to);
        UebaTime.assertOrdered(start, end);
        return R.ok(alertService.stats(SecurityUtils.currentTenantId(), start, end));
    }

    @Operation(summary = "告警详情，含证据 JSON、解释文本、关联审计 ID 与当前状态下允许的后续状态")
    @GetMapping("/{id}")
    public R<AlertVO> get(@PathVariable Long id) {
        return R.ok(alertService.get(SecurityUtils.currentTenantId(), id));
    }

    /**
     * 确认告警。
     *
     * <p>请求体可省略；只取 {@code resolutionNote}。{@code status} 与 {@code assigneeId} 被忽略是有意的：
     * 确认的语义就是「<b>我</b>看见了并接管」，处置人必须是当前操作者，
     * 允许把它指派给别人会让「已确认」变成一种可以甩出去的状态。</p>
     */
    @Operation(summary = "确认告警（OPEN → ACKNOWLEDGED），处置人记为当前操作者；请求体可省略，只取 resolutionNote")
    @PostMapping("/{id}/acknowledge")
    public R<AlertVO> acknowledge(@PathVariable Long id,
                                  @Valid @RequestBody(required = false) AlertActionRequest request) {
        String note = request == null ? null : request.getResolutionNote();
        return R.ok(alertService.acknowledge(SecurityUtils.currentTenantId(), id, note,
                SecurityUtils.currentUserId(), SecurityUtils.currentUsername()));
    }

    @Operation(summary = "推进告警状态：转调查 / 关单 / 判定误报 / 关闭；关单必须给出 resolutionNote，已归档的告警不能重新打开")
    @PostMapping("/{id}/status")
    public R<AlertVO> transit(@PathVariable Long id, @Valid @RequestBody AlertActionRequest request) {
        return R.ok(alertService.resolve(SecurityUtils.currentTenantId(), id, request,
                SecurityUtils.currentUserId(), SecurityUtils.currentUsername()));
    }

    /**
     * 只补充处置备注与指派人，不推进状态。
     *
     * <p>不指定 {@code assigneeId} 时服务层会把处置人记为当前操作者——
     * 「我来补一条调查记录」本身就意味着接手，这与确认动作的语义保持一致。</p>
     *
     * <p>这里刻意复制一份请求体并丢掉 {@code status}：{@code AlertService.annotate} 与
     * {@code resolve} 共用同一个内部 {@code act()}，请求体里带了状态就会真的推进状态，
     * 而审计事件仍然记成 {@code alert.annotated}——一次状态变更被贴上「只改了备注」的标签，
     * 事后复盘时就查不到关单动作是谁做的了。</p>
     */
    @Operation(summary = "补充处置备注 / 改派处置人，不改变状态；status 字段被忽略")
    @PatchMapping("/{id}")
    public R<AlertVO> annotate(@PathVariable Long id, @Valid @RequestBody AlertActionRequest request) {
        AlertActionRequest body = new AlertActionRequest();
        body.setResolutionNote(request.getResolutionNote());
        body.setAssigneeId(request.getAssigneeId());
        return R.ok(alertService.annotate(SecurityUtils.currentTenantId(), id, body,
                SecurityUtils.currentUserId(), SecurityUtils.currentUsername()));
    }

    @Operation(summary = "重新分发通知。首次通知失败后修好了模板或收件人，用它补发而不必重跑检测")
    @PostMapping("/{id}/renotify")
    public R<AlertVO> renotify(@PathVariable Long id) {
        return R.ok(alertService.renotify(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "删除告警；仅允许删除已归档（RESOLVED / FALSE_POSITIVE / CLOSED）的告警")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        alertService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }
}

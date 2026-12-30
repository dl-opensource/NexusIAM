package com.nexusiam.governance.controller;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.governance.dto.AccessReviewQuery;
import com.nexusiam.governance.dto.AccessReviewSaveRequest;
import com.nexusiam.governance.dto.ReviewItemDecisionRequest;
import com.nexusiam.governance.dto.ReviewItemQuery;
import com.nexusiam.governance.service.AccessReviewService;
import com.nexusiam.governance.vo.AccessReviewItemVO;
import com.nexusiam.governance.vo.AccessReviewReportVO;
import com.nexusiam.governance.vo.AccessReviewVO;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletResponse;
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

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

/**
 * 访问审查（权限复审，{@code nxi_access_review} / {@code nxi_access_review_item}）对外接口。
 *
 * <p><b>两类端点的授权口径不同</b>，与 {@code ApprovalTaskController} 一致。</p>
 *
 * <p>活动管理（增删改查、生成明细、收尾、报告）是<b>合规官视角</b>：可读取全租户「谁持有什么权限」
 * 以及每个人的处置意见，因此必须由 {@code review:*} 权限点控制。可用动作只有内置目录里的四个：
 * {@code review:read}（查看与报告）、{@code review:write}（建/改/收尾/作废）、
 * {@code review:delete}（删除）、{@code review:run}（立即生成明细、执行超期处置）。</p>
 *
 * <p>「我的待审明细」与「处置」是<b>审查人自助视角</b>：作为审查主力的往往是直属主管、应用负责人，
 * 他们通常不持有任何 {@code review:*} 权限点，加上这些权限点会使端点直接不可用。因此这里<b>只要求登录</b>，
 * 越权由服务层拦截：{@code AccessReviewService#decide} 会校验当前登录人确实是该明细快照时刻固化的
 * {@code reviewer_id}（未分配明细与持 {@code review:run} 的合规官例外，且都会写审计）。
 * 请求体里也不接受 reviewerId：行为人只能来自登录态。</p>
 *
 * <p>租户一律取自登录上下文，不接受请求参数，否则修改一个 query 即可读到其他租户的授权全景。</p>
 */
@Tag(name = "访问审查", description = "审查活动的创建/生成明细/收尾/报告，以及审查人自己的待处置队列与逐条处置（保留/回收/收窄）")
@RestController
@RequestMapping("/api/v1/access-reviews")
@RequiredArgsConstructor
public class AccessReviewController {

    private final AccessReviewService accessReviewService;

    /** UTF-8 BOM：Excel 依据它识别文件编码为 UTF-8，缺少时中文表头在 Windows 上显示为错误字符。 */
    private static final byte[] UTF8_BOM = {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF};

    // ============================== 审查人自助（仅需登录） ==============================

    @Operation(summary = "我的待审查明细队列，审查人恒为当前登录人",
            description = "reviewerId 不接受外部指定：否则改一个参数就能翻看甚至代处置他人的审查明细。"
                    + "按归属租户取，不随平台管理员的租户切换而变。"
                    + "decision 留空即只返回待处置（PENDING）；要看自己已处置的历史再显式传 KEEP/REVOKE/MODIFY。"
                    + "返回体里的 grantStillActive 表示该授权此刻是否仍然生效——快照之后可能已被到期清扫或"
                    + "人工回收收走，此时无需再点回收。")
    @GetMapping("/my-items")
    public R<PageResult<AccessReviewItemVO>> myItems(ReviewItemQuery query) {
        return R.ok(accessReviewService.myItems(SecurityUtils.homeTenantId(), requireCurrentUserId(), query));
    }

    @Operation(summary = "我的待审查明细数量，用于门户角标轮询")
    @GetMapping("/my-items/count")
    public R<Long> myItemCount() {
        return R.ok(accessReviewService.myPendingCount(SecurityUtils.homeTenantId(), requireCurrentUserId()));
    }

    @Operation(summary = "处置一条审查明细：KEEP 保留 / REVOKE 回收 / MODIFY 收窄保留",
            description = "只有该明细快照时刻固化的审查人本人可以处置（未分配明细允许租户管理员或持 review:run "
                    + "的合规官兜底，并记审计）。REVOKE 会真正调用授权模块回收角色绑定或应用授权，"
                    + "MODIFY 走授权的 upsert 路径改写到期时间（角色绑定还可改写组织生效范围），"
                    + "因此缓存失效、授权审计与领域事件一个都不会漏。MODIFY 必须给出晚于当前时间的 "
                    + "modifyExpireAt。重复处置允许，用于纠正误操作，审计里以 redecided 标记。")
    @PostMapping("/items/{itemId}/decision")
    public R<AccessReviewItemVO> decide(@PathVariable Long itemId,
                                        @Valid @RequestBody ReviewItemDecisionRequest request) {
        return R.ok(accessReviewService.decideAsReviewer(itemId, request,
                requireCurrentUserId(), SecurityUtils.currentUsername()));
    }

    // ============================== 活动查询（管理视角） ==============================

    @Operation(summary = "分页查询审查活动，可按状态、范围类型、审查人策略、是否超期、完成度上限过滤",
            description = "返回体带冗余计数算出的 completionPercent / revokePercent，以及当前登录人在该活动下"
                    + "待处置的明细数 myPendingItems，列表页无需再逐行 count 明细表。")
    @GetMapping
    public R<PageResult<AccessReviewVO>> page(AccessReviewQuery query) {
        SecurityUtils.requirePermission("review:read");
        return R.ok(accessReviewService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "审查活动详情，scopeNames / reviewerNames 已由服务层批量回填")
    @GetMapping("/{id}")
    public R<AccessReviewVO> get(@PathVariable Long id) {
        SecurityUtils.requirePermission("review:read");
        return R.ok(accessReviewService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "审查活动明细列表（管理视角），支持按结论、授权类型、主体、审查人、是否已落地过滤",
            description = "与 /my-items 的区别是这里可以看全活动、看别人处置了什么，因此要求 review:read。"
                    + "传 onlyMine=true 可退化为只看自己的那部分。")
    @GetMapping("/{id}/items")
    public R<PageResult<AccessReviewItemVO>> items(@PathVariable Long id, ReviewItemQuery query) {
        SecurityUtils.requirePermission("review:read");
        return R.ok(accessReviewService.items(SecurityUtils.currentTenantId(), id, query));
    }

    @Operation(summary = "审查明细详情，含授权行的实时状态回查")
    @GetMapping("/items/{itemId}")
    public R<AccessReviewItemVO> item(@PathVariable Long itemId) {
        SecurityUtils.requirePermission("review:read");
        return R.ok(accessReviewService.item(SecurityUtils.currentTenantId(), itemId));
    }

    @Operation(summary = "访问审查报告",
            description = "合规交付物：汇总数字 + 按审查人分组的进度（谁审了多少、还剩多少、收掉了多少）"
                    + "按授权类型分组的统计 + 回收/收窄清单 + 仍未处置清单（最多 200 条）。"
                    + "活动未收尾也能出，用于中途催办。")
    @GetMapping("/{id}/report")
    public R<AccessReviewReportVO> report(@PathVariable Long id) {
        SecurityUtils.requirePermission("review:read");
        return R.ok(accessReviewService.report(SecurityUtils.currentTenantId(), id));
    }

    /**
     * 导出审查报告明细 CSV。
     *
     * <p><b>权限码单列成 {@code review:export}</b>，不复用 {@code review:read}：能看审查进度
     * 不等于能把全租户的权限矩阵打成一份文件带走。与 {@code audit:export} 是同一个决策。
     * 前端按钮必须按这个码收口，否则管理员填完才发现 403。</p>
     *
     * <p><b>用 POST 而不是 GET</b>：导出的是「谁持有什么权限」的完整清单，
     * 活动编码与操作人一旦进了查询串就会落在访问日志、代理日志与浏览器历史里。
     * 目前没有其它参数，但接口形态按「以后要带筛选」定，避免再改一次方法签名。</p>
     *
     * <p>返回文件流而不是 {@code R<T>} 信封：这是下载端点，与用户 / 审计导出一致。
     * 信封里包一个 base64 会让几万行的报告在浏览器里多占一倍内存。</p>
     */
    @Operation(summary = "导出审查报告明细 CSV（全量）",
            description = "导出整场审查的全部明细，不套用报告抽屉的 2000 / 200 条上限；"
                    + "需要 review:export，导出动作本身写审计（活动编码、行数、操作人）。")
    @PostMapping(value = "/{id}/export", produces = "text/csv;charset=UTF-8")
    public void export(@PathVariable Long id, HttpServletResponse response) {
        SecurityUtils.requirePermission("review:export");
        // 先确认活动存在且在本次请求的读范围里，再动响应头。
        // 头一旦发出去就改不回来了：后续抛出的错误信封会被浏览器当成一份 CSV 落盘，
        // 用户拿到的是一个「access-review-9.csv」里装着 JSON 的文件，看不到「活动不存在」。
        accessReviewService.requireReview(SecurityUtils.currentTenantId(), id);
        response.setContentType("text/csv;charset=UTF-8");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setHeader("Content-Disposition", "attachment; filename=\"access-review-" + id + ".csv\"");
        try {
            OutputStream out = response.getOutputStream();
            // BOM 供 Excel 识别编码：缺少 BOM 时中文表头在 Windows 上显示为错误字符
            out.write(UTF8_BOM);
            accessReviewService.exportCsv(SecurityUtils.currentTenantId(), id,
                    SecurityUtils.currentUsername(), out);
            out.flush();
        } catch (IOException e) {
            throw new BizException(ErrorCode.INTERNAL_ERROR, "导出审查报告失败: " + e.getMessage(), e);
        }
    }

    // ============================== 活动维护（管理视角） ==============================

    @Operation(summary = "创建审查活动",
            description = "范围由 scopeType + scopeIds 表达（ORG 含子组织、ROLE、APP、TENANT 全租户），"
                    + "审查人由 reviewerStrategy 推导（ORG_LEADER / ROLE_OWNER / APP_OWNER / FIXED_USER）。"
                    + "startImmediately 默认 true，即创建时立刻拍下当前授权快照、把推导出的审查人固化到每条明细上"
                    + "并发站内信通知；传 false 则留在 DRAFT，之后调用生成明细接口再开始。"
                    + "code 留空按 AR-yyyyMMdd-序号 自动生成。")
    @PostMapping
    public R<Long> create(@Valid @RequestBody AccessReviewSaveRequest request) {
        SecurityUtils.requirePermission("review:write");
        return R.ok(accessReviewService.create(SecurityUtils.currentTenantId(), request,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "更新审查活动",
            description = "审查窗口天数与超时动作任何时候都能改（那是审查快超期时的补救手段）；"
                    + "范围与审查人策略只允许在 DRAFT 阶段改——明细是快照时刻拍下的事实，"
                    + "活动开始后改范围会让「已审的那批」与「活动声称的范围」对不上，报告即失去合规意义。")
    @PutMapping("/{id}")
    public R<Void> update(@PathVariable Long id, @Valid @RequestBody AccessReviewSaveRequest request) {
        SecurityUtils.requirePermission("review:write");
        accessReviewService.update(SecurityUtils.currentTenantId(), id, request, SecurityUtils.currentUsername());
        return R.ok();
    }

    @Operation(summary = "作废审查活动",
            description = "与删除的区别：作废保留已做出的处置记录供事后回看，明细不再可处置；"
                    + "删除只允许在尚未产生任何处置记录时进行。")
    @PostMapping("/{id}/cancel")
    public R<Void> cancel(@PathVariable Long id, @RequestParam(required = false) String reason) {
        SecurityUtils.requirePermission("review:write");
        accessReviewService.cancel(SecurityUtils.currentTenantId(), id, reason, SecurityUtils.currentUsername());
        return R.ok();
    }

    @Operation(summary = "删除审查活动；已产生处置记录时拒绝",
            description = "明细是复审的合规留痕，删掉活动会让报告无法复现，因此已有决策的活动请改为作废。"
                    + "未产生决策时连同明细一起清掉，避免留下孤儿快照。")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        SecurityUtils.requirePermission("review:delete");
        accessReviewService.delete(SecurityUtils.currentTenantId(), id, SecurityUtils.currentUsername());
        return R.ok();
    }

    @Operation(summary = "立即生成审查明细（拍当前授权快照）并把活动推进到进行中",
            description = "可重复调用：已存在的授权行不会重复建明细、也不会覆盖已有决策，只补上快照之后新出现的"
                    + "授权，因此审查期间新授予的权限会被第二轮生成纳入。limit 控制单次快照上限，"
                    + "防止 TENANT 范围造成数据库过载；description 只拼进审查通知正文，不落库。")
    @PostMapping("/{id}/items/generate")
    public R<Integer> generateItems(@PathVariable Long id,
                                    @RequestParam(required = false) Integer limit,
                                    @RequestParam(required = false) String description) {
        SecurityUtils.requirePermission("review:run");
        return R.ok(accessReviewService.generateItems(SecurityUtils.currentTenantId(), id, limit, description,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "收尾审查活动：剩余未决策明细按活动配置的默认动作处置",
            description = "autoRevokeOnTimeout=true 时未决策明细按「回收」处理（fail-closed），否则按「保留」收尾。"
                    + "全部处置完毕才置 COMPLETED；有明细处置失败（例如授权由平台下发、租户无权回收）时活动"
                    + "留在 IN_PROGRESS，失败原因写进审计，可修复后重试。返回本次自动处置的明细数。")
    @PostMapping("/{id}/close")
    public R<Integer> close(@PathVariable Long id) {
        SecurityUtils.requirePermission("review:write");
        return R.ok(accessReviewService.close(SecurityUtils.currentTenantId(), id, SecurityUtils.currentUsername()));
    }

    @Operation(summary = "立即执行单个活动的超期处置",
            description = "与定时扫描同一套逻辑，只是由人显式触发：审查窗口（started_at + duration_days）已结束时，"
                    + "把仍未决策的明细按活动配置的默认动作处置掉。窗口未结束时拒绝执行。")
    @PostMapping("/{id}/overdue")
    public R<Integer> processOverdue(@PathVariable Long id) {
        SecurityUtils.requirePermission("review:run");
        return R.ok(accessReviewService.processOverdue(SecurityUtils.currentTenantId(), id,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "立即触发一次全量超期扫描",
            description = "后台每 15 分钟自动扫描一次（{@code @EnableScheduling} 已在 config/AsyncConfig 开启），"
                    + "本接口供运维在调整了活动配置或修复了回收失败原因之后立刻补跑。跨租户执行，"
                    + "每个活动在自身的租户上下文里处置，返回处置了明细的活动数。")
    @PostMapping("/overdue-sweep")
    public R<Integer> sweepOverdue() {
        SecurityUtils.requirePermission("review:run");
        if (!SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "全量超期扫描跨租户执行，仅平台管理员可触发");
        }
        return R.ok(accessReviewService.sweepOverdueReviews());
    }

    /**
     * 自助端点的行为人：只能来自登录态。
     *
     * <p>用 {@code currentUserId()} 而非 {@code requirePrincipal()}，是为了兼容非 {@code UserPrincipal}
     * 的调用主体（服务账号 / API Key）——它们同样有 userId，但不该被判成未认证。</p>
     */
    private Long requireCurrentUserId() {
        Long userId = SecurityUtils.currentUserId();
        if (userId == null) {
            throw new BizException(ErrorCode.UNAUTHENTICATED);
        }
        return userId;
    }
}

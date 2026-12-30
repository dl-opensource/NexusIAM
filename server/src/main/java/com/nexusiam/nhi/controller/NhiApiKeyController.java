package com.nexusiam.nhi.controller;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.nhi.dto.ApiKeyIssueRequest;
import com.nexusiam.nhi.dto.ApiKeyQuery;
import com.nexusiam.nhi.dto.ApiKeyRevokeRequest;
import com.nexusiam.nhi.dto.ApiKeyRotateRequest;
import com.nexusiam.nhi.dto.ApiKeyUsageQuery;
import com.nexusiam.nhi.service.NhiApiKeyService;
import com.nexusiam.nhi.vo.ApiKeyIssuedVO;
import com.nexusiam.nhi.vo.ApiKeyUsageReportVO;
import com.nexusiam.nhi.vo.ApiKeyUsageStatVO;
import com.nexusiam.nhi.vo.ApiKeyUsageVO;
import com.nexusiam.nhi.vo.ApiKeyVO;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.web.bind.annotation.DeleteMapping;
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
 * API 密钥（{@code nxi_api_key}）签发与管理接口。
 *
 * <p>库里只存摘要（{@code secret_hash}），因此明文一旦离开签发/轮换的响应就永久不可复原 ——
 * 这也是 {@link ApiKeyIssuedVO} 与 {@link ApiKeyVO} 必须是两个类型的原因：
 * 前者带 {@code apiKey} 明文，只允许出现在签发与轮换响应里；后者只带 {@code secretPrefix}，
 * 供列表与详情使用。任何把两者合一的「简化」都会让明文进入可被反复拉取的接口。</p>
 */
@Tag(name = "API 密钥", description = "机器凭证的签发、轮换、吊销、删除与用量统计；明文密钥只在签发与轮换响应中出现一次")
@RestController
@RequestMapping("/api/v1/api-keys")
@RequiredArgsConstructor
public class NhiApiKeyController {

    private static final String PERM_READ = "api-key:read";
    private static final String PERM_WRITE = "api-key:write";
    private static final String PERM_DELETE = "api-key:delete";
    private static final String PERM_ROTATE = "api-key:rotate";

    private final NhiApiKeyService apiKeyService;

    @Operation(summary = "分页查询 API 密钥，支持按属主/状态/key_id/机密段前缀/scope/临期/轮换逾期/从未使用过滤")
    @GetMapping
    public R<PageResult<ApiKeyVO>> page(ApiKeyQuery query) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(apiKeyService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "租户维度调用量 Top Key，用于「谁在拼命调」的巡检视图；默认统计最近若干天")
    @GetMapping("/top-usage")
    public R<List<ApiKeyUsageStatVO>> topUsage(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime to,
            @RequestParam(required = false, defaultValue = "10") int limit) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(apiKeyService.topKeys(SecurityUtils.currentTenantId(), from, to, limit));
    }

    @Operation(summary = "密钥详情，只回摘要前缀、属主、scope、限流与轮换状态，不含明文")
    @GetMapping("/{id}")
    public R<ApiKeyVO> get(@PathVariable Long id) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(apiKeyService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "某把密钥的调用明细分页，可按结果/方法/路径前缀/IP/时间窗过滤")
    @GetMapping("/{id}/usage")
    public R<PageResult<ApiKeyUsageVO>> pageUsage(@PathVariable Long id, ApiKeyUsageQuery query) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(apiKeyService.pageUsage(SecurityUtils.currentTenantId(), id, query));
    }

    @Operation(summary = "某把密钥的用量报表：总览 + 按天序列 + Top 路径")
    @GetMapping("/{id}/usage-report")
    public R<ApiKeyUsageReportVO> usageReport(@PathVariable Long id, ApiKeyUsageQuery query) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(apiKeyService.usageReport(SecurityUtils.currentTenantId(), id, query));
    }

    @Operation(summary = "签发 API 密钥，可绑定 scope、权限点、角色、IP 白名单、限流与轮换周期",
            description = "完整明文 apiKey 只在本响应中出现一次：库里仅保存摘要，服务端无法再次还原，"
                    + "丢失只能重新签发或轮换。请立刻写入调用方的机密保管系统。")
    @PostMapping
    public R<ApiKeyIssuedVO> issue(@Valid @RequestBody ApiKeyIssueRequest request) {
        SecurityUtils.requirePermission(PERM_WRITE);
        return R.ok(apiKeyService.issue(SecurityUtils.currentTenantId(), request,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "轮换密钥机密段，可指定宽限期天数",
            description = "公开标识 key_id 保持不变（调用方配置里通常写死了标识），只换机密段。"
                    + "新明文只在本响应中出现一次，之后无法再次获取。宽限期内新旧机密同时可用，"
                    + "用于无损切换；宽限期为 0 表示立即切换。轮换会一并清零限流计数，"
                    + "避免继承攻击者攒下的额度。已吊销的密钥不能轮换，必须重新签发。")
    @PostMapping("/{id}/rotate")
    public R<ApiKeyIssuedVO> rotate(@PathVariable Long id,
                                    @Valid @RequestBody(required = false) ApiKeyRotateRequest request) {
        SecurityUtils.requirePermission(PERM_ROTATE);
        Integer graceDays = request == null ? null : request.getGraceDays();
        String reason = request == null ? null : request.getReason();
        return R.ok(apiKeyService.rotate(SecurityUtils.currentTenantId(), id, graceDays, reason,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "吊销 API 密钥",
            description = "不可逆：吊销会同时清空宽限期里的旧机密摘要，否则「吊销」只挡住了新密钥，"
                    + "泄露的那把反而还能用。重复吊销是幂等的，不会报错。吊销后不能再删除前恢复。")
    @PostMapping("/{id}/revoke")
    public R<Void> revoke(@PathVariable Long id,
                          @Valid @RequestBody(required = false) ApiKeyRevokeRequest request) {
        SecurityUtils.requirePermission(PERM_WRITE);
        String reason = request == null ? null : request.getReason();
        apiKeyService.revoke(SecurityUtils.currentTenantId(), id, reason, SecurityUtils.currentUsername());
        return R.ok();
    }

    @Operation(summary = "删除 API 密钥（逻辑删除）",
            description = "生效中的密钥必须先吊销再删除。用量明细会一并保留 —— 流水是审计证据，"
                    + "不能因为「清理列表」而消失。")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        SecurityUtils.requirePermission(PERM_DELETE);
        apiKeyService.delete(SecurityUtils.currentTenantId(), id, SecurityUtils.currentUsername());
        return R.ok();
    }
}

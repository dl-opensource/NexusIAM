package com.nexusiam.audit;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.CsvUtils;
import com.nexusiam.common.util.JsonUtils;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 审计日志检索、导出与哈希链完整性校验。
 *
 * <p>写入口不对外暴露：审计记录只能由 {@link AuditService#record} 在服务端产生，
 * 这是"append-only、不可篡改"的一部分 —— 有 HTTP 写接口就等于给篡改开了正门。</p>
 */
@Tag(name = "审计日志", description = "不可篡改审计日志的检索、导出与完整性校验")
@RestController
@RequestMapping("/api/v1/audit")
@RequiredArgsConstructor
public class AuditController {

    /** 单次导出上限，与服务层 list() 的硬上限一致。 */
    private static final int EXPORT_LIMIT = 5000;
    private static final byte[] UTF8_BOM = {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF};
    private static final DateTimeFormatter TIME_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private static final String[] CSV_COLUMNS = {
            "seqNo", "createdAt", "traceId", "category", "eventType", "action", "result", "severity",
            "actorType", "actorId", "actorName", "actorIp", "actorGeo", "actorDevice",
            "targetType", "targetId", "targetName", "appId", "resource",
            "errorCode", "errorMessage", "recordHash", "detail"
    };

    private final AuditService auditService;

    @Operation(summary = "分页检索审计日志")
    @GetMapping("/logs")
    public R<PageResult<AuditRecord>> logs(
            AuditSearchRequest request,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime to) {
        return R.ok(auditService.search(request.toQuery(SecurityUtils.currentTenantId(), from, to)));
    }

    @Operation(summary = "审计日志详情")
    @GetMapping("/logs/{id}")
    public R<AuditRecord> detail(@PathVariable Long id) {
        AuditRecord record = auditService.get(SecurityUtils.currentTenantId(), id);
        if (record == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "审计记录不存在");
        }
        return R.ok(record);
    }

    @Operation(summary = "导出审计日志 CSV", description = "最多导出 " + EXPORT_LIMIT + " 条，条件与检索一致")
    @GetMapping(value = "/logs/export", produces = "text/csv;charset=UTF-8")
    public void export(
            AuditSearchRequest request,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime to,
            HttpServletResponse response) {
        SecurityUtils.requirePermission("audit:export");
        long tenantId = SecurityUtils.currentTenantId();
        List<AuditRecord> records = auditService.list(request.toQuery(tenantId, from, to), EXPORT_LIMIT);
        response.setContentType("text/csv;charset=UTF-8");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setHeader("Content-Disposition", "attachment; filename=\"audit-log.csv\"");
        try {
            OutputStream out = response.getOutputStream();
            out.write(UTF8_BOM);
            out.write(String.join(",", CSV_COLUMNS).getBytes(StandardCharsets.UTF_8));
            out.write('\n');
            StringBuilder row = new StringBuilder(512);
            for (AuditRecord record : records) {
                row.setLength(0);
                appendRow(row, record);
                out.write(row.toString().getBytes(StandardCharsets.UTF_8));
                out.write('\n');
            }
            out.flush();
        } catch (IOException e) {
            throw new BizException(ErrorCode.INTERNAL_ERROR, "导出审计日志失败: " + e.getMessage(), e);
        }
    }

    @Operation(summary = "审计统计", description = "按分类、结果、级别、主体类型聚合，默认统计最近 7 天")
    @GetMapping("/stats")
    public R<Map<String, Object>> stats(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime from) {
        long tenantId = SecurityUtils.currentTenantId();
        LocalDateTime since = from == null ? LocalDateTime.now().minusDays(7) : from;
        Map<String, Long> byResult = auditService.countGroupBy(tenantId, "result", since);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("from", since.format(TIME_FORMAT));
        body.put("total", byResult.values().stream().mapToLong(Long::longValue).sum());
        body.put("byCategory", auditService.countGroupBy(tenantId, "category", since));
        body.put("byResult", byResult);
        body.put("bySeverity", auditService.countGroupBy(tenantId, "severity", since));
        body.put("byActorType", auditService.countGroupBy(tenantId, "actor_type", since));
        return R.ok(body);
    }

    @Operation(summary = "事件类型分布", description = "用于检索页的类型下拉，默认统计最近 30 天")
    @GetMapping("/event-types")
    public R<Map<String, Long>> eventTypes(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime from) {
        LocalDateTime since = from == null ? LocalDateTime.now().minusDays(30) : from;
        return R.ok(auditService.countGroupBy(SecurityUtils.currentTenantId(), "event_type", since));
    }

    @Operation(summary = "校验哈希链完整性", description = "任何一条记录被改写、删除或插入都会导致校验失败")
    @GetMapping("/chain/verify")
    public R<AuditService.ChainVerificationResult> verifyChain(
            @RequestParam(required = false, defaultValue = "100000") int maxRecords) {
        SecurityUtils.requirePermission("audit:verify");
        return R.ok(auditService.verifyChain(SecurityUtils.currentTenantId(), maxRecords));
    }

    @Operation(summary = "检索条件可选值", description = "分类、结果、级别与主体类型枚举，供前端筛选器渲染")
    @GetMapping("/filters")
    public R<Map<String, Object>> filters() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("categories", Arrays.stream(AuditCategory.values()).map(Enum::name).toList());
        body.put("results", Arrays.stream(AuditResult.values()).map(Enum::name).toList());
        body.put("severities", Arrays.stream(AuditSeverity.values()).map(Enum::name).toList());
        body.put("actorTypes", List.of("USER", "SERVICE_ACCOUNT", "AGENT", "SYSTEM", "ANONYMOUS"));
        return R.ok(body);
    }

    private void appendRow(StringBuilder row, AuditRecord record) {
        cell(row, record.getSeqNo());
        cell(row, record.getCreatedAt() == null ? null : record.getCreatedAt().format(TIME_FORMAT));
        cell(row, record.getTraceId());
        cell(row, record.getCategory());
        cell(row, record.getEventType());
        cell(row, record.getAction());
        cell(row, record.getResult());
        cell(row, record.getSeverity());
        cell(row, record.getActorType());
        cell(row, record.getActorId());
        cell(row, record.getActorName());
        cell(row, record.getActorIp());
        cell(row, record.getActorGeo());
        cell(row, record.getActorDevice());
        cell(row, record.getTargetType());
        cell(row, record.getTargetId());
        cell(row, record.getTargetName());
        cell(row, record.getAppId());
        cell(row, record.getResource());
        cell(row, record.getErrorCode());
        cell(row, record.getErrorMessage());
        cell(row, record.getRecordHash());
        cell(row, record.getDetail() == null ? null : JsonUtils.toJson(record.getDetail()));
    }

    private void cell(StringBuilder row, Object value) {
        if (row.length() > 0) {
            row.append(',');
        }
        row.append(escape(value == null ? "" : String.valueOf(value)));
    }

    /**
     * CSV 转义：先中和公式注入，再按 RFC 4180 包引号。
     *
     * <p>公式注入那一条规则在 {@link CsvUtils#neutralize} 里，审查报告导出用的是同一份：
     * 两处各写一遍，改一处忘一处，就是一个只有在打开 Excel 时才发作的洞。</p>
     */
    private static String escape(String raw) {
        String value = CsvUtils.neutralize(raw);
        if (value.indexOf('"') < 0 && value.indexOf(',') < 0 && value.indexOf('\n') < 0 && value.indexOf('\r') < 0) {
            return value;
        }
        return '"' + value.replace("\"", "\"\"") + '"';
    }
}

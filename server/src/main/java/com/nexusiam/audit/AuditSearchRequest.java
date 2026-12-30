package com.nexusiam.audit;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * 审计日志检索的 HTTP 绑定模型。
 *
 * <p>{@link AuditQuery} 由 {@code @Builder} 构造、没有无参构造器，Spring 无法把它当
 * {@code @ModelAttribute} 绑定，枚举字段也吃不下前端传来的字符串。本类只负责"收下字符串"，
 * 转换在 {@link #toQuery}。多值过滤统一用逗号分隔，与前端多选控件的取值方式一致。</p>
 */
@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "审计日志检索条件")
public class AuditSearchRequest extends PageQuery {

    @Schema(description = "事件分类，逗号分隔", example = "AUTHENTICATION,SESSION")
    private String category;

    @Schema(description = "事件类型，逗号分隔", example = "user.login.success")
    private String eventType;

    @Schema(description = "结果，逗号分隔", example = "SUCCESS,FAILURE")
    private String result;

    @Schema(description = "最低级别，含该级别及以上", example = "WARN")
    private String minSeverity;

    @Schema(description = "主体类型：USER / SERVICE_ACCOUNT / AGENT / SYSTEM / ANONYMOUS")
    private String actorType;

    @Schema(description = "主体 ID")
    private String actorId;

    @Schema(description = "主体 IP，前缀匹配由服务层决定")
    private String actorIp;

    @Schema(description = "客体类型")
    private String targetType;

    @Schema(description = "客体 ID")
    private String targetId;

    @Schema(description = "应用 ID")
    private Long appId;

    /**
     * 组装服务层查询条件。
     *
     * <p>租户 ID 由调用方从安全上下文传入，绝不接受请求参数 —— 审计日志是全平台最敏感的
     * 数据集，租户边界只能由服务端决定。</p>
     */
    public AuditQuery toQuery(Long tenantId, LocalDateTime from, LocalDateTime to) {
        return AuditQuery.builder()
                .tenantId(tenantId)
                .keyword(getKeyword())
                .categories(enums(AuditCategory.class, category, "category"))
                .eventTypes(split(eventType))
                .results(enums(AuditResult.class, result, "result"))
                .minSeverities(severitiesAtLeast(minSeverity))
                .actorType(blankToNull(actorType))
                .actorId(blankToNull(actorId))
                .actorIp(blankToNull(actorIp))
                .targetType(blankToNull(targetType))
                .targetId(blankToNull(targetId))
                .appId(appId)
                .from(from)
                .to(to)
                .pageNum(getPageNum())
                .pageSize(getPageSize())
                .build();
    }

    /**
     * 级别过滤按"该级别及以上"展开。
     *
     * <p>服务层对 minSeverities 的实现是 {@code severity IN (...)}，若只传一个值，
     * 选择「WARN 及以上」的审计员会静默漏掉 ERROR 与 CRITICAL，审计场景中漏记录的影响大于报错。</p>
     */
    private static List<AuditSeverity> severitiesAtLeast(String raw) {
        String value = blankToNull(raw);
        if (value == null) {
            return null;
        }
        AuditSeverity floor = parse(AuditSeverity.class, value, "minSeverity");
        List<AuditSeverity> selected = new ArrayList<>();
        for (AuditSeverity severity : AuditSeverity.values()) {
            if (severity.ordinal() >= floor.ordinal()) {
                selected.add(severity);
            }
        }
        return selected;
    }

    private static <E extends Enum<E>> List<E> enums(Class<E> type, String raw, String field) {
        List<String> values = split(raw);
        if (values == null) {
            return null;
        }
        List<E> parsed = new ArrayList<>(values.size());
        values.forEach(value -> parsed.add(parse(type, value, field)));
        return parsed;
    }

    private static <E extends Enum<E>> E parse(Class<E> type, String value, String field) {
        try {
            return Enum.valueOf(type, value.trim().toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    field + " 取值非法: " + value + "，可选值 " + Arrays.toString(type.getEnumConstants()));
        }
    }

    private static List<String> split(String raw) {
        String value = blankToNull(raw);
        if (value == null) {
            return null;
        }
        List<String> parts = new ArrayList<>();
        for (String part : value.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                parts.add(trimmed);
            }
        }
        return parts.isEmpty() ? null : parts;
    }

    private static String blankToNull(String raw) {
        return raw == null || raw.isBlank() ? null : raw.trim();
    }
}

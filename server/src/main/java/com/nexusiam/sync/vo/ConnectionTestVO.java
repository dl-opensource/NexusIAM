package com.nexusiam.sync.vo;

import io.swagger.v3.oas.annotations.media.Schema;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

/**
 * 连接测试结果。
 *
 * <p>失败时<b>不抛异常</b>而是返回 {@code success=false} + 结构化原因：连接测试的预期结果本来就
 * 包含「连不上」，用 4xx/5xx 表达会迫使前端把正常业务结果当错误处理，也拿不到可展示的排障提示。
 * 只有请求本身非法（类型不支持、必填键缺失）才走 {@code BizException}。</p>
 *
 * <p>{@code message} 由连接器异常经 {@code safeMessage} 处理，已剔除口令、令牌与
 * 带凭据的 JDBC/LDAP URL，可安全落到前端与审计明细里。</p>
 *
 * @param success     是否连通
 * @param type        被测身份源类型
 * @param sourceId    已保存身份源的 ID；测未落库配置时为 {@code null}
 * @param sourceCode  已保存身份源的编码；测未落库配置时为 {@code null}
 * @param durationMs  本次测试耗时
 * @param message     成功摘要或失败原因（已脱敏）
 * @param errorType   失败分类：CONNECT_FAILED/AUTH_FAILED/UNSUPPORTED/TIMEOUT/UNKNOWN，成功时为 {@code null}
 * @param details     连接器给出的补充信息（如 LDAP 根 DSE、数据库产品名、探测到的记录数）
 * @param suggestions 面向运维的下一步建议
 * @param checkedAt   测试时间
 */
@Schema(description = "身份源连接测试结果")
public record ConnectionTestVO(
        @Schema(description = "是否连通") boolean success,
        @Schema(description = "身份源类型", example = "LDAP") String type,
        @Schema(description = "已保存身份源 ID；测未落库配置时为 null") Long sourceId,
        @Schema(description = "已保存身份源编码；测未落库配置时为 null") String sourceCode,
        @Schema(description = "测试耗时（毫秒）") long durationMs,
        @Schema(description = "成功摘要或失败原因，已剔除凭据") String message,
        @Schema(description = "失败分类：CONNECT_FAILED/AUTH_FAILED/UNSUPPORTED/TIMEOUT/UNKNOWN") String errorType,
        @Schema(description = "连接器给出的补充信息") Map<String, Object> details,
        @Schema(description = "面向运维的下一步建议") List<String> suggestions,
        @Schema(description = "测试时间") LocalDateTime checkedAt) {

    public static ConnectionTestVO success(String type, Long sourceId, String sourceCode,
                                           long durationMs, String message, Map<String, Object> details) {
        return new ConnectionTestVO(true, type, sourceId, sourceCode, durationMs, message, null,
                details == null ? Map.of() : details, List.of(), LocalDateTime.now());
    }

    public static ConnectionTestVO failure(String type, Long sourceId, String sourceCode,
                                           long durationMs, String errorType, String message,
                                           Map<String, Object> details, List<String> suggestions) {
        return new ConnectionTestVO(false, type, sourceId, sourceCode, durationMs, message, errorType,
                details == null ? Map.of() : details,
                suggestions == null ? List.of() : suggestions, LocalDateTime.now());
    }
}

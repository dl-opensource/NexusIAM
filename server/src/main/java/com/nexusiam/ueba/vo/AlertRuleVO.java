package com.nexusiam.ueba.vo;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.ueba.entity.AlertRuleEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 告警规则响应。
 *
 * <p>实体里的 {@code threshold} / {@code channels} / {@code notify_user_ids} 都以字符串形式存储，
 * VO 负责还原成结构化形态，前端才能直接渲染表单；同时补 {@code platform} 与 {@code overridden}
 * 两个派生标记，使管理员可直接区分平台内置规则与租户覆盖过的规则。
 * 平台规则不可编辑，前端必须据此禁用表单。</p>
 */
@Data
@Schema(description = "告警规则")
public class AlertRuleVO {

    @Schema(description = "主键")
    private Long id;

    @Schema(description = "所属租户；0 表示平台内置规则")
    private Long tenantId;

    @Schema(description = "是否为平台内置规则，内置规则不可修改或删除")
    private boolean platform;

    @Schema(description = "本租户规则是否覆盖了同编码的平台规则")
    private boolean overridden;

    @Schema(description = "规则编码")
    private String code;

    @Schema(description = "规则名称")
    private String name;

    @Schema(description = "规则描述")
    private String description;

    @Schema(description = "规则分类：UEBA/THRESHOLD/PATTERN/COMPLIANCE")
    private String category;

    @Schema(description = "检测类型")
    private String detectionType;

    @Schema(description = "检测类型中文名")
    private String detectionTypeLabel;

    @Schema(description = "触发条件的自然语言说明")
    private String conditionExpr;

    @Schema(description = "阈值参数，键名见 UebaConstants.TH_*")
    private Map<String, Object> threshold;

    @Schema(description = "阈值的人类可读摘要，直接展示在规则列表里")
    private List<String> thresholdSummary = new ArrayList<>();

    @Schema(description = "判定窗口（分钟）")
    private Integer windowMinutes;

    @Schema(description = "严重度")
    private String severity;

    @Schema(description = "通知渠道列表")
    private List<String> channels = new ArrayList<>();

    @Schema(description = "指定收件人用户 ID")
    private List<Long> notifyUserIds = new ArrayList<>();

    @Schema(description = "指定收件角色编码")
    private List<String> notifyRoleCodes = new ArrayList<>();

    @Schema(description = "WEBHOOK 渠道指向的订阅 ID")
    private Long webhookId;

    @Schema(description = "自动处置动作")
    private String autoAction;

    @Schema(description = "同源告警抑制窗口（分钟）")
    private Integer cooldownMinutes;

    @Schema(description = "是否生成 AI 解释")
    private boolean aiExplainEnabled;

    @Schema(description = "是否启用")
    private boolean enabled;

    @Schema(description = "规则状态：ACTIVE/DISABLED")
    private String status;

    @Schema(description = "创建时间")
    private LocalDateTime createdAt;

    @Schema(description = "更新时间")
    private LocalDateTime updatedAt;

    @Schema(description = "创建人")
    private String createdBy;

    public static AlertRuleVO from(AlertRuleEntity entity) {
        return from(entity, false);
    }

    public static AlertRuleVO from(AlertRuleEntity entity, boolean overridden) {
        AlertRuleVO vo = new AlertRuleVO();
        vo.setId(entity.getId());
        vo.setTenantId(entity.getTenantId());
        vo.setPlatform(entity.getTenantId() != null && entity.getTenantId() == 0L);
        vo.setOverridden(overridden);
        vo.setCode(entity.getCode());
        vo.setName(entity.getName());
        vo.setDescription(entity.getDescription());
        vo.setCategory(entity.getCategory());
        vo.setDetectionType(entity.getDetectionType());
        vo.setDetectionTypeLabel(DetectionTypeVO.labelOf(entity.getDetectionType()));
        vo.setConditionExpr(entity.getConditionExpr());
        Map<String, Object> threshold = JsonUtils.toMap(entity.getThreshold());
        vo.setThreshold(threshold);
        vo.setThresholdSummary(DetectionTypeVO.summarize(entity.getDetectionType(), threshold,
                entity.getWindowMinutes()));
        vo.setWindowMinutes(entity.getWindowMinutes());
        vo.setSeverity(entity.getSeverity());
        vo.setChannels(split(entity.getChannels()));
        vo.setNotifyUserIds(splitLongs(entity.getNotifyUserIds()));
        vo.setNotifyRoleCodes(split(entity.getNotifyRoleCodes()));
        vo.setWebhookId(entity.getWebhookId());
        vo.setAutoAction(entity.getAutoAction());
        vo.setCooldownMinutes(entity.getCooldownMinutes());
        vo.setAiExplainEnabled(flag(entity.getAiExplainEnabled(), true));
        vo.setEnabled(flag(entity.getEnabled(), true));
        vo.setStatus(entity.getStatus());
        vo.setCreatedAt(entity.getCreatedAt());
        vo.setUpdatedAt(entity.getUpdatedAt());
        vo.setCreatedBy(entity.getCreatedBy());
        return vo;
    }

    /** 逗号分隔字符串 → 去空去重的列表。 */
    public static List<String> split(String joined) {
        List<String> result = new ArrayList<>();
        if (joined == null || joined.isBlank()) {
            return result;
        }
        for (String part : joined.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty() && !result.contains(trimmed)) {
                result.add(trimmed);
            }
        }
        return result;
    }

    /** 逗号分隔的用户 ID 串 → Long 列表；非数字片段被丢弃而不是让整条规则读不出来。 */
    public static List<Long> splitLongs(String joined) {
        List<Long> result = new ArrayList<>();
        for (String part : split(joined)) {
            try {
                result.add(Long.parseLong(part));
            } catch (NumberFormatException e) {
                // 脏数据不该让规则详情整体 500，跳过即可，保存路径已经校验过格式
            }
        }
        return result;
    }

    /** 逗号分隔列表 → 落库字符串；空列表存 null 而不是空串，保持与平台种子数据一致。 */
    public static String join(List<String> values) {
        if (values == null || values.isEmpty()) {
            return null;
        }
        List<String> cleaned = new ArrayList<>();
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                String trimmed = value.trim().toUpperCase();
                if (!cleaned.contains(trimmed)) {
                    cleaned.add(trimmed);
                }
            }
        }
        return cleaned.isEmpty() ? null : String.join(",", cleaned);
    }

    /** 用户 ID 列表 → 落库字符串。 */
    public static String joinLongs(List<Long> values) {
        if (values == null || values.isEmpty()) {
            return null;
        }
        List<String> cleaned = new ArrayList<>();
        for (Long value : values) {
            if (value != null && !cleaned.contains(String.valueOf(value))) {
                cleaned.add(String.valueOf(value));
            }
        }
        return cleaned.isEmpty() ? null : String.join(",", cleaned);
    }

    private static boolean flag(Integer value, boolean defaultValue) {
        return value == null ? defaultValue : value != 0;
    }
}

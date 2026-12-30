package com.nexusiam.sync.vo;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sync.entity.IdSourceEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 身份源对外视图。
 *
 * <p><b>凭据永不出现在这里</b>：{@code config} 与 {@code reversePushConfig} 必须由调用方
 * （{@code IdentitySourceService}）先过 {@code SourceConfigSecrets.maskTree} 再传进来，
 * 本类不做任何解密，也不持有密文。{@code webhook_secret} 连掩码都不回显，
 * 只给一个 {@code webhookSecretSet} 布尔位——它是回调验签密钥，泄露即可伪造回调。</p>
 */
@Data
@Schema(description = "身份源")
public class IdentitySourceVO {

    private Long id;
    private Long tenantId;
    private String code;
    private String name;

    @Schema(description = "LDAP/AD/DINGTALK/FEISHU/WECOM/SCIM/CSV/DATABASE")
    private String type;

    @Schema(description = "INBOUND/OUTBOUND/BIDIRECTIONAL")
    private String direction;

    @Schema(description = "同步数据分类；空表示不按分类过滤、沿用连接器能力全部同步")
    private List<String> dataTypes;

    @Schema(description = "连接配置，凭据键的值已替换为 ******")
    private Map<String, Object> config;

    @Schema(description = "源字段 → IAM 字段映射（不含凭据，原样返回）")
    private Map<String, Object> fieldMapping;

    @Schema(description = "FULL/INCREMENTAL/REALTIME")
    private String syncMode;

    @Schema(description = "SOURCE_WINS/IAM_WINS/FIELD_MERGE")
    private String conflictStrategy;

    @Schema(description = "FIELD_MERGE 策略下允许被源覆盖的字段名")
    private List<String> mergeFields;

    @Schema(description = "定时同步 cron（Spring 6 段式）；为空表示未配置定时")
    private String cronExpression;

    private Boolean autoCreateUser;
    private Boolean autoDisableUser;
    private Boolean autoDeleteUser;
    private Long targetOrgId;

    @Schema(description = "角色/权限点同步落地的应用 ID；null 表示 IAM 平台自身（app_id = 0）")
    private Long targetAppId;

    private Boolean reversePushEnabled;

    @Schema(description = "反向推送配置，凭据键的值已替换为 ******")
    private Map<String, Object> reversePushConfig;

    @Schema(description = "是否已设置回调验签密钥；密钥本身（含掩码）永不返回")
    private boolean webhookSecretSet;

    private LocalDateTime lastSyncAt;

    @Schema(description = "上次同步结果：SUCCESS/PARTIAL/FAILED/CANCELLED")
    private String lastSyncStatus;

    @Schema(description = "ACTIVE/DISABLED")
    private String status;

    @Schema(description = "该类型连接器的能力声明，供前端决定增量/组织树/推送开关是否可用")
    private ConnectorCapabilityVO capabilities;

    @Schema(description = "当前进程是否已按 cron_expression 武装了定时触发")
    private boolean scheduleArmed;

    @Schema(description = "下一次定时同步时间；未武装时为 null")
    private LocalDateTime nextRunAt;

    @Schema(description = "是否正在同步中（存在 RUNNING 任务），用于前端禁用「立即同步」按钮")
    private boolean syncing;

    @Schema(description = "正在运行的任务 ID，便于前端直接跳详情")
    private Long runningJobId;

    private String createdBy;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    /**
     * 组装视图。
     *
     * @param entity             库里的身份源
     * @param maskedConfig       已脱敏的 config
     * @param maskedPushConfig   已脱敏的 reversePushConfig
     * @param capabilities       连接器能力，连接器未注册时为 {@code null}
     */
    public static IdentitySourceVO from(IdSourceEntity entity,
                                        Map<String, Object> maskedConfig,
                                        Map<String, Object> maskedPushConfig,
                                        ConnectorCapabilityVO capabilities) {
        if (entity == null) {
            return null;
        }
        IdentitySourceVO vo = new IdentitySourceVO();
        vo.setId(entity.getId());
        vo.setTenantId(entity.getTenantId());
        vo.setCode(entity.getCode());
        vo.setName(entity.getName());
        vo.setType(entity.getType());
        vo.setDirection(entity.getDirection());
        vo.setDataTypes(readDataTypes(entity.getDataTypes()));
        vo.setConfig(maskedConfig == null ? Map.of() : maskedConfig);
        vo.setFieldMapping(JsonUtils.toMap(entity.getFieldMapping()));
        vo.setSyncMode(entity.getSyncMode());
        vo.setConflictStrategy(entity.getConflictStrategy());
        vo.setMergeFields(readMergeFields(entity.getMergeFields()));
        vo.setCronExpression(entity.getCronExpression());
        vo.setAutoCreateUser(toBoolean(entity.getAutoCreateUser(), true));
        vo.setAutoDisableUser(toBoolean(entity.getAutoDisableUser(), true));
        vo.setAutoDeleteUser(toBoolean(entity.getAutoDeleteUser(), false));
        vo.setTargetOrgId(entity.getTargetOrgId());
        vo.setTargetAppId(entity.getTargetAppId());
        vo.setReversePushEnabled(toBoolean(entity.getReversePushEnabled(), false));
        vo.setReversePushConfig(maskedPushConfig == null ? Map.of() : maskedPushConfig);
        vo.setWebhookSecretSet(entity.getWebhookSecret() != null && !entity.getWebhookSecret().isBlank());
        vo.setLastSyncAt(entity.getLastSyncAt());
        vo.setLastSyncStatus(entity.getLastSyncStatus());
        vo.setStatus(entity.getStatus());
        vo.setCapabilities(capabilities);
        vo.setCreatedBy(entity.getCreatedBy());
        vo.setCreatedAt(entity.getCreatedAt());
        vo.setUpdatedAt(entity.getUpdatedAt());
        return vo;
    }

    /** TINYINT(1) → Boolean，缺省值与 {@code SyncEngine} 的 {@code isTrue} 保持一致。 */
    private static Boolean toBoolean(Integer value, boolean defaultValue) {
        return value == null ? defaultValue : value != 0;
    }

    /** {@code data_types} 逗号串 → 列表；NULL / 空表示不按分类过滤，回空列表。 */
    private static List<String> readDataTypes(String raw) {
        List<String> result = new ArrayList<>();
        if (raw == null || raw.isBlank()) {
            return result;
        }
        for (String part : raw.split(",")) {
            if (!part.isBlank()) {
                result.add(part.trim());
            }
        }
        return result;
    }

    /**
     * 解析 {@code merge_fields}。
     *
     * <p>镜像 {@code SyncEngine.readStringList}（该方法是 private，无法复用）：
     * 同时接受 {@code ["email","mobile"]}、{@code {"email":true,"mobile":false}} 与
     * {@code "email,mobile"} 三种写法，保证列表页显示的与引擎实际生效的一致。</p>
     */
    private static List<String> readMergeFields(String json) {
        List<String> result = new ArrayList<>();
        if (json == null || json.isBlank()) {
            return result;
        }
        Object parsed = JsonUtils.parse(json, Object.class);
        if (parsed instanceof List<?> list) {
            for (Object item : list) {
                if (item != null && !String.valueOf(item).isBlank()) {
                    result.add(String.valueOf(item).trim());
                }
            }
            return result;
        }
        if (parsed instanceof Map<?, ?> map) {
            map.forEach((key, value) -> {
                if (key != null && Boolean.parseBoolean(String.valueOf(value))) {
                    result.add(String.valueOf(key).trim());
                }
            });
            return result;
        }
        if (parsed instanceof String text) {
            for (String part : text.split(",")) {
                if (!part.isBlank()) {
                    result.add(part.trim());
                }
            }
        }
        return result;
    }
}

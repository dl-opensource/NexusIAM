package com.nexusiam.sync.connector;

import lombok.Builder;
import lombok.Data;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 连接器可见的身份源配置。凭据字段已在构建时解密，仅供连接期使用，
 * 不得写入日志、审计明细或返回给前端。
 */
@Data
@Builder
public class SourceConfig {

    private Long sourceId;
    private Long tenantId;
    private String code;
    private String name;
    private String type;
    private String direction;
    private String syncMode;
    private String conflictStrategy;
    private List<String> mergeFields;
    private List<String> matchKeys;
    private Long targetOrgId;
    /**
     * 角色与权限点的落地应用（{@code nxi_id_source.target_app_id}）。
     * 空表示 IAM 平台自身（{@code app_id = 0}），与 targetOrgId 为空表示挂到租户根组织是同一类可选配置。
     */
    private Long targetAppId;
    private boolean autoCreateUser;
    private boolean autoDisableUser;
    private boolean autoDeleteUser;
    private boolean reversePushEnabled;
    /** 解密后的连接配置 */
    private Map<String, Object> config;
    /** 源字段 -> IAM 字段映射（原样透传给 FieldMapper） */
    private Map<String, Object> fieldMapping;
    private Map<String, Object> reversePushConfig;
    /** 上次同步留下的增量水位 */
    private String watermark;

    public Map<String, Object> safeConfig() {
        return config == null ? Collections.emptyMap() : config;
    }

    public Map<String, Object> safeFieldMapping() {
        return fieldMapping == null ? Collections.emptyMap() : fieldMapping;
    }

    public Map<String, Object> safeReversePushConfig() {
        return reversePushConfig == null ? new LinkedHashMap<>() : reversePushConfig;
    }

    public String str(String key) {
        return str(key, null);
    }

    public String str(String key, String defaultValue) {
        Object value = safeConfig().get(key);
        if (value == null) {
            return defaultValue;
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? defaultValue : text;
    }

    public int intVal(String key, int defaultValue) {
        Object value = safeConfig().get(key);
        if (value instanceof Number number) {
            return number.intValue();
        }
        if (value == null) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(String.valueOf(value).trim());
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    public long longVal(String key, long defaultValue) {
        Object value = safeConfig().get(key);
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value == null) {
            return defaultValue;
        }
        try {
            return Long.parseLong(String.valueOf(value).trim());
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    public boolean boolVal(String key, boolean defaultValue) {
        Object value = safeConfig().get(key);
        if (value instanceof Boolean flag) {
            return flag;
        }
        if (value == null) {
            return defaultValue;
        }
        String text = String.valueOf(value).trim();
        if (text.isEmpty()) {
            return defaultValue;
        }
        return "true".equalsIgnoreCase(text) || "1".equals(text) || "yes".equalsIgnoreCase(text);
    }

    /** 支持 JSON 数组或逗号分隔字符串两种写法。 */
    @SuppressWarnings("unchecked")
    public List<String> list(String key, List<String> defaultValue) {
        Object value = safeConfig().get(key);
        if (value instanceof List<?> list) {
            List<String> result = new java.util.ArrayList<>();
            for (Object item : list) {
                if (item != null && !String.valueOf(item).isBlank()) {
                    result.add(String.valueOf(item).trim());
                }
            }
            return result.isEmpty() ? defaultValue : result;
        }
        if (value == null || String.valueOf(value).isBlank()) {
            return defaultValue;
        }
        List<String> result = new java.util.ArrayList<>();
        for (String part : String.valueOf(value).split(",")) {
            if (!part.isBlank()) {
                result.add(part.trim());
            }
        }
        return result.isEmpty() ? defaultValue : result;
    }

    public Map<String, Object> map(String key) {
        Object value = safeConfig().get(key);
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> result = new LinkedHashMap<>();
            map.forEach((k, v) -> result.put(String.valueOf(k), v));
            return result;
        }
        return new LinkedHashMap<>();
    }

    // ============================== 反向推送配置 ==============================
    //
    // 上面那几个访问器读的都是 config（nxi_id_source.config）；推送目标另存于
    // reverse_push_config 独立列，形状与凭据加密策略都不同，因此单开一组访问器，
    // 避免每个连接器自行遍历 Map 并重复实现类型转换与空白判定。

    /** 读 {@code reverse_push_config} 里的字符串键，空白串按缺省处理。 */
    public String pushStr(String key, String defaultValue) {
        Object value = safeReversePushConfig().get(key);
        if (value == null) {
            return defaultValue;
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? defaultValue : text;
    }

    /** 读 {@code reverse_push_config} 里的整数键，缺失或解析失败回落默认值。 */
    public int pushInt(String key, int defaultValue) {
        Object value = safeReversePushConfig().get(key);
        if (value instanceof Number number) {
            return number.intValue();
        }
        if (value == null) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(String.valueOf(value).trim());
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    /** 读 {@code reverse_push_config} 里的对象键，非对象一律回落空 Map。 */
    public Map<String, Object> pushMap(String key) {
        Object value = safeReversePushConfig().get(key);
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> result = new LinkedHashMap<>();
            map.forEach((k, v) -> result.put(String.valueOf(k), v));
            return result;
        }
        return new LinkedHashMap<>();
    }
}

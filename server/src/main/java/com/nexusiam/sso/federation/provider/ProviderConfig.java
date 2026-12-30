package com.nexusiam.sso.federation.provider;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 已解密的上游协议参数。适配器只通过这里取值，避免各处散落 {@code config.get("...")} 的字符串字面量。
 *
 * <p>键名与 {@code provider-catalog} 里声明的字段名严格一致——两边不一致会导致
 * 「表单填了但后端读不到」的静默故障。</p>
 *
 * <p>本对象只在一次请求的生命周期内存在于内存，不落日志、不进审计明细、不返回前端。</p>
 */
public class ProviderConfig {

    private final Map<String, Object> values;

    public ProviderConfig(Map<String, Object> values) {
        Map<String, Object> copy = new LinkedHashMap<>();
        if (values != null) {
            values.forEach((key, value) -> {
                if (key != null) {
                    copy.put(key.trim(), value);
                }
            });
        }
        this.values = Collections.unmodifiableMap(copy);
    }

    public Map<String, Object> asMap() {
        return values;
    }

    /** 取字符串值，缺失或空白返回 {@code null}。 */
    public String str(String key) {
        Object value = values.get(key);
        if (value == null) {
            return null;
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? null : text;
    }

    public String str(String key, String fallback) {
        String value = str(key);
        return value == null ? fallback : value;
    }

    /** 取必填字符串值，缺失时抛带中文键名的业务异常。 */
    public String require(String key) {
        String value = str(key);
        if (value == null) {
            throw new ProviderException("上游配置缺少必填项: " + key);
        }
        return value;
    }

    public boolean bool(String key, boolean fallback) {
        String value = str(key);
        if (value == null) {
            return fallback;
        }
        String lower = value.toLowerCase(Locale.ROOT);
        if ("true".equals(lower) || "1".equals(lower) || "yes".equals(lower) || "on".equals(lower)) {
            return true;
        }
        if ("false".equals(lower) || "0".equals(lower) || "no".equals(lower) || "off".equals(lower)) {
            return false;
        }
        return fallback;
    }

    public int intVal(String key, int fallback) {
        String value = str(key);
        if (value == null) {
            return fallback;
        }
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "上游配置项 " + key + " 必须是整数，当前值: " + value);
        }
    }

    /** 逗号/空格分隔的字符串或 JSON 数组都能读成列表。 */
    public List<String> list(String key) {
        Object value = values.get(key);
        if (value instanceof List<?> list) {
            return list.stream()
                    .filter(item -> item != null && !String.valueOf(item).isBlank())
                    .map(item -> String.valueOf(item).trim())
                    .toList();
        }
        String text = str(key);
        if (text == null) {
            return List.of();
        }
        return java.util.Arrays.stream(text.split("[,;\\s]+"))
                .map(String::trim)
                .filter(item -> !item.isEmpty())
                .toList();
    }

    /** 去掉末尾斜杠，避免拼出 {@code https://host//path} 这种被上游 301 打断的地址。 */
    public static String trimSlash(String url) {
        if (url == null) {
            return null;
        }
        String trimmed = url.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }
}

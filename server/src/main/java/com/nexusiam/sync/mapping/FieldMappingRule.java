package com.nexusiam.sync.mapping;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.ArrayList;
import java.util.List;

/**
 * 单条字段映射规则：把源属性 {@code sourceAttribute} 经 {@code transform} 变换后
 * 写入 IAM 的 {@code targetField}。
 *
 * <p>targetField 支持 {@code attributes.xxx} 形式落到扩展属性，
 * 以及 {@code orgExternalIds} / {@code groupExternalIds} 两个多值目标。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class FieldMappingRule {

    /** 源属性名，LDAP 属性 / JSON 字段名 / CSV 列名；transform=CONSTANT 时可为空 */
    private String sourceAttribute;

    /** IAM 目标字段名（camelCase） */
    private String targetField;

    /** UPPER/LOWER/TRIM/SPLIT/DATE_FORMAT/CONSTANT/TEMPLATE，为空表示原样取值 */
    private String transform;

    /** 变换参数：SPLIT 的分隔符与下标、DATE_FORMAT 的格式、CONSTANT 的常量值、TEMPLATE 的模板串 */
    private List<String> args;

    /** 源值为空时的兜底值 */
    private String defaultValue;

    public List<String> safeArgs() {
        return args == null ? new ArrayList<>() : args;
    }

    public String arg(int index) {
        List<String> list = safeArgs();
        return index < list.size() ? list.get(index) : null;
    }

    public boolean hasTransform() {
        return transform != null && !transform.isBlank();
    }
}

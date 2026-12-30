package com.nexusiam.sso.saml;

import com.nexusiam.identity.principal.UserPrincipal;

import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 把 IAM 主体字段解析成 SAML Attribute 值。
 *
 * <p>{@code attribute_mapping} 的语义是 <b>IAM 字段 -> SAML Attribute Name</b>，
 * 例如 {@code {"username":"uid","email":"mail"}}。IAM 字段必须落在
 * {@link #SUPPORTED_FIELDS} 内（或以 {@code attr.} 前缀取主体扩展属性），
 * 否则在保存 SP 时就被拒绝：静默忽略拼错的字段名会让 SP 侧永远收不到该属性。</p>
 */
public final class SamlAttributeResolver {

    /** 扩展属性前缀：attr.employeeNo -> principal.safeAttributes().get("employeeNo") */
    public static final String EXTENDED_PREFIX = "attr.";

    /**
     * {@link #values} 里那个 switch 真正认得的 IAM 字段名，顺序即控制台下拉框与报错信息里的顺序。
     *
     * <p>不用 {@code Set.of}：它的迭代顺序每次启动都可能不一样，而这个集合既被
     * {@code SamlAttributeFieldProvider} 当作下拉框的排列依据，又被 {@code SamlSpService}
     * 原样拼进「可用字段 …」的报错里，顺序抖动会让同一份配置今天能存明天看着像换了词表。</p>
     *
     * <p>注意其中三个名字与 {@code nxi_user} 的列名不一致：{@code phone} 取的是手机号列、
     * {@code orgName} 取的是主组织名、{@code userId} 取的是数字主键。这份拼法是 SAML 生态的惯例，
     * 改成与列名一致会让已经对接好的 SP 全部收不到属性，所以由 provider 在 hint 里说明差异，
     * 而不是在这里改名。</p>
     */
    public static final Set<String> SUPPORTED_FIELDS = Collections.unmodifiableSet(new LinkedHashSet<>(List.of(
            "username", "displayName", "email", "phone", "avatar", "locale",
            "userId", "tenantId", "tenantCode", "principalType",
            "orgName", "orgIds", "groups", "roles",
            "lastLoginAt", "mfaAuthenticated")));

    private static final DateTimeFormatter INSTANT = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'")
            .withZone(java.time.ZoneOffset.UTC);

    /**
     * @param name   SAML Attribute Name
     * @param values AttributeValue 文本集合，空集合表示该字段无值
     */
    public record SamlAttribute(String name, List<String> values) {
    }

    private SamlAttributeResolver() {
    }

    /** 默认映射：与 SamlConstants.DEFAULT_ATTRIBUTE_NAMES 一致，恒等映射。 */
    public static Map<String, Object> defaultMapping() {
        Map<String, Object> mapping = new LinkedHashMap<>();
        for (String field : SamlConstants.DEFAULT_ATTRIBUTE_NAMES) {
            mapping.put(field, field);
        }
        return mapping;
    }

    public static List<SamlAttribute> resolve(UserPrincipal principal, Map<String, Object> mapping) {
        Map<String, Object> effective = mapping == null || mapping.isEmpty() ? defaultMapping() : mapping;
        List<SamlAttribute> attributes = new ArrayList<>();
        for (Map.Entry<String, Object> entry : effective.entrySet()) {
            String field = entry.getKey() == null ? null : entry.getKey().trim();
            String samlName = stringValue(entry.getValue());
            if (field == null || field.isEmpty() || samlName == null || samlName.isEmpty()) {
                continue;
            }
            attributes.add(new SamlAttribute(samlName, values(principal, field)));
        }
        return attributes;
    }

    public static List<String> values(UserPrincipal principal, String field) {
        List<String> values = new ArrayList<>();
        if (principal == null) {
            return values;
        }
        switch (field) {
            case "username" -> add(values, principal.getUsername());
            case "email" -> add(values, principal.getEmail());
            case "displayName" -> add(values, principal.getDisplayName() == null
                    ? principal.getUsername() : principal.getDisplayName());
            case "phone" -> add(values, principal.getMobile());
            case "orgName" -> add(values, principal.getPrimaryOrgName());
            case "orgIds" -> addAll(values, principal.safeOrgIds());
            case "roles" -> addAll(values, principal.safeRoleCodes());
            case "groups" -> addAll(values, principal.safeGroupCodes());
            case "userId" -> add(values, principal.getId() == null ? null : String.valueOf(principal.getId()));
            case "tenantId" -> add(values, principal.getTenantId() == null
                    ? null : String.valueOf(principal.getTenantId()));
            case "tenantCode" -> add(values, principal.getTenantCode());
            case "principalType" -> add(values, principal.getPrincipalType());
            case "avatar" -> add(values, principal.getAvatar());
            case "locale" -> add(values, principal.getLocale());
            case "lastLoginAt" -> add(values, principal.getLastLoginAt() == null
                    ? null : INSTANT.format(principal.getLastLoginAt()
                            .atZone(java.time.ZoneId.systemDefault()).toInstant()));
            case "mfaAuthenticated" -> add(values,
                    String.valueOf(Boolean.TRUE.equals(principal.getMfaCompleted())));
            default -> {
                if (field.startsWith(EXTENDED_PREFIX)) {
                    Object raw = principal.safeAttributes().get(field.substring(EXTENDED_PREFIX.length()));
                    addRaw(values, raw);
                }
            }
        }
        return values;
    }

    public static boolean isSupportedField(String field) {
        return field != null && (SUPPORTED_FIELDS.contains(field) || field.startsWith(EXTENDED_PREFIX));
    }

    private static void addRaw(List<String> values, Object raw) {
        if (raw == null) {
            return;
        }
        if (raw instanceof Collection<?> collection) {
            for (Object item : collection) {
                add(values, stringValue(item));
            }
        } else {
            add(values, stringValue(raw));
        }
    }

    private static void addAll(List<String> values, Collection<?> source) {
        if (source == null) {
            return;
        }
        for (Object item : source) {
            add(values, stringValue(item));
        }
    }

    private static void add(List<String> values, String value) {
        if (value != null && !value.isBlank() && !values.contains(value)) {
            values.add(value);
        }
    }

    private static String stringValue(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof String s) {
            return s.trim().isEmpty() ? null : s.trim();
        }
        return String.valueOf(value);
    }
}

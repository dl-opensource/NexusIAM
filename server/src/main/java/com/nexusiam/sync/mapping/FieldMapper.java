package com.nexusiam.sync.mapping;

import com.nexusiam.sync.connector.SourceUser;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 字段映射器。由身份源的 {@code field_mapping} JSON 驱动，把源系统属性名映射为
 * NexusIAM 用户字段，并按需施加 UPPER / LOWER / TRIM / SPLIT / DATE_FORMAT / CONSTANT / TEMPLATE 变换。
 *
 * <p>支持的 JSON 形态：</p>
 * <pre>
 * 1) 扁平映射：      {"sAMAccountName": "username", "mail": "email"}
 * 2) 对象规则：      {"mail": {"target": "email", "transform": "LOWER"}}
 * 3) 规则数组：      {"rules": [{"source": "mail", "target": "email", "transform": "LOWER"}]}
 * 4) 顶层数组：      [{"source": "mail", "target": "email"}]
 * </pre>
 */
@Slf4j
@Component
public class FieldMapper {

    public static final String TRANSFORM_UPPER = "UPPER";
    public static final String TRANSFORM_LOWER = "LOWER";
    public static final String TRANSFORM_TRIM = "TRIM";
    public static final String TRANSFORM_SPLIT = "SPLIT";
    public static final String TRANSFORM_DATE_FORMAT = "DATE_FORMAT";
    public static final String TRANSFORM_CONSTANT = "CONSTANT";
    public static final String TRANSFORM_TEMPLATE = "TEMPLATE";

    /**
     * {@link #map} 里那个 switch 真正识别的映射目标名，顺序即控制台下拉框里的顺序。
     *
     * <p>它与 switch 必须逐项对齐，两边都不能多也不能少：少一个，管理员就选不到一个实际可用的目标；
     * 多一个，保存期校验会放过一个运行时落进 default 分支的名字。后者更隐蔽 ——
     * 它会被当成扩展属性键写进 {@code nxi_user.attributes}，配置形式上完全生效，
     * 直到同步该用户时才在 {@code UserAttributeService.validate} 里以「未定义的扩展字段」失败，
     * 报错点离配置动作隔着一整轮同步。</p>
     */
    public static final Set<String> SUPPORTED_TARGETS = ordered(
            "externalId", "uuid",
            "username", "email", "mobile", "nickname", "displayName", "realName",
            "employeeNo", "jobTitle", "status", "userType", "locale", "avatar", "hireDate",
            "orgExternalIds", "groupExternalIds", "attributes");

    /** 指向单个扩展属性的目标前缀，与 default 分支里的判定共用同一个字面量。 */
    public static final String ATTRIBUTES_PREFIX = "attributes.";

    private static final Pattern PLACEHOLDER = Pattern.compile("\\{([^{}]+)}");
    private static final List<String> RULE_LIST_KEYS = List.of("rules", "mappings", "fields", "mapping");

    /** 不用 {@code Set.of}：它会打乱顺序，下拉框里的字段顺序就变成每次启动都不一样。 */
    private static Set<String> ordered(String... names) {
        return Collections.unmodifiableSet(new LinkedHashSet<>(List.of(names)));
    }

    /** 无映射规则时直接采用连接器归一化后的字段，否则在归一化结果上按规则覆盖。 */
    public MappedUser map(SourceUser user, Map<String, Object> fieldMapping) {
        MappedUser base = MappedUser.fromSource(user);
        List<FieldMappingRule> rules = parseRules(fieldMapping);
        if (rules.isEmpty()) {
            return base;
        }
        Map<String, Object> attributes = user.safeRawAttributes();
        Map<String, Object> extras = new LinkedHashMap<>(base.safeAttributes());
        List<String> orgExternalIds = new ArrayList<>(base.safeOrgExternalIds());
        List<String> groupExternalIds = new ArrayList<>(base.safeGroupExternalIds());
        Set<String> governed = new LinkedHashSet<>();
        int applied = 0;

        for (FieldMappingRule rule : rules) {
            if (rule.getTargetField() == null || rule.getTargetField().isBlank()) {
                continue;
            }
            String target = rule.getTargetField().trim();
            // 记名必须排在下面那个 isBlankValue 的 continue 之前：源值为空时赋值确实不该发生，
            // 但「规则点了这个字段、而源里已经没有值了」正是要清空本地列的信号，
            // 漏记的后果是同步永远只会往列里写值、永远不会把列清空。
            governed.add(governedName(target));
            Object value = applyTransform(rule, resolveSourceValue(user, rule.getSourceAttribute()), attributes);
            if (rule.getDefaultValue() != null && !rule.getDefaultValue().isBlank() && isBlankValue(value)) {
                value = rule.getDefaultValue();
            }
            if (isBlankValue(value)) {
                continue;
            }
            applied++;
            switch (target) {
                case "externalId" -> base.setExternalId(asString(value));
                // 写入口只在创建用户时采用这个值，已存在的用户不会被改写：uuid 是跨系统关联的锚点，
                // 被同步覆盖等于把这个人的历史数据整体搬到另一个人身上。
                case "uuid" -> base.setUuid(asString(value));
                case "username" -> base.setUsername(asString(value));
                case "email" -> base.setEmail(asString(value));
                case "mobile" -> base.setMobile(asString(value));
                case "nickname" -> base.setNickname(asString(value));
                case "displayName" -> base.setDisplayName(asString(value));
                case "realName" -> base.setRealName(asString(value));
                case "employeeNo" -> base.setEmployeeNo(asString(value));
                case "jobTitle" -> base.setJobTitle(asString(value));
                case "status" -> base.setStatus(asString(value).toUpperCase(Locale.ROOT));
                case "userType" -> base.setUserType(asString(value).toUpperCase(Locale.ROOT));
                case "locale" -> base.setLocale(asString(value));
                case "avatar" -> base.setAvatar(asString(value));
                case "hireDate" -> base.setHireDate(asDate(value, null));
                case "orgExternalIds" -> orgExternalIds.addAll(asStringList(value));
                case "groupExternalIds" -> groupExternalIds.addAll(asStringList(value));
                case "attributes" -> {
                    if (value instanceof Map<?, ?> map) {
                        map.forEach((k, v) -> extras.put(String.valueOf(k), v));
                    }
                }
                default -> {
                    if (target.startsWith(ATTRIBUTES_PREFIX)) {
                        extras.put(target.substring(ATTRIBUTES_PREFIX.length()), value);
                    } else {
                        extras.put(target, value);
                    }
                }
            }
        }
        base.setAttributes(extras);
        base.setOrgExternalIds(orgExternalIds);
        base.setGroupExternalIds(groupExternalIds);
        base.setMappedFieldCount(applied);
        base.setMappedTargets(governed);
        return base;
    }

    /**
     * 归一化被映射规则声明过的目标名：{@code attributes.xxx} 一律记成 {@code attributes}。
     *
     * <p>扩展属性整列是一段 JSON，写入口按列合并、按列清空，没有「只清掉其中一个键」的语义；
     * 记成带后缀的原名会让它永远匹配不上任何一列，即静默失效。</p>
     */
    private static String governedName(String target) {
        return target.startsWith(ATTRIBUTES_PREFIX) ? "attributes" : target;
    }

    // ============================== 规则解析 ==============================

    @SuppressWarnings("unchecked")
    public List<FieldMappingRule> parseRules(Map<String, Object> fieldMapping) {
        List<FieldMappingRule> rules = new ArrayList<>();
        if (fieldMapping == null || fieldMapping.isEmpty()) {
            return rules;
        }
        for (String key : RULE_LIST_KEYS) {
            Object value = fieldMapping.get(key);
            if (value instanceof List<?> list) {
                for (Object item : list) {
                    if (item instanceof Map<?, ?> map) {
                        addRule(rules, (Map<String, Object>) map);
                    }
                }
            }
        }
        fieldMapping.forEach((source, definition) -> {
            if (RULE_LIST_KEYS.contains(source)) {
                return;
            }
            if (definition instanceof String target) {
                rules.add(FieldMappingRule.builder().sourceAttribute(source).targetField(target).build());
            } else if (definition instanceof Map<?, ?> map) {
                Map<String, Object> ruleMap = new LinkedHashMap<>((Map<String, Object>) map);
                ruleMap.putIfAbsent("source", source);
                ruleMap.putIfAbsent("target", source);
                addRule(rules, ruleMap);
            }
        });
        return rules;
    }

    /** 顶层就是规则数组的形态。 */
    public List<FieldMappingRule> parseRules(List<Object> definitions) {
        List<FieldMappingRule> rules = new ArrayList<>();
        if (definitions == null) {
            return rules;
        }
        for (Object item : definitions) {
            if (item instanceof Map<?, ?> map) {
                Map<String, Object> typed = new LinkedHashMap<>();
                map.forEach((k, v) -> typed.put(String.valueOf(k), v));
                addRule(rules, typed);
            }
        }
        return rules;
    }

    private void addRule(List<FieldMappingRule> rules, Map<String, Object> definition) {
        String source = firstText(definition, "source", "sourceAttribute", "sourceField", "from", "src");
        String target = firstText(definition, "target", "targetField", "targetAttribute", "to", "iamField");
        if (target == null || target.isBlank()) {
            return;
        }
        String transform = firstText(definition, "transform", "converter", "type");
        Object argsValue = definition.containsKey("args") ? definition.get("args") : definition.get("params");
        List<String> args = asStringList(argsValue);
        String defaultValue = firstText(definition, "default", "defaultValue", "fallback");
        rules.add(FieldMappingRule.builder()
                .sourceAttribute(source)
                .targetField(target)
                .transform(transform == null ? null : transform.trim().toUpperCase(Locale.ROOT))
                .args(args)
                .defaultValue(defaultValue)
                .build());
    }

    private String firstText(Map<String, Object> map, String... keys) {
        for (String key : keys) {
            Object value = map.get(key);
            if (value != null && !String.valueOf(value).isBlank()) {
                return String.valueOf(value).trim();
            }
        }
        return null;
    }

    // ============================== 取值与变换 ==============================

    /** 先查原始属性（忽略大小写），再回落到 SourceUser 的归一化字段。 */
    public Object resolveSourceValue(SourceUser user, String sourceAttribute) {
        if (sourceAttribute == null || sourceAttribute.isBlank()) {
            return null;
        }
        String key = sourceAttribute.trim();
        Map<String, Object> attributes = user.safeRawAttributes();
        if (attributes.containsKey(key)) {
            return attributes.get(key);
        }
        for (Map.Entry<String, Object> entry : attributes.entrySet()) {
            if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(key)) {
                return entry.getValue();
            }
        }
        return switch (key) {
            case "externalId" -> user.getExternalId();
            case "username" -> user.getUsername();
            case "displayName" -> user.getDisplayName();
            case "email" -> user.getEmail();
            case "mobile" -> user.getMobile();
            case "nickname" -> user.getNickname();
            case "realName" -> user.getRealName();
            case "employeeNo" -> user.getEmployeeNo();
            case "jobTitle" -> user.getJobTitle();
            case "avatar" -> user.getAvatar();
            case "hireDate" -> user.getHireDate();
            case "status" -> user.getStatus();
            case "orgExternalIds" -> user.safeOrgExternalIds();
            case "groupExternalIds" -> user.safeGroupExternalIds();
            default -> null;
        };
    }

    public Object applyTransform(FieldMappingRule rule, Object sourceValue, Map<String, Object> attributes) {
        String transform = rule.getTransform();
        if (transform == null || transform.isBlank()) {
            return sourceValue;
        }
        switch (transform.toUpperCase(Locale.ROOT)) {
            case TRANSFORM_CONSTANT -> {
                String constant = rule.arg(0);
                return constant != null ? constant : rule.getDefaultValue();
            }
            case TRANSFORM_TEMPLATE -> {
                String template = rule.arg(0);
                return template == null ? null : render(template, attributes, sourceValue);
            }
            default -> {
                // 其余变换都作用于源值
            }
        }
        if (isBlankValue(sourceValue)) {
            return sourceValue;
        }
        switch (transform.toUpperCase(Locale.ROOT)) {
            case TRANSFORM_UPPER -> {
                return asString(sourceValue).toUpperCase(Locale.ROOT);
            }
            case TRANSFORM_LOWER -> {
                return asString(sourceValue).toLowerCase(Locale.ROOT);
            }
            case TRANSFORM_TRIM -> {
                return asString(sourceValue).trim();
            }
            case TRANSFORM_SPLIT -> {
                String delimiter = rule.arg(0) == null ? "," : rule.arg(0);
                List<String> parts = new ArrayList<>();
                for (String part : asString(sourceValue).split(Pattern.quote(delimiter), -1)) {
                    String trimmed = part.trim();
                    if (!trimmed.isEmpty()) {
                        parts.add(trimmed);
                    }
                }
                String indexArg = rule.arg(1);
                if (indexArg != null && !indexArg.isBlank()) {
                    try {
                        int index = Integer.parseInt(indexArg.trim());
                        return index >= 0 && index < parts.size() ? parts.get(index) : null;
                    } catch (NumberFormatException e) {
                        return parts.isEmpty() ? null : parts.get(0);
                    }
                }
                return parts;
            }
            case TRANSFORM_DATE_FORMAT -> {
                LocalDate date = MappedUser.parseDate(asString(sourceValue), rule.arg(0));
                return date == null ? null : date.toString();
            }
            default -> {
                log.debug("未知的字段映射变换 {}，按原值透传", transform);
                return sourceValue;
            }
        }
    }

    private String render(String template, Map<String, Object> attributes, Object sourceValue) {
        Map<String, Object> context = new LinkedHashMap<>();
        if (attributes != null) {
            attributes.forEach((k, v) -> {
                if (k != null) {
                    context.put(k, v);
                }
            });
        }
        if (sourceValue != null) {
            context.putIfAbsent("value", sourceValue);
        }
        Matcher matcher = PLACEHOLDER.matcher(template);
        StringBuilder rendered = new StringBuilder();
        while (matcher.find()) {
            String name = matcher.group(1).trim();
            Object replacement = context.containsKey(name) ? context.get(name) : lookupIgnoreCase(context, name);
            matcher.appendReplacement(rendered, Matcher.quoteReplacement(replacement == null ? "" : String.valueOf(replacement)));
        }
        matcher.appendTail(rendered);
        String result = rendered.toString().trim();
        return result.isEmpty() ? null : result;
    }

    private Object lookupIgnoreCase(Map<String, Object> context, String name) {
        for (Map.Entry<String, Object> entry : context.entrySet()) {
            if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(name)) {
                return entry.getValue();
            }
        }
        return null;
    }

    // ============================== 值转换 ==============================

    private boolean isBlankValue(Object value) {
        if (value == null) {
            return true;
        }
        if (value instanceof String text) {
            return text.isBlank();
        }
        if (value instanceof List<?> list) {
            return list.isEmpty();
        }
        if (value instanceof Map<?, ?> map) {
            return map.isEmpty();
        }
        return false;
    }

    private String asString(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof List<?> list) {
            List<String> parts = asStringList(list);
            return parts.isEmpty() ? null : parts.get(0);
        }
        if (value instanceof byte[] bytes) {
            return new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
        }
        return String.valueOf(value);
    }

    private List<String> asStringList(Object value) {
        List<String> result = new ArrayList<>();
        if (value == null) {
            return result;
        }
        if (value instanceof List<?> list) {
            for (Object item : list) {
                if (item != null && !String.valueOf(item).isBlank()) {
                    result.add(String.valueOf(item).trim());
                }
            }
            return result;
        }
        String text = asString(value);
        if (text != null && !text.isBlank()) {
            result.add(text.trim());
        }
        return result;
    }

    private LocalDate asDate(Object value, String pattern) {
        if (value instanceof LocalDate date) {
            return date;
        }
        return MappedUser.parseDate(asString(value), pattern);
    }
}

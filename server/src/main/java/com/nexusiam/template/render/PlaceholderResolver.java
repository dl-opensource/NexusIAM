package com.nexusiam.template.render;

import java.util.Map;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 双风格占位符替换：
 * <ul>
 *   <li>{{username}} —— 自有语法，任意位置替换（SMS / 简单场景）</li>
 *   <li>${username} —— Thymeleaf 风格，仅替换 HTML 标签之外的独立表达式；
 *       标签内的 th:text="${x}" 等留给 Thymeleaf 引擎处理</li>
 * </ul>
 * 支持点路径取值，但只对「调用方确实传入了一个嵌套 Map」有效（{@code vars.put("a", Map.of("b", 1))}
 * 才能用 {@code a.b} 取到）；后端没有任何地方往上下文里放 {@code user} 这类对象，
 * 因此 {@code {{user.name}}} 永远取不到值。未知变量原样保留，便于预览排错；
 * 代价是拼错的变量名会连同花括号出现在收件人看到的正文里。
 */
public final class PlaceholderResolver {

    private static final Pattern MUSTACHE = Pattern.compile("\\{\\{\\s*([A-Za-z0-9_.\\-]+)\\s*}}");

    private PlaceholderResolver() {
    }

    public static String resolve(String template, Map<String, ?> variables) {
        return resolve(template, variables, null);
    }

    /**
     * 单趟扫描替换 {{var}}（任意位置）与标签外的 ${var}，{@code escaper} 非 null 时只对被填进去的值转义。
     * 值按字面插入、不再回扫，所以值里夹带的 {{x}} / ${x} 不会被二次展开成别的变量。
     */
    public static String resolve(String template, Map<String, ?> variables, UnaryOperator<String> escaper) {
        if (template == null || template.isEmpty() || variables == null || variables.isEmpty()) {
            return template;
        }
        StringBuilder sb = new StringBuilder(template.length());
        boolean inTag = false;
        int i = 0;
        while (i < template.length()) {
            char c = template.charAt(i);
            char next = i + 1 < template.length() ? template.charAt(i + 1) : '\0';
            if (c == '{' && next == '{') {
                int end = template.indexOf("}}", i + 2);
                String key = end < 0 ? null : template.substring(i + 2, end).trim();
                Object value = key != null && key.matches("[A-Za-z0-9_.\\-]+") ? lookup(variables, key) : null;
                if (value != null) {
                    sb.append(applyEscaper(escaper, String.valueOf(value)));
                    i = end + 2;
                } else {
                    int stop = end < 0 ? i + 1 : end + 2;
                    sb.append(template, i, stop);
                    i = stop;
                }
            } else if (!inTag && c == '$' && next == '{') {
                int end = template.indexOf('}', i + 2);
                String key = end < 0 ? null : template.substring(i + 2, end).trim();
                Object value = key != null && key.matches("[A-Za-z0-9_.\\-]+") ? lookup(variables, key) : null;
                if (value != null) {
                    sb.append(applyEscaper(escaper, String.valueOf(value)));
                    i = end + 1;
                } else {
                    int stop = end < 0 ? i + 1 : end + 1;
                    sb.append(template, i, stop);
                    i = stop;
                }
            } else {
                if (c == '<') {
                    inTag = true;
                } else if (c == '>') {
                    inTag = false;
                }
                sb.append(c);
                i++;
            }
        }
        return sb.toString();
    }

    private static String applyEscaper(UnaryOperator<String> escaper, String value) {
        return escaper == null ? value : escaper.apply(value);
    }

    public static String replaceMustache(String template, Map<String, ?> variables) {
        return replaceMustache(template, variables, null);
    }

    /**
     * 与 {@link #replaceMustache} 相同，{@code escaper} 非 null 时只对<b>被填入的值</b>转义。
     *
     * <p>模板原文不转义——作者写的标记仍然生效；值是数据不是标记，填进 HTML 文本节点之前必须按
     * 纯文本处理，否则昵称里的 {@code <script>} 会成为邮件正文中的可执行脚本。</p>
     */
    public static String replaceMustache(String template, Map<String, ?> variables,
                                         UnaryOperator<String> escaper) {
        if (template == null || template.isEmpty()) {
            return template;
        }
        Matcher matcher = MUSTACHE.matcher(template);
        StringBuilder sb = new StringBuilder();
        while (matcher.find()) {
            String key = matcher.group(1);
            Object value = lookup(variables, key);
            String replacement = value == null ? matcher.group(0) : String.valueOf(value);
            if (value != null && escaper != null) {
                replacement = escaper.apply(replacement);
            }
            matcher.appendReplacement(sb, Matcher.quoteReplacement(replacement));
        }
        matcher.appendTail(sb);
        return sb.toString();
    }

    /** HTML 渠道终轮替换时对值做文本转义，并中和 {{ / ${ 起始符，防止后续轮次把值当占位符二次展开。 */
    public static String escapeHtml(String value) {
        if (value == null) {
            return "";
        }
        return neutralize(value.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;"));
    }

    /** 把值里的占位符起始符换成 HTML 实体，使其在后续替换轮次里不再被识别为占位符（仅用于 HTML 渠道）。 */
    public static String neutralize(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("{{", "&#123;&#123;").replace("${", "&#36;{");
    }

    @SuppressWarnings("unchecked")
    public static Object lookup(Map<String, ?> variables, String key) {
        if (variables.containsKey(key)) {
            return variables.get(key);
        }
        if (!key.contains(".")) {
            return null;
        }
        String[] parts = key.split("\\.");
        Object current = variables;
        for (String part : parts) {
            if (current instanceof Map<?, ?> map) {
                current = ((Map<String, ?>) map).get(part);
            } else {
                return null;
            }
            if (current == null) {
                return null;
            }
        }
        return current;
    }
}

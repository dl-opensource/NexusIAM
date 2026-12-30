package com.nexusiam.template.render;

import com.fasterxml.jackson.core.type.TypeReference;
import com.nexusiam.common.util.JsonUtils;

import java.util.List;
import java.util.Map;

/**
 * 可视化编辑器区块渲染：blocks_json 数组 → 内层 HTML。
 * 支持类型：heading / text / html / button / image / divider / spacer / footer / list / code。
 * 区块字段中的 {{var}} 占位符先行替换。
 */
public final class BlockRenderer {

    private BlockRenderer() {
    }

    public static String render(String blocksJson, Map<String, ?> variables, String primaryColor) {
        List<Map<String, Object>> blocks = JsonUtils.parse(blocksJson, new TypeReference<>() {
        });
        if (blocks == null || blocks.isEmpty()) {
            return "";
        }
        return render(blocks, variables, primaryColor);
    }

    public static String render(List<Map<String, Object>> blocks, Map<String, ?> variables, String primaryColor) {
        String accent = primaryColor == null || primaryColor.isBlank() ? "#111111" : primaryColor;
        StringBuilder sb = new StringBuilder();
        for (Map<String, Object> block : blocks) {
            String type = str(block.get("type"), "text");
            sb.append(switch (type) {
                case "heading" -> heading(block, variables);
                case "button" -> button(block, variables, accent);
                case "image" -> image(block, variables);
                case "divider" -> divider(block, variables);
                case "spacer" -> spacer(block, variables);
                case "footer" -> footer(block, variables);
                case "html" -> raw(block, variables);
                case "list" -> list(block, variables);
                case "code" -> code(block, variables);
                default -> text(block, variables);
            });
        }
        return sb.toString();
    }

    private static String heading(Map<String, Object> block, Map<String, ?> vars) {
        int level = intOf(block.get("level"), 2);
        level = Math.max(1, Math.min(6, level));
        String content = resolveText(str(block.get("content"), ""), vars);
        String align = alignOf(block);
        return "<h" + level + " style=\"margin:0 0 12px;font-size:" + (28 - level * 2)
                + "px;line-height:1.4;font-weight:600;color:#111111;text-align:" + align + ";\">"
                + content + "</h" + level + ">";
    }

    private static String text(Map<String, Object> block, Map<String, ?> vars) {
        String content = resolveText(str(block.get("content"), ""), vars);
        String align = alignOf(block);
        String size = str(block.get("fontSize"), "14px");
        String color = str(block.get("color"), "#333333");
        boolean paragraph = !"false".equals(String.valueOf(block.getOrDefault("paragraph", "true")));
        String body = content.replace("\n", paragraph ? "<br/>" : " ");
        return "<p style=\"margin:0 0 12px;font-size:" + size + ";line-height:1.7;color:" + color
                + ";text-align:" + align + ";\">" + body + "</p>";
    }

    private static String raw(Map<String, Object> block, Map<String, ?> vars) {
        return PlaceholderResolver.replaceMustache(str(block.get("content"), ""), vars, BlockRenderer::escapeTextValue);
    }

    private static String button(Map<String, Object> block, Map<String, ?> vars, String accent) {
        String label = resolveText(str(block.get("text"), "查看"), vars);
        String url = resolve(str(block.get("url"), "#"), vars);
        String bg = str(block.get("backgroundColor"), accent);
        String color = str(block.get("textColor"), "#ffffff");
        String align = alignOf(block);
        return "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"margin:0 0 16px;\">"
                + "<tr><td style=\"text-align:" + align + ";\">"
                + "<a href=\"" + PlaceholderResolver.neutralize(escapeAttr(url)) + "\" target=\"_blank\" style=\"display:inline-block;padding:10px 28px;"
                + "background:" + bg + ";color:" + color + ";text-decoration:none;border-radius:2px;"
                + "font-size:14px;font-weight:500;line-height:1.5;\">" + label + "</a>"
                + "</td></tr></table>";
    }

    private static String image(Map<String, Object> block, Map<String, ?> vars) {
        String src = resolve(str(block.get("src"), ""), vars);
        if (src.isBlank()) {
            return "";
        }
        String alt = resolve(str(block.get("alt"), ""), vars);
        String width = str(block.get("width"), "");
        String align = alignOf(block);
        String widthStyle = width.isBlank() ? "max-width:100%;" : "width:" + width + ";max-width:100%;";
        return "<div style=\"text-align:" + align + ";margin:0 0 16px;\">"
                + "<img src=\"" + PlaceholderResolver.neutralize(escapeAttr(src)) + "\" alt=\"" + PlaceholderResolver.neutralize(escapeAttr(alt)) + "\" style=\"" + widthStyle
                + "height:auto;border:0;\"/></div>";
    }

    private static String divider(Map<String, Object> block, Map<String, ?> vars) {
        String color = str(block.get("color"), "#e5e5e5");
        return "<hr style=\"border:none;border-top:1px solid " + color + ";margin:16px 0;\"/>";
    }

    private static String spacer(Map<String, Object> block, Map<String, ?> vars) {
        String height = str(block.get("height"), "16px");
        return "<div style=\"height:" + height + ";line-height:" + height + ";font-size:0;\">&nbsp;</div>";
    }

    private static String footer(Map<String, Object> block, Map<String, ?> vars) {
        String content = resolveText(str(block.get("content"), ""), vars);
        return "<p style=\"margin:16px 0 0;font-size:12px;line-height:1.6;color:#999999;text-align:center;\">"
                + content.replace("\n", "<br/>") + "</p>";
    }

    @SuppressWarnings("unchecked")
    private static String list(Map<String, Object> block, Map<String, ?> vars) {
        Object items = block.get("items");
        boolean ordered = "ordered".equals(str(block.get("listType"), "unordered"));
        StringBuilder sb = new StringBuilder();
        sb.append(ordered
                ? "<ol style=\"margin:0 0 12px;padding-left:20px;font-size:14px;line-height:1.8;color:#333333;\">"
                : "<ul style=\"margin:0 0 12px;padding-left:20px;font-size:14px;line-height:1.8;color:#333333;\">");
        if (items instanceof List<?> list) {
            for (Object item : list) {
                sb.append("<li>").append(resolveText(String.valueOf(item), vars)).append("</li>");
            }
        }
        sb.append(ordered ? "</ol>" : "</ul>");
        return sb.toString();
    }

    private static String code(Map<String, Object> block, Map<String, ?> vars) {
        String content = PlaceholderResolver.replaceMustache(
                escapeText(str(block.get("content"), "")), vars, BlockRenderer::escapeTextValue);
        return "<pre style=\"margin:0 0 12px;padding:12px;background:#f7f7f7;border:1px solid #e5e5e5;"
                + "font-family:Menlo,Consolas,monospace;font-size:13px;line-height:1.6;color:#111111;"
                + "overflow-x:auto;\">" + content + "</pre>";
    }

    private static String resolve(String value, Map<String, ?> vars) {
        return PlaceholderResolver.replaceMustache(value, vars);
    }

    /**
     * 填进 HTML 文本节点的值按纯文本转义。
     *
     * <p>区块原文不转义（作者本就可写标记），只有被 {@code {{var}}} 填入的值转义：
     * 昵称、User-Agent 派生的设备名、IP 都可能带 {@code <script>}，而渲染结果会进邮件正文、
     * 站内信与投递日志预览，最终在收件人的浏览器中执行。</p>
     */
    private static String resolveText(String value, Map<String, ?> vars) {
        return PlaceholderResolver.replaceMustache(value, vars, BlockRenderer::escapeTextValue);
    }

    /** 文本节点值：先按纯文本转义，再中和占位符起始符，避免终轮把值里的 {{x}} / ${x} 二次展开。 */
    private static String escapeTextValue(String value) {
        return PlaceholderResolver.neutralize(escapeText(value));
    }

    private static String alignOf(Map<String, Object> block) {
        String align = str(block.get("align"), "left");
        return List.of("left", "center", "right").contains(align) ? align : "left";
    }

    private static String str(Object value, String def) {
        return value == null || String.valueOf(value).isBlank() ? def : String.valueOf(value);
    }

    private static int intOf(Object value, int def) {
        if (value instanceof Number n) {
            return n.intValue();
        }
        try {
            return value == null ? def : Integer.parseInt(String.valueOf(value));
        } catch (NumberFormatException e) {
            return def;
        }
    }

    static String escapeAttr(String value) {
        return value == null ? "" : value.replace("&", "&amp;").replace("\"", "&quot;").replace("<", "&lt;");
    }

    static String escapeText(String value) {
        return value == null ? "" : value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}

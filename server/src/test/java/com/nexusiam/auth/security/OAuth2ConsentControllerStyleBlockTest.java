package com.nexusiam.auth.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 同意页样式块的单元测试。
 *
 * <p>覆盖两件事：一是两级 customCss 的先后顺序 —— 品牌级对门户所有页面生效、页面级只对本页生效，
 * 顺序颠倒会让管理员在同意页改的 CSS 不生效，与品牌级完全不注入是同一类静默失效；
 * 二是 {@code </} 过滤 —— 这段文本经 {@code th:utext} 原样落进页面，漏掉过滤即样式块逃逸。</p>
 */
class OAuth2ConsentControllerStyleBlockTest {

    private static Map<String, String> variables() {
        Map<String, String> vars = new LinkedHashMap<>();
        vars.put("--nx-primary", "#111111");
        return vars;
    }

    @Test
    @DisplayName("品牌级 CSS 排在页面级之前，页面级那一份靠层叠顺序取胜")
    void brandCssPrecedesPageCss() {
        String css = OAuth2ConsentController.styleBlock(variables(), ".brand{color:blue}", ".page{color:red}");

        assertEquals(":root{--nx-primary:#111111;}.brand{color:blue}.page{color:red}", css);
        assertTrue(css.indexOf(".brand") < css.indexOf(".page"), css);
        // 编译出来的 CSS 变量仍在最前：两级 customCss 都能覆盖它，与改动前的口径一致
        assertTrue(css.startsWith(":root{"), css);
    }

    @Test
    @DisplayName("页面级没配时品牌级仍注入 —— 这正是原来整份品牌 CSS 永不生效的缺口")
    void brandCssIsInjectedEvenWithoutPageCss() {
        assertEquals(".brand{color:blue}", OAuth2ConsentController.styleBlock(null, ".brand{color:blue}", null));
        assertEquals(":root{--nx-primary:#111111;}.brand{color:blue}",
                OAuth2ConsentController.styleBlock(variables(), ".brand{color:blue}", null));
    }

    @Test
    @DisplayName("品牌级为空或 null 时输出与只注入页面级逐字相同")
    void emptyBrandCssLeavesOutputUnchanged() {
        String expected = ":root{--nx-primary:#111111;}.page{color:red}";

        assertEquals(expected, OAuth2ConsentController.styleBlock(variables(), null, ".page{color:red}"));
        assertEquals(expected, OAuth2ConsentController.styleBlock(variables(), "", ".page{color:red}"));
        assertEquals(".page{color:red}", OAuth2ConsentController.styleBlock(null, null, ".page{color:red}"));
        assertEquals("", OAuth2ConsentController.styleBlock(null, null, null));
    }

    @Test
    @DisplayName("两级 customCss 都剔除 </，样式块无法提前闭合；子选择器里的 > 保留")
    void closingTagPrefixIsStrippedFromBothLevels() {
        String css = OAuth2ConsentController.styleBlock(variables(),
                ".brand > a{color:blue}</style><script>x</script>",
                ".page > a{color:red}</style><script>y</script>");

        // HTML 解析器结束 style 元素只认 </style，去掉 </ 前缀后剩下的文本仍是样式内容，不会被当成标签
        assertFalse(css.contains("</"), css);
        assertTrue(css.contains(".brand > a"), css);
        assertTrue(css.contains(".page > a"), css);
        assertTrue(css.indexOf(".brand") < css.indexOf(".page"), css);
    }

    @Test
    @DisplayName("变量白名单与字体兜底栈不受影响，非法变量名依旧被丢掉")
    void variableWhitelistAndFontFallbackStillHold() {
        Map<String, String> vars = new LinkedHashMap<>();
        vars.put("color", "red");
        vars.put("--bad name", "x");
        vars.put("--nx-line", "#ddd}");
        vars.put("--font-family", "Inter");

        String css = OAuth2ConsentController.styleBlock(vars, ".brand{color:blue}", null);

        assertFalse(css.contains("color:red"), css);
        assertFalse(css.contains("--bad name"), css);
        assertTrue(css.contains("--nx-line:#ddd;"), css);
        assertTrue(css.contains("--font-family:Inter, "), css);
        assertTrue(css.contains("sans-serif"), css);
        assertTrue(css.endsWith(".brand{color:blue}"), css);
    }
}
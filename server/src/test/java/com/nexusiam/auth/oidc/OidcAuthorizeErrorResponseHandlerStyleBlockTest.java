package com.nexusiam.auth.oidc;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 授权错误页样式块的单元测试，与同意页同一套口径。
 *
 * <p>这两页共用 CONSENT 页型那一份配置，也必须共用同一个先后顺序：品牌级在前、页面级在后。
 * 只改一处就会让「同意页上页面级 CSS 能覆盖品牌级、错误页上不能」这种不一致会暴露给用户。</p>
 */
class OidcAuthorizeErrorResponseHandlerStyleBlockTest {

    private static Map<String, String> variables() {
        Map<String, String> vars = new LinkedHashMap<>();
        vars.put("--nx-primary", "#111111");
        return vars;
    }

    @Test
    @DisplayName("品牌级 CSS 排在页面级之前，页面级那一份靠层叠顺序取胜")
    void brandCssPrecedesPageCss() {
        String css = OidcAuthorizeErrorResponseHandler.styleBlock(variables(), ".brand{color:blue}", ".page{color:red}");

        assertEquals(":root{--nx-primary:#111111;}.brand{color:blue}.page{color:red}", css);
        assertTrue(css.indexOf(".brand") < css.indexOf(".page"), css);
        assertTrue(css.startsWith(":root{"), css);
    }

    @Test
    @DisplayName("页面级没配时品牌级仍注入")
    void brandCssIsInjectedEvenWithoutPageCss() {
        assertEquals(".brand{color:blue}",
                OidcAuthorizeErrorResponseHandler.styleBlock(null, ".brand{color:blue}", null));
    }

    @Test
    @DisplayName("品牌级为空或 null 时输出与只注入页面级逐字相同")
    void emptyBrandCssLeavesOutputUnchanged() {
        String expected = ":root{--nx-primary:#111111;}.page{color:red}";

        assertEquals(expected, OidcAuthorizeErrorResponseHandler.styleBlock(variables(), null, ".page{color:red}"));
        assertEquals(expected, OidcAuthorizeErrorResponseHandler.styleBlock(variables(), "", ".page{color:red}"));
        assertEquals("", OidcAuthorizeErrorResponseHandler.styleBlock(null, null, null));
    }

    @Test
    @DisplayName("两级 customCss 都剔除 </，样式块无法提前闭合；子选择器里的 > 保留")
    void closingTagPrefixIsStrippedFromBothLevels() {
        String css = OidcAuthorizeErrorResponseHandler.styleBlock(variables(),
                ".brand > a{color:blue}</style><script>x</script>",
                ".page > a{color:red}</style><script>y</script>");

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
        vars.put("--nx-line", "#ddd}");
        vars.put("--font-family", "Inter");

        String css = OidcAuthorizeErrorResponseHandler.styleBlock(vars, null, ".page{color:red}");

        assertFalse(css.contains("color:red;"), css);
        assertTrue(css.contains("--nx-line:#ddd;"), css);
        assertTrue(css.contains("--font-family:Inter, "), css);
        assertTrue(css.contains("sans-serif"), css);
        assertTrue(css.endsWith(".page{color:red}"), css);
    }
}
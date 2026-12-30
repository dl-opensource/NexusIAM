package com.nexusiam.brand.impl.css;

import com.nexusiam.common.util.JsonUtils;
import lombok.Data;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 把品牌配置编译成 CSS 变量表，前端直接注入 :root。
 * 主色派生 hover / active / disabled 与 1~10 色阶，全部由 HSL 明度调整计算，不依赖第三方库。
 */
public final class CssVariableCompiler {

    private CssVariableCompiler() {
    }

    @Data
    public static class Input {
        private String primaryColor = "#111111";
        private String secondaryColor = "#666666";
        private String successColor = "#237804";
        private String warningColor = "#ad6800";
        private String errorColor = "#a8071a";
        private String colorScheme = "LIGHT";
        private Integer borderRadius = 2;
        private String fontFamily;
        /** theme_tokens JSON，键即 CSS 变量名（可不含 -- 前缀），最后合并、优先级最高 */
        private String themeTokensJson;
    }

    public static Map<String, String> compile(Input input) {
        Input in = input == null ? new Input() : input;
        Map<String, String> vars = new LinkedHashMap<>();

        String primary = safe(in.getPrimaryColor(), "#111111");
        String secondary = safe(in.getSecondaryColor(), "#666666");
        String success = safe(in.getSuccessColor(), "#237804");
        String warning = safe(in.getWarningColor(), "#ad6800");
        String error = safe(in.getErrorColor(), "#a8071a");

        putPalette(vars, "primary", primary);
        putPalette(vars, "secondary", secondary);
        vars.put("--success-color", success);
        vars.put("--success-color-hover", ColorUtils.adjustLightness(success, 0.10));
        vars.put("--success-color-active", ColorUtils.adjustLightness(success, -0.10));
        vars.put("--warning-color", warning);
        vars.put("--warning-color-hover", ColorUtils.adjustLightness(warning, 0.10));
        vars.put("--warning-color-active", ColorUtils.adjustLightness(warning, -0.10));
        vars.put("--error-color", error);
        vars.put("--error-color-hover", ColorUtils.adjustLightness(error, 0.10));
        vars.put("--error-color-active", ColorUtils.adjustLightness(error, -0.10));

        vars.put("--primary-text-color", ColorUtils.contrastText(primary));
        vars.put("--color-scheme", in.getColorScheme() == null ? "LIGHT" : in.getColorScheme().toUpperCase());

        int radius = in.getBorderRadius() == null ? 2 : Math.max(0, in.getBorderRadius());
        vars.put("--border-radius", radius + "px");
        vars.put("--border-radius-sm", Math.max(0, radius - 2) + "px");
        vars.put("--border-radius-lg", (radius + 4) + "px");

        if (in.getFontFamily() != null && !in.getFontFamily().isBlank()) {
            vars.put("--font-family", in.getFontFamily().trim());
        }

        boolean dark = "DARK".equalsIgnoreCase(vars.get("--color-scheme"));
        vars.put("--body-background", dark ? "#141414" : "#ffffff");
        vars.put("--component-background", dark ? "#1f1f1f" : "#ffffff");
        vars.put("--text-color", dark ? "rgba(255,255,255,0.88)" : "rgba(0,0,0,0.88)");
        vars.put("--text-color-secondary", dark ? "rgba(255,255,255,0.65)" : "rgba(0,0,0,0.65)");
        vars.put("--border-color-base", dark ? "#424242" : "#d9d9d9");
        vars.put("--disabled-color", dark ? "rgba(255,255,255,0.30)" : "rgba(0,0,0,0.25)");

        Map<String, Object> tokens = JsonUtils.toMap(in.getThemeTokensJson());
        tokens.forEach((k, v) -> {
            if (k == null || v == null) {
                return;
            }
            String name = k.startsWith("--") ? k : "--" + k;
            vars.put(name, String.valueOf(v));
        });
        return vars;
    }

    /** 渲染成可直接放进 <style> 的 :root 声明块。 */
    public static String toCssRootBlock(Map<String, String> vars) {
        StringBuilder sb = new StringBuilder(":root{");
        vars.forEach((k, v) -> sb.append(k).append(':').append(v).append(';'));
        return sb.append('}').toString();
    }

    private static void putPalette(Map<String, String> vars, String name, String base) {
        vars.put("--" + name + "-color", base);
        vars.put("--" + name + "-color-hover", ColorUtils.adjustLightness(base, 0.10));
        vars.put("--" + name + "-color-active", ColorUtils.adjustLightness(base, -0.10));
        vars.put("--" + name + "-color-disabled", disabledColor(base));
        vars.put("--" + name + "-color-bg", ColorUtils.mixWithWhite(base, 0.08));
        vars.put("--" + name + "-color-border", ColorUtils.mixWithWhite(base, 0.35));
        // 1(最浅) ~ 10(最深) 色阶：明度从 95% 递减到 12%
        for (int i = 1; i <= 10; i++) {
            double target = 0.95 - (i - 1) * (0.95 - 0.12) / 9;
            int[] rgb = ColorUtils.hexToRgb(base);
            double[] hsl = ColorUtils.rgbToHsl(rgb[0], rgb[1], rgb[2]);
            double s = Math.min(1, hsl[1] * (i <= 2 ? 0.65 : 1));
            int[] out = ColorUtils.hslToRgb(hsl[0], s, target);
            vars.put("--" + name + "-" + i, ColorUtils.rgbToHex(out[0], out[1], out[2]));
        }
    }

    private static String disabledColor(String base) {
        // 禁用态：降低饱和度并提亮，暗色则压暗
        int[] rgb = ColorUtils.hexToRgb(base);
        double[] hsl = ColorUtils.rgbToHsl(rgb[0], rgb[1], rgb[2]);
        double l = hsl[2] < 0.5 ? Math.min(1, hsl[2] + 0.28) : Math.max(0, hsl[2] - 0.20);
        int[] out = ColorUtils.hslToRgb(hsl[0], Math.max(0, hsl[1] * 0.45), l);
        return ColorUtils.rgbToHex(out[0], out[1], out[2]);
    }

    private static String safe(String value, String fallback) {
        return ColorUtils.isValid(value) ? value.trim() : fallback;
    }
}

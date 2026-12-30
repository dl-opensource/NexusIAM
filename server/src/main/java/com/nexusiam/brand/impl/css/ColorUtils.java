package com.nexusiam.brand.impl.css;

/**
 * 颜色工具：HEX 与 HSL 互转、明度/饱和度调整，用于由主色派生色阶。不依赖任何第三方库。
 */
public final class ColorUtils {

    private ColorUtils() {
    }

    public static int[] hexToRgb(String hex) {
        String clean = normalize(hex);
        if (clean.length() == 3) {
            clean = "" + clean.charAt(0) + clean.charAt(0) + clean.charAt(1) + clean.charAt(1)
                    + clean.charAt(2) + clean.charAt(2);
        }
        if (clean.length() != 6) {
            throw new IllegalArgumentException("非法颜色值: " + hex);
        }
        return new int[]{
                Integer.parseInt(clean.substring(0, 2), 16),
                Integer.parseInt(clean.substring(2, 4), 16),
                Integer.parseInt(clean.substring(4, 6), 16)
        };
    }

    public static String rgbToHex(int r, int g, int b) {
        return String.format("#%02x%02x%02x", clamp(r), clamp(g), clamp(b));
    }

    public static String normalize(String hex) {
        if (hex == null || hex.isBlank()) {
            throw new IllegalArgumentException("颜色值不能为空");
        }
        String v = hex.trim();
        if (v.startsWith("#")) {
            v = v.substring(1);
        }
        if (!v.matches("[0-9a-fA-F]{3}|[0-9a-fA-F]{6}")) {
            throw new IllegalArgumentException("非法颜色值: " + hex);
        }
        return v.toLowerCase();
    }

    public static boolean isValid(String hex) {
        try {
            normalize(hex);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /** 返回 [h(0-360), s(0-1), l(0-1)]。 */
    public static double[] rgbToHsl(int r, int g, int b) {
        double rf = r / 255.0, gf = g / 255.0, bf = b / 255.0;
        double max = Math.max(rf, Math.max(gf, bf));
        double min = Math.min(rf, Math.min(gf, bf));
        double l = (max + min) / 2;
        double h = 0;
        double s = 0;
        if (max != min) {
            double d = max - min;
            s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
            if (max == rf) {
                h = (gf - bf) / d + (gf < bf ? 6 : 0);
            } else if (max == gf) {
                h = (bf - rf) / d + 2;
            } else {
                h = (rf - gf) / d + 4;
            }
            h *= 60;
        }
        return new double[]{h, s, l};
    }

    public static int[] hslToRgb(double h, double s, double l) {
        h = ((h % 360) + 360) % 360;
        double c = (1 - Math.abs(2 * l - 1)) * s;
        double x = c * (1 - Math.abs((h / 60) % 2 - 1));
        double m = l - c / 2;
        double rf, gf, bf;
        if (h < 60) {
            rf = c; gf = x; bf = 0;
        } else if (h < 120) {
            rf = x; gf = c; bf = 0;
        } else if (h < 180) {
            rf = 0; gf = c; bf = x;
        } else if (h < 240) {
            rf = 0; gf = x; bf = c;
        } else if (h < 300) {
            rf = x; gf = 0; bf = c;
        } else {
            rf = c; gf = 0; bf = x;
        }
        return new int[]{
                (int) Math.round((rf + m) * 255),
                (int) Math.round((gf + m) * 255),
                (int) Math.round((bf + m) * 255)
        };
    }

    /** 调整明度（绝对增量，l 单位 0-1）。 */
    public static String adjustLightness(String hex, double delta) {
        int[] rgb = hexToRgb(hex);
        double[] hsl = rgbToHsl(rgb[0], rgb[1], rgb[2]);
        double l = Math.max(0, Math.min(1, hsl[2] + delta));
        int[] out = hslToRgb(hsl[0], hsl[1], l);
        return rgbToHex(out[0], out[1], out[2]);
    }

    /** 调整饱和度（绝对增量）。 */
    public static String adjustSaturation(String hex, double delta) {
        int[] rgb = hexToRgb(hex);
        double[] hsl = rgbToHsl(rgb[0], rgb[1], rgb[2]);
        double s = Math.max(0, Math.min(1, hsl[1] + delta));
        int[] out = hslToRgb(hsl[0], s, hsl[2]);
        return rgbToHex(out[0], out[1], out[2]);
    }

    /** 与白色按比例混合，用于生成浅色背景阶。ratio=0.1 表示 10% 原色 + 90% 白。 */
    public static String mixWithWhite(String hex, double ratio) {
        int[] rgb = hexToRgb(hex);
        return rgbToHex(
                (int) Math.round(255 + (rgb[0] - 255) * ratio),
                (int) Math.round(255 + (rgb[1] - 255) * ratio),
                (int) Math.round(255 + (rgb[2] - 255) * ratio));
    }

    /** 与黑色按比例混合。 */
    public static String mixWithBlack(String hex, double ratio) {
        int[] rgb = hexToRgb(hex);
        return rgbToHex(
                (int) Math.round(rgb[0] * (1 - ratio)),
                (int) Math.round(rgb[1] * (1 - ratio)),
                (int) Math.round(rgb[2] * (1 - ratio)));
    }

    /** 相对亮度（WCAG），用于决定主色上应放深色还是浅色文字。 */
    public static double luminance(String hex) {
        int[] rgb = hexToRgb(hex);
        double[] c = new double[3];
        for (int i = 0; i < 3; i++) {
            double v = rgb[i] / 255.0;
            c[i] = v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
        }
        return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
    }

    public static String contrastText(String hex) {
        return luminance(hex) > 0.45 ? "#111111" : "#ffffff";
    }

    private static int clamp(int v) {
        return Math.max(0, Math.min(255, v));
    }
}

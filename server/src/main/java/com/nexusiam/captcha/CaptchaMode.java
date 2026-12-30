package com.nexusiam.captcha;

import java.util.Locale;

/**
 * 人机校验的挑战形态。
 *
 * <p>仅保留算式一种：登录门户为中英双语，字符验证码需额外配置「请输入图中字符」的多语言文案，
 * 而算式题面 {@code 7 + 3 = ?} 不含自然语言，两种界面语言下为同一张图。
 * 此外字符集本身存在歧义，{@code 0/O}、{@code 1/l/I} 在带干扰线的图上难以人工区分，
 * 会导致人工校验反复失败。</p>
 *
 * <p>新增形态时在此处添加常量，并在 {@link CaptchaService} 的出题分支上分派，
 * 模式字符串不得散落到调用方。</p>
 */
public final class CaptchaMode {

    /** 算式：个位数加减，结果非负。 */
    public static final String MODE_ARITHMETIC = "ARITHMETIC";

    private CaptchaMode() {
    }

    /** 配置值归一化：忽略大小写与首尾空白，缺省回落到算式。 */
    public static String normalize(String mode) {
        return mode == null || mode.isBlank() ? MODE_ARITHMETIC : mode.trim().toUpperCase(Locale.ROOT);
    }

    public static boolean isSupported(String mode) {
        return MODE_ARITHMETIC.equals(normalize(mode));
    }
}

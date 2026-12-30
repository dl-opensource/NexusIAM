package com.nexusiam.brand.impl.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

/**
 * 自建主题保存请求（先落草稿，发布后才进别人的主题选择器）。
 *
 * <p>字段刻意与 {@code BrandSaveRequest} 的配色子集同名：主题就是「一套可复用的品牌配色」，
 * 应用主题时前端把这几个键原样填进品牌表单，两边改名会立刻在应用环节静默丢字段。</p>
 *
 * <p><b>没有 customCss / customJs / themeTokens</b>。主题是数据不是代码：平台级主题一发就进
 * 所有租户的登录门户，带上这三个字段等于让一个管理员往别人的登录页注入脚本。
 * 租户自己的品牌配置里那三项是租户对自己页面负责，与跨租户分发的主题不是一回事。
 * {@code themePreset} 不破坏这条不变式：它是一个受目录白名单约束的枚举 code，
 * 完整 token 契约在前端代码里按 code 查表，作者无法往里塞任意取值。</p>
 */
@Data
@Schema(description = "自建主题保存请求")
public class ThemeSaveRequest {

    @NotBlank
    @Pattern(regexp = "[a-z0-9][a-z0-9-]{1,31}", message = "主题编码只能用小写字母、数字与连字符，长度 2-32")
    @Schema(description = "主题编码，同一范围内唯一，且不得与内置预设同名", example = "acme-night")
    private String code;

    @NotBlank
    @Size(max = 64)
    private String name;

    @Size(max = 255)
    private String description;

    @Schema(description = "PLATFORM=所有租户可见（仅平台管理员）；TENANT=仅本租户，默认")
    private String scope;

    @Schema(description = "以哪套内置预设为底：未填的配色/圆角/明暗都取该预设的值，组件观感也沿用它。"
            + "留空=出厂黑白基线", example = "v4")
    private String themePreset;

    private String primaryColor;
    private String secondaryColor;
    private String successColor;
    private String warningColor;
    private String errorColor;

    @Schema(description = "LIGHT/DARK/AUTO")
    private String colorScheme;

    private Integer borderRadius;

    @Size(max = 128)
    private String fontFamily;

    @Schema(description = "COLOR/GRADIENT/IMAGE")
    private String loginBackgroundType;

    @Size(max = 512)
    private String loginBackgroundValue;

    @Size(max = 512)
    private String changeNote;
}
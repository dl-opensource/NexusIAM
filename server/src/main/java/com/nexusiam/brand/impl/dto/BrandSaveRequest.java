package com.nexusiam.brand.impl.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.List;
import java.util.Map;

@Data
@Schema(description = "品牌配置保存请求（先落草稿，发布后生效）")
public class BrandSaveRequest {

    @Size(max = 128)
    private String platformName;
    @Size(max = 64)
    private String shortName;
    @Size(max = 255)
    private String slogan;
    @Size(max = 255)
    private String copyrightText;
    private Long logoLightAssetId;
    private Long logoDarkAssetId;
    private Long faviconAssetId;
    private Long emailLogoAssetId;
    @Schema(description = "主题色，HEX，如 #1677ff", example = "#111111")
    private String primaryColor;
    private String secondaryColor;
    private String successColor;
    private String warningColor;
    private String errorColor;
    @Schema(description = "LIGHT/DARK/AUTO")
    private String colorScheme;
    private Integer borderRadius;
    private String fontFamily;
    @Schema(description = "内置预设 code，取值来自 /brand/themes；null=出厂黑白基线", example = "antd")
    private String themePreset;
    private Map<String, Object> themeTokens;
    @Schema(description = "COLOR/GRADIENT/IMAGE/VIDEO")
    private String loginBackgroundType;
    private String loginBackgroundValue;
    private Long loginBackgroundAssetId;
    @Schema(description = "SIDE/TOP/MIX")
    private String consoleLayout;
    private List<Map<String, Object>> footerLinks;
    private String customCss;
    private String customJs;
    private String customHeadHtml;
    @Size(max = 512)
    private String changeNote;
}

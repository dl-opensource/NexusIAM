package com.nexusiam.brand.impl.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.List;
import java.util.Map;

@Data
@Schema(description = "登录/注册页配置保存请求（先落草稿，发布后生效）")
public class LoginPageSaveRequest {

    @Schema(description = "LOGIN/REGISTER/FORGOT/MFA/CONSENT", example = "LOGIN")
    private String pageType;
    @Schema(description = "CENTER_CARD/SPLIT_SCREEN/FULLSCREEN/MINIMAL")
    private String layout;
    private Integer splitRatio;
    private Long splitImageAssetId;
    private Integer showLogo;
    private Integer showSlogan;
    private Integer showBackground;
    private Integer showLanguageSwitch;
    private Integer showThemeSwitch;
    private Integer showFooter;
    private String titleText;
    private String subtitleText;
    private String submitButtonText;
    private String registerLinkText;
    private String forgotLinkText;
    private Integer enablePassword;
    private Integer enableSmsOtp;
    private Integer enableEmailOtp;
    private Integer enablePasskey;
    private Integer enableSocial;
    private Integer enableEnterpriseSso;
    private Integer enableMagicLink;
    private Integer enableCaptcha;
    private String defaultMethod;
    @Schema(description = "登录方式 Tab 顺序，如 PASSWORD,SMS_OTP,EMAIL_OTP")
    private String methodOrder;
    private List<Map<String, Object>> socialProviders;
    private List<Map<String, Object>> registerFields;
    private Integer allowSelfRegister;
    private Integer registerNeedVerify;
    @Schema(description = "核验通过后是否直接置 ACTIVE：0 = 停在待激活（默认），1 = 注册完立即可登录")
    private Integer registerAutoActivate;
    private Integer registerCaptcha;
    private Integer agreementRequired;
    @Size(max = 1024)
    private String agreementText;
    private List<Map<String, Object>> agreementLinks;
    private String customCss;
    private String customJs;
    private String customHtmlTop;
    private String customHtmlBottom;
    @Schema(description = "多语言文案覆盖：{locale: {key: value}}")
    private Map<String, Map<String, String>> i18nOverrides;
    private Integer mobileOptimized;
    @Size(max = 512)
    private String changeNote;
}

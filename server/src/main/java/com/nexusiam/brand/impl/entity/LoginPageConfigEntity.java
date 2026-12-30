package com.nexusiam.brand.impl.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("nxi_login_page_config")
public class LoginPageConfigEntity {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private String pageType;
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
    private String methodOrder;
    private String socialProviders;
    private String registerFields;
    private Integer allowSelfRegister;
    private Integer registerNeedVerify;
    /** 核验通过后是否直接置 ACTIVE：0 = 停在待激活等管理员放行，1 = 注册完立即可登录。 */
    private Integer registerAutoActivate;
    private Integer registerCaptcha;
    private Integer agreementRequired;
    private String agreementText;
    private String agreementLinks;
    private String customCss;
    private String customJs;
    private String customHtmlTop;
    private String customHtmlBottom;
    private String i18nOverrides;
    private Integer mobileOptimized;
    private String status;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
    private String updatedBy;
    @TableLogic
    private Integer deleted;
}

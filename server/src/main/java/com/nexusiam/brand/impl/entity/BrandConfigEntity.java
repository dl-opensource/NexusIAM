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
@TableName("nxi_brand_config")
public class BrandConfigEntity {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private String platformName;
    private String shortName;
    private String slogan;
    private String copyrightText;
    private Long logoLightAssetId;
    private Long logoDarkAssetId;
    private Long faviconAssetId;
    private Long emailLogoAssetId;
    private String primaryColor;
    private String secondaryColor;
    private String successColor;
    private String warningColor;
    private String errorColor;
    private String colorScheme;
    private Integer borderRadius;
    private String fontFamily;
    private String themePreset;
    private String themeTokens;
    private String loginBackgroundType;
    private String loginBackgroundValue;
    private Long loginBackgroundAssetId;
    private String consoleLayout;
    private String footerLinks;
    private String customCss;
    private String customJs;
    private String customHeadHtml;
    private String status;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
    private String updatedBy;
    @TableLogic
    private Integer deleted;
}

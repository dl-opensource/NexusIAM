package com.nexusiam.app.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

@Data
@Schema(description = "应用门户条目：当前登录人确实能登进去的应用，外加一点就走的入口地址")
public class AppPortalItemVO {

    private Long id;
    private String code;
    private String name;
    private String description;
    private String logo;
    private String category;
    private String protocol;
    private Integer sortNo;

    @Schema(description = "应用主页，管理员在应用配置里填的那个地址")
    private String homeUrl;

    @Schema(description = "IDP_INITIATED = 由 IAM 直接发起 SAML 断言；HOME_URL = 打开应用主页，由应用自己发起登录")
    private String launchKind;

    @Schema(description = "点击后打开的地址；为空表示这个应用既不支持 IdP 发起、也没填主页，门户只能展示不能跳转")
    private String launchUrl;
}
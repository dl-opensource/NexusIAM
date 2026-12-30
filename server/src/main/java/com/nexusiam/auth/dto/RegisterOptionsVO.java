package com.nexusiam.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Builder;
import lombok.Data;

import java.util.List;

@Data
@Builder
@Schema(description = "注册页渲染配置。匿名可读，不含任何租户敏感信息")
public class RegisterOptionsVO {

    @Schema(description = "是否开放自助注册")
    private boolean enabled;

    @Schema(description = "关闭原因（中文），enabled=true 时为 null")
    private String disabledReason;

    @Schema(description = "表单字段定义，username / password 恒定存在且必填")
    private List<RegisterFieldVO> fields;

    @Schema(description = "注册后是否需要验证码核验")
    private boolean needVerify;

    @Schema(description = "可用核验通道，EMAIL / MOBILE 的子集")
    private List<String> verifyChannels;

    @Schema(description = "是否需要图形验证码")
    private boolean captcha;

    @Schema(description = "是否必须勾选协议")
    private boolean agreementRequired;

    @Schema(description = "协议勾选文案")
    private String agreementText;

    @Schema(description = "协议链接")
    private List<AgreementLink> agreementLinks;

    @Schema(description = "页面标题")
    private String titleText;

    @Schema(description = "提交按钮文案")
    private String submitButtonText;

    @Schema(description = "返回登录链接文案")
    private String loginLinkText;

    /** 关闭状态下只回必要字段，避免前端拿到半套渲染配置。 */
    public static RegisterOptionsVO disabled(String reason) {
        return RegisterOptionsVO.builder()
                .enabled(false)
                .disabledReason(reason)
                .fields(List.of())
                .verifyChannels(List.of())
                .agreementLinks(List.of())
                .build();
    }

    @Data
    @Builder
    @Schema(description = "协议链接")
    public static class AgreementLink {

        @Schema(description = "链接文案")
        private String text;

        @Schema(description = "链接地址")
        private String url;

        @Schema(description = "打开方式。留空 = 门户在无脚本沙箱弹窗内渲染（默认）；"
                + "_blank = 新标签页打开，适用于对方站点禁止被内嵌、或指向 PDF 的情况")
        private String target;
    }
}

package com.nexusiam.sso.federation.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * 登录页展示用的上游身份源按钮信息。
 *
 * <p>匿名可访问，因此这里<b>只能</b>有渲染按钮所需的展示字段——
 * config 里的任何内容（含掩码后的凭据）都不得出现在这个 VO 上。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Schema(description = "登录页可用的上游登录方式")
public class PublicProviderVO {

    @Schema(description = "上游编码，用于拼 authorizeUrl", example = "corp-wecom")
    private String code;

    private String name;
    private String type;
    private String logo;
    private String icon;
    private String buttonText;
    private String buttonColor;
    private Integer sortNo;

    @Schema(description = "发起联邦登录的地址（站内相对路径）", example = "/sso/upstream/corp-wecom/authorize")
    private String authorizeUrl;
}

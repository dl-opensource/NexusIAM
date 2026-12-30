package com.nexusiam.sso.federation.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * provider-catalog 里的单个 config 字段契约。
 *
 * <p>前端据此动态渲染表单，因此 {@code name} 必须与适配器实际读取的键严格一致。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Schema(description = "上游身份源配置字段契约")
public class ProviderFieldSpec {

    @Schema(description = "config 里的键名", example = "clientSecret")
    private String name;

    @Schema(description = "中文标签", example = "客户端密钥")
    private String label;

    @Schema(description = "输入控件类型：text/password/textarea/select/switch/number", example = "password")
    private String widget;

    @Schema(description = "是否必填")
    private boolean required;

    @Schema(description = "是否凭据字段：为 true 时落库加密、出参掩码")
    private boolean secret;

    @Schema(description = "占位示例", example = "GOCSPX-xxxxxxxx")
    private String placeholder;

    @Schema(description = "填写说明")
    private String help;

    @Schema(description = "默认值（非凭据字段）")
    private String defaultValue;

    @Schema(description = "widget=select 时的候选项")
    private List<String> options;
}

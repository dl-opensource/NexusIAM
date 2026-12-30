package com.nexusiam.sso.federation.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * 一种上游提供方类型的完整配置契约。
 *
 * <p>{@code available=false} 表示该类型在本版本中没有真实实现，保存时会被直接拒绝——
 * 暴露给前端，避免以运行期异常的形式出现在登录流程里。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Schema(description = "上游身份提供方类型契约")
public class ProviderCatalogVO {

    @Schema(description = "类型标识，写入 nxi_upstream_idp.type", example = "GITHUB")
    private String type;

    @Schema(description = "中文名", example = "GitHub")
    private String label;

    @Schema(description = "适用场景说明")
    private String description;

    @Schema(description = "分组：STANDARD/ENTERPRISE/SOCIAL", example = "SOCIAL")
    private String group;

    @Schema(description = "是否有真实实现")
    private boolean available;

    @Schema(description = "available=false 时的原因")
    private String unavailableReason;

    @Schema(description = "config 字段契约，顺序即建议的表单顺序")
    private List<ProviderFieldSpec> fields;

    @Schema(description = "默认 scope")
    private String defaultScope;

    @Schema(description = "是否支持 PKCE")
    private boolean supportsPkce;

    @Schema(description = "授权端点样例，仅供管理员核对配置")
    private String authorizeEndpointSample;

    @Schema(description = "回调地址模板；管理员需要把它登记到上游应用", example = "https://iam.example.com/sso/upstream/{code}/callback")
    private String redirectUriTemplate;

    @Schema(description = "登录页按钮默认文案")
    private String defaultButtonText;
}

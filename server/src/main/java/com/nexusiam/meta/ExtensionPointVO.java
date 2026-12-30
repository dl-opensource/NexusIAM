package com.nexusiam.meta;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * 一个可插拔扩展点，以及本进程当前注册在其上的实现。
 *
 * <p>扩展点即本平台的插件位：身份源、上游登录、MFA 推送、短信、邮件、对象存储各为一个扩展点，
 * 其上注册哪种实现由 Spring 容器中的 Bean 决定。本页只<b>如实展示</b>该注册结果，
 * 不提供上传 jar / 在线编辑代码等运行期装载，此类入口等同于向管理员开放任意代码执行。</p>
 *
 * <p>{@code available=false} 有两种成因，均写入 {@code unavailableReason}：一是本版本没有实现
 * （如上游 LDAP，见 {@code ProviderRegistry.UNSUPPORTED}），二是有实现但当前配置不足以启用
 * （如 S3 适配器等待 endpoint / bucket / 密钥）。两者对应的管理员后续动作不同，
 * 因此原因必须明确区分，不能只给出禁用标签。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Schema(description = "可插拔扩展点及其已注册实现")
public class ExtensionPointVO {

    @Schema(description = "扩展点标识", example = "IDENTITY_SOURCE")
    private String code;

    @Schema(description = "中文名", example = "身份源连接器")
    private String name;

    @Schema(description = "这个位接的是什么、接上之后影响哪条链路")
    private String description;

    @Schema(description = "怎么往这个位上加一种实现；扩展一律要发版，不是运行时上传")
    private String howToExtend;

    @Schema(description = "控制台里配置这个位的入口路由", example = "/sync/identity-sources")
    private String configRoute;

    @Schema(description = "打开该入口需要的权限码；控制台据此决定链接可不可点", example = "idsource:read")
    private String configPermission;

    @Schema(description = "挂在这个位上的实现，顺序即展示顺序")
    private List<Item> items;

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    @Schema(description = "扩展点上的一种实现")
    public static class Item {

        @Schema(description = "类型标识，与落库取值一致", example = "DINGTALK")
        private String type;

        @Schema(description = "中文名", example = "钉钉通讯录")
        private String label;

        @Schema(description = "本部署里现在能不能用")
        private boolean available;

        @Schema(description = "不可用的原因，区分「没有实现」与「有实现但没配好」")
        private String unavailableReason;

        @Schema(description = "能力标签，中文短句；由服务端按能力位折算，前端不再抄一份判定规则")
        private List<String> capabilities;
    }
}
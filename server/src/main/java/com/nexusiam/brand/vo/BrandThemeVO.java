package com.nexusiam.brand.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 主题库里的一条自建主题。
 *
 * <p>已发布版与草稿版<b>分开返回</b>，不合并成一份「当前主题」：一个主题可以同时有已发布 v3
 * 与草稿 v4，合成一份就必须挑一个，而挑哪个都会说谎——挑 v3 则点「编辑」加载不到运营正在改的
 * v4，挑 v4 则选择器里画出的配色是所有租户根本没拿到的那份。</p>
 */
@Data
@Schema(description = "自建主题：已发布版与草稿版并列，外加发布元信息")
public class BrandThemeVO {

    private String code;

    @Schema(description = "PLATFORM=平台级，所有租户可见；TENANT=仅归属租户可见")
    private String scope;

    @Schema(description = "归属租户；平台级为 0")
    private Long tenantId;

    @Schema(description = "所有租户实际拿到的那一版；从未发布过则为 null")
    private Spec published;

    @Schema(description = "尚未发布的最新草稿；没有草稿则为 null")
    private Spec draft;

    private Integer publishedVersion;

    private Integer draftVersion;

    private LocalDateTime publishedAt;

    private String publishedBy;

    @Schema(description = "当前登录者能否改这条主题：平台级只有平台管理员能改，租户级要同租户")
    private boolean editable;

    @Data
    @Schema(description = "一版主题的取值。字段名与 BrandThemeCatalogVO.Preset 对齐，可直接喂给主题选择器")
    public static class Spec {

        private String code;

        private String name;

        private String description;

        @Schema(description = "以哪套内置预设为底；null=出厂黑白基线。完整 token 契约按此 code 在前端查表")
        private String themePreset;

        private String primaryColor;

        private String secondaryColor;

        private String successColor;

        private String warningColor;

        private String errorColor;

        private String colorScheme;

        private Integer borderRadius;

        private String fontFamily;

        private String loginBackgroundType;

        private String loginBackgroundValue;

        @Schema(description = "选了这套主题之后必须知道的后果，由服务端按取值算出来")
        private List<String> notes;
    }
}
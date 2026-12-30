package com.nexusiam.brand.vo;

import com.nexusiam.brand.catalog.BrandThemeCatalog;
import com.nexusiam.brand.catalog.BrandThemeCatalog.Swatch;
import com.nexusiam.brand.catalog.BrandThemeCatalog.ThemePreset;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Data
@Schema(description = "预设主题目录：内置预设的品牌标量 + 主色快捷色板")
public class BrandThemeCatalogVO {

    @Schema(description = "预设按 category 归节，顺序沿用目录本身；字段名与品牌保存请求体一一对应，可直接预填表单")
    private List<PresetGroup> presets;

    @Schema(description = "主色快捷色板，取值与 antd 官网主题编辑器的预设色一致")
    private List<ColorSwatch> swatches;

    @Schema(description = "圆角上限，界面与后端钳制共用这一个值", example = "20")
    private Integer radiusMax;

    @Data
    @Schema(description = "一组同类预设")
    public static class PresetGroup {

        @Schema(description = "分类", example = "经典配色")
        private String category;

        private List<Preset> items;
    }

    @Data
    @Schema(description = "一套预设主题。完整 antd token 契约按同一个 code 在前端 theme/presets.ts 查表，这里只下发品牌标量")
    public static class Preset {

        @Schema(description = "预设编码，也是 nxi_brand_config.theme_preset 存的值", example = "lark")
        private String code;

        private String name;

        private String description;

        private String primaryColor;

        private String secondaryColor;

        private String successColor;

        private String warningColor;

        private String errorColor;

        @Schema(description = "配色方案", example = "LIGHT")
        private String colorScheme;

        private Integer borderRadius;

        @Schema(description = "登录背景类型", example = "COLOR")
        private String loginBackgroundType;

        @Schema(description = "登录背景值；null 表示不画背景，渲染层回落纯色")
        private String loginBackgroundValue;

        @Schema(description = "选了这套预设之后必须知道的后果")
        private List<String> notes;
    }

    @Data
    @Schema(description = "色板的一格")
    public static class ColorSwatch {

        private String color;

        private String name;
    }

    /** 分组在服务端做一次，控制台不必再维护一份分类逻辑；理由同 {@code AppTemplateCatalogVO}。 */
    public static BrandThemeCatalogVO of(List<ThemePreset> presets, List<Swatch> swatches) {
        BrandThemeCatalogVO vo = new BrandThemeCatalogVO();
        Map<String, List<Preset>> grouped = new LinkedHashMap<>();
        for (ThemePreset source : presets) {
            grouped.computeIfAbsent(source.category(), key -> new ArrayList<>()).add(preset(source));
        }
        List<PresetGroup> groups = new ArrayList<>(grouped.size());
        grouped.forEach((category, items) -> {
            PresetGroup group = new PresetGroup();
            group.setCategory(category);
            group.setItems(items);
            groups.add(group);
        });
        vo.setPresets(groups);
        vo.setSwatches(swatches.stream().map(BrandThemeCatalogVO::swatch).toList());
        vo.setRadiusMax(BrandThemeCatalog.MAX_BORDER_RADIUS);
        return vo;
    }

    private static Preset preset(ThemePreset source) {
        Preset target = new Preset();
        target.setCode(source.code());
        target.setName(source.name());
        target.setDescription(source.description());
        target.setPrimaryColor(source.primaryColor());
        target.setSecondaryColor(source.secondaryColor());
        target.setSuccessColor(source.successColor());
        target.setWarningColor(source.warningColor());
        target.setErrorColor(source.errorColor());
        target.setColorScheme(source.colorScheme());
        target.setBorderRadius(source.borderRadius());
        target.setLoginBackgroundType(source.loginBackgroundType());
        target.setLoginBackgroundValue(source.loginBackgroundValue());
        target.setNotes(source.notes());
        return target;
    }

    private static ColorSwatch swatch(Swatch source) {
        ColorSwatch target = new ColorSwatch();
        target.setColor(source.color());
        target.setName(source.name());
        return target;
    }
}
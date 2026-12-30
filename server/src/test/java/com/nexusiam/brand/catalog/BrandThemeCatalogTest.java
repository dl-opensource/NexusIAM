package com.nexusiam.brand.catalog;

import com.nexusiam.brand.catalog.BrandThemeCatalog.Swatch;
import com.nexusiam.brand.catalog.BrandThemeCatalog.ThemePreset;
import com.nexusiam.brand.impl.BrandService;
import com.nexusiam.brand.impl.css.ColorUtils;
import com.nexusiam.brand.vo.BrandThemeCatalogVO;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 预设主题目录的取值契约。静态常量、无实例状态，不碰 Spring。
 *
 * <p>守两件事：写进库的每个值都合法（否则发布后一片无背景），以及后端标量与控制台
 * {@code theme/presets.ts} 同一 code 的 token 逐项一致。{@link #presetsMatchFrontendTokenContract}
 * 的期望值是那份契约的解析结果，任一侧被「顺手调一下颜色」都会红。</p>
 */
class BrandThemeCatalogTest {

    @Test
    @DisplayName("预设编码唯一，且能按编码取回")
    void codesAreUniqueAndResolvable() {
        Set<String> codes = new HashSet<>();
        for (ThemePreset preset : BrandThemeCatalog.presets()) {
            assertTrue(codes.add(preset.code()), "重复的预设编码 " + preset.code());
            assertEquals(preset, BrandThemeCatalog.presetOf(preset.code()));
        }
        assertNull(BrandThemeCatalog.presetOf("no-such-preset"));
        assertNull(BrandThemeCatalog.presetOf(null));
    }

    @Test
    @DisplayName("五个颜色字段都过 ColorUtils 白名单——写入层用的就是这一条")
    void everyColorPassesTheWriteSideValidator() {
        for (ThemePreset preset : BrandThemeCatalog.presets()) {
            List<String> colors = List.of(preset.primaryColor(), preset.secondaryColor(),
                    preset.successColor(), preset.warningColor(), preset.errorColor());
            for (String color : colors) {
                assertTrue(ColorUtils.isValid(color), preset.code() + " 含非法颜色 " + color);
            }
        }
    }

    @Test
    @DisplayName("配色方案与背景类型都在后端白名单里")
    void schemeAndBackgroundTypeAreLegal() {
        Set<String> schemes = Set.of("LIGHT", "DARK", "AUTO");
        for (ThemePreset preset : BrandThemeCatalog.presets()) {
            assertTrue(schemes.contains(preset.colorScheme()), preset.code() + " 的配色方案非法");
            assertTrue(BrandService.BACKGROUND_TYPES.contains(preset.loginBackgroundType()),
                    preset.code() + " 的背景类型非法");
        }
    }

    @Test
    @DisplayName("圆角落在 0..上限内，且上限容得下 cartoon 的 18")
    void radiusStaysWithinTheClamp() {
        // 上限掉回 16 会让 cartoon 的 18 被前端 clampRadius 削平
        assertTrue(BrandThemeCatalog.MAX_BORDER_RADIUS >= 18);
        for (ThemePreset preset : BrandThemeCatalog.presets()) {
            assertTrue(preset.borderRadius() >= 0 && preset.borderRadius() <= BrandThemeCatalog.MAX_BORDER_RADIUS,
                    preset.code() + " 的圆角越界 " + preset.borderRadius());
        }
    }

    @Test
    @DisplayName("背景值不超列宽，GRADIENT 必须是合法的渐变函数")
    void backgroundValueFitsTheColumn() {
        for (ThemePreset preset : BrandThemeCatalog.presets()) {
            String value = preset.loginBackgroundValue();
            if (value == null) {
                continue;
            }
            // login_background_value VARCHAR(512)：超长会在发布时被 MySQL 截断，渲染出一片废背景
            assertTrue(value.length() <= 512, preset.code() + " 的背景值超出列宽");
            if ("GRADIENT".equals(preset.loginBackgroundType())) {
                assertTrue(value.startsWith("linear-gradient(") || value.startsWith("radial-gradient("),
                        preset.code() + " 声明为渐变却不是渐变函数");
            }
        }
    }

    /**
     * 出厂观感须逐字段等于 {@code BrandService#defaults} 与 07_brand_template.sql 的列默认值。
     * 那两处为私有方法与 SQL，无法直接断言，故在此固定同一组取值。
     * 修改出厂默认须同步三处，否则应用默认预设会改变存量租户的观感。
     */
    @Test
    @DisplayName("默认预设逐字段等于平台出厂配置")
    void monoReproducesTheFactoryLook() {
        ThemePreset mono = BrandThemeCatalog.MONO;
        assertEquals("#111111", mono.primaryColor());
        assertEquals("#666666", mono.secondaryColor());
        assertEquals("#237804", mono.successColor());
        assertEquals("#ad6800", mono.warningColor());
        assertEquals("#a8071a", mono.errorColor());
        assertEquals("LIGHT", mono.colorScheme());
        assertEquals(2, mono.borderRadius());
        assertEquals("COLOR", mono.loginBackgroundType());
        assertNull(mono.loginBackgroundValue(), "默认预设不能画背景，否则出厂观感就变了");
        assertEquals(mono, BrandThemeCatalog.presets().get(0), "默认预设必须排在第一位");
    }

    @Test
    @DisplayName("十五套预设的主色、圆角与明暗逐项等于前端 token 契约")
    void presetsMatchFrontendTokenContract() {
        assertPreset("mono", "#111111", 2, "LIGHT");
        assertPreset("antd", "#1677ff", 6, "LIGHT");
        assertPreset("dark", "#1668dc", 6, "DARK");
        assertPreset("v4", "#1890ff", 2, "LIGHT");
        assertPreset("serene", "#312721", 4, "LIGHT");
        assertPreset("lark", "#00b96b", 4, "LIGHT");
        assertPreset("blossom", "#ed4192", 16, "LIGHT");
        assertPreset("shadcn", "#262626", 10, "LIGHT");
        assertPreset("lobe", "#222222", 8, "LIGHT");
        assertPreset("mui", "#1976d2", 4, "LIGHT");
        assertPreset("bootstrap", "#1677ff", 4, "LIGHT");
        assertPreset("glass", "#1677ff", 12, "LIGHT");
        assertPreset("cartoon", "#225555", 18, "LIGHT");
        assertPreset("illustration", "#52c41a", 12, "LIGHT");
        assertPreset("geek", "#33dc14", 0, "DARK");
        assertEquals(15, BrandThemeCatalog.presets().size());
    }

    /**
     * 三处易被误取为主色的强调色，取值错误会导致后端标量与前端 token 不一致：
     * geek 的 {@code #39ff14} 为种子色，暗色算法将 {@code colorPrimary} 派生为 {@code #33dc14}
     * （与 dark 的 #1677ff → #1668dc 同一口径）；lobe 的 {@code #0072f5} 为
     * {@code colorInfo/colorLink}，主色为近黑；bootstrap 的 {@code #337ab7} 仅用于 Progress。
     */
    @Test
    @DisplayName("三处强调色未被取为主色")
    void accentColorsAreNotMistakenForPrimary() {
        assertEquals("#33dc14", BrandThemeCatalog.presetOf("geek").primaryColor());
        assertEquals("#222222", BrandThemeCatalog.presetOf("lobe").primaryColor());
        assertEquals("#1677ff", BrandThemeCatalog.presetOf("bootstrap").primaryColor());
    }

    @Test
    @DisplayName("只有 dark 与 geek 锁暗色，其余都是亮色")
    void onlyTwoPresetsForceDark() {
        List<String> dark = BrandThemeCatalog.presets().stream()
                .filter(preset -> "DARK".equals(preset.colorScheme()))
                .map(ThemePreset::code)
                .toList();
        assertEquals(List.of("dark", "geek"), dark);
    }

    @Test
    @DisplayName("色板八格与 antd 官网主题编辑器的预设色同色同序")
    void swatchesMatchTheOfficialPalette() {
        List<String> expected = List.of("#1677FF", "#5734d3", "#9E339F", "#ED4192",
                "#E0282E", "#F4801A", "#F2BD27", "#00B96B");
        List<Swatch> swatches = BrandThemeCatalog.swatches();
        assertEquals(expected.size(), swatches.size());
        for (int i = 0; i < expected.size(); i++) {
            assertEquals(expected.get(i), swatches.get(i).color());
            assertTrue(ColorUtils.isValid(swatches.get(i).color()));
            assertFalse(swatches.get(i).name().isBlank());
        }
    }

    @Test
    @DisplayName("每套预设都带说明与后果提示")
    void everyPresetIsDocumented() {
        for (ThemePreset preset : BrandThemeCatalog.presets()) {
            assertFalse(preset.name().isBlank(), preset.code());
            assertFalse(preset.description().isBlank(), preset.code());
            assertFalse(preset.category().isBlank(), preset.code());
            assertFalse(preset.notes().isEmpty(), preset.code() + " 缺少后果提示");
        }
    }

    @Test
    @DisplayName("VO 分组沿用目录顺序，并下发圆角上限")
    void voGroupsPreserveCatalogOrder() {
        BrandThemeCatalogVO vo = BrandThemeCatalogVO.of(BrandThemeCatalog.presets(), BrandThemeCatalog.swatches());
        assertEquals(BrandThemeCatalog.MAX_BORDER_RADIUS, vo.getRadiusMax().intValue());
        assertEquals(BrandThemeCatalog.swatches().size(), vo.getSwatches().size());

        List<String> categories = vo.getPresets().stream().map(BrandThemeCatalogVO.PresetGroup::getCategory).toList();
        assertEquals(List.of("平台基线", "经典配色", "质感层次", "风格化"), categories);

        int total = vo.getPresets().stream().mapToInt(group -> group.getItems().size()).sum();
        assertEquals(BrandThemeCatalog.presets().size(), total);

        BrandThemeCatalogVO.Preset lark = vo.getPresets().get(1).getItems().stream()
                .filter(item -> "lark".equals(item.getCode())).findFirst().orElse(null);
        assertNotNull(lark);
        assertEquals("#00b96b", lark.getPrimaryColor());
        assertEquals(4, lark.getBorderRadius().intValue());
        assertEquals("COLOR", lark.getLoginBackgroundType());
        assertEquals("#f7fbf8", lark.getLoginBackgroundValue());
    }

    private static void assertPreset(String code, String primary, int radius, String scheme) {
        ThemePreset preset = BrandThemeCatalog.presetOf(code);
        assertNotNull(preset, "缺少预设 " + code);
        assertEquals(primary, preset.primaryColor(), code + " 主色与前端 token 契约不一致");
        assertEquals(radius, preset.borderRadius(), code + " 圆角与前端 token 契约不一致");
        assertEquals(scheme, preset.colorScheme(), code + " 配色方案与前端 token 契约不一致");
    }
}
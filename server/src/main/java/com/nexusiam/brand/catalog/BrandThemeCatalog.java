package com.nexusiam.brand.catalog;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 内置预设主题目录：切换整套品牌观感。静态常量，不落库、不建表。
 *
 * <p>这里只放<b>品牌标量</b>（主色、语义色、明暗、圆角、登录背景）与展示元数据。
 * 一套预设的完整 Design Token 契约在前端 {@code console/src/theme/presets.ts} 按同一个 code 查表，
 * 两侧取值必须逐项一致，由 {@code BrandThemeCatalogTest} 校验。</p>
 *
 * <p>标量取 token 的<b>解析结果</b>而非种子值：暗色算法会改写种子色
 * （geek 的 #39ff14 派生成 #33dc14，dark 的 #1677ff 派生成 #1668dc）。
 * 主色取 {@code colorPrimary}，语义色取 {@code colorSuccess/Warning/Error}，
 * 次级色取 {@code colorTextSecondary}（rgba 按白底合成 HEX），圆角取 {@code borderRadius}，
 * 登录背景取 {@code components.Layout.bodyBg}，缺省回落 {@code colorBgLayout}。
 * 用解析结果是为了与前端「租户是否自定义过主色」的比对同口径。</p>
 *
 * <p><b>库里只存 code。</b>{@code nxi_brand_config.theme_preset} 是枚举标量，完整 token 永不落库，
 * 发布主题快照因此不含 themeTokens / customCss / customJs，管理员发布的主题无法成为 CSS/JS 注入通道。</p>
 *
 * <p><b>第一套必须等于出厂观感。</b>{@link #MONO} 各字段与 {@code BrandService} 的租户品牌默认值
 * 完全一致，登录背景留空。新增预设时不得修改该套取值。</p>
 */
public final class BrandThemeCatalog {

    private BrandThemeCatalog() {
    }

    /**
     * 圆角上限。cartoon 预设用到 18，钳到 16 会削平它。
     *
     * <p>前端 {@code theme/tokens.ts#MAX_BORDER_RADIUS} 与品牌页 InputNumber 上限必须同为 20。</p>
     */
    public static final int MAX_BORDER_RADIUS = 20;

    /** 平台出厂主色，与 07_brand_template.sql 的列默认值一致。 */
    public static final String PLATFORM_PRIMARY = "#111111";

    /**
     * 一套预设的品牌标量。字段名与 {@code BrandSaveRequest} 一一对应，控制台拿到就能直接预填表单。
     *
     * @param loginBackgroundValue 登录背景值；{@code null} 表示不画背景（渲染层回落纯色），
     *                             与 {@code BrandService#effectiveLoginBackground} 对空值的处理一致
     * @param notes                选了这套预设之后必须知道的后果，界面原样展示
     */
    public record ThemePreset(String code,
                              String name,
                              String category,
                              String description,
                              String primaryColor,
                              String secondaryColor,
                              String successColor,
                              String warningColor,
                              String errorColor,
                              String colorScheme,
                              int borderRadius,
                              String loginBackgroundType,
                              String loginBackgroundValue,
                              List<String> notes) {
    }

    /** 主色快捷色板的一格。 */
    public record Swatch(String color, String name) {
    }

    private static final String BASELINE = "平台基线";
    private static final String CLASSIC = "经典配色";
    private static final String LAYERED = "质感层次";
    private static final String STYLIZED = "风格化";

    /** 平台基线：各字段与 BrandService 初始化租户品牌时写入的值一致。 */
    public static final ThemePreset MONO = new ThemePreset(
            "mono", "简约黑白", BASELINE,
            "平台默认观感：中性灰阶、零圆角、无投影。应用后全部品牌标量恢复为出厂值。",
            PLATFORM_PRIMARY, "#666666", "#237804", "#ad6800", "#a8071a",
            "LIGHT", 2, "COLOR", null,
            List.of("与平台出厂配置逐字段一致，应用后不改变现有观感",
                    "近黑主色在暗色基调下自动替换为浅前景色，以满足对比度要求"));

    private static final List<ThemePreset> PRESETS = List.of(
            MONO,
            new ThemePreset(
                    "antd", "拂晓蓝", CLASSIC,
                    "主色 #1677FF，圆角 6px，标准投影层级。适用于通用管理控制台。",
                    "#1677ff", "#595959", "#52c41a", "#faad14", "#ff4d4f",
                    "LIGHT", 6, "COLOR", "#f5f5f5",
                    List.of("语义色与主色同源，不作额外偏移")),
            new ThemePreset(
                    "dark", "暗色", CLASSIC,
                    "近黑背景与分层浮升表面，适用于长时间值守场景。",
                    "#1668dc", "#adadad", "#49aa19", "#d89614", "#dc4446",
                    "DARK", 6, "COLOR", "#000000",
                    List.of("暗色取值由暗色算法推导，非亮色配色反相",
                            "配色方案锁定 DARK；切换为 LIGHT 将使浮层层级失效")),
            new ThemePreset(
                    "v4", "晴空蓝", CLASSIC,
                    "主色 #1890FF，背景 #f0f2f5，深色顶栏，零圆角控件。",
                    "#1890ff", "#8c8c8c", "#52c41a", "#faad14", "#ff4d4f",
                    "LIGHT", 2, "COLOR", "#f0f2f5",
                    List.of("算法差值已烘焙为显式 token，无额外运行时依赖",
                            "顶栏为深蓝底白字，与其余预设的浅色顶栏不同")),
            new ThemePreset(
                    "serene", "暖棕", CLASSIC,
                    "暖色系：背景 #f8f6f2，主色 #312721，行高 1.6。",
                    "#312721", "#766a60", "#49795d", "#cc9433", "#be4237",
                    "LIGHT", 4, "COLOR", "#f8f6f2",
                    List.of("预设指定的字族未内置，回落至系统无衬线字族",
                            "主色在白底上对比度充足，正文与下划线跟随品牌色")),
            new ThemePreset(
                    "lark", "翠绿", CLASSIC,
                    "主色 #00B96B，圆角 4px，背景 #f7fbf8。",
                    "#00b96b", "#595959", "#52c41a", "#faad14", "#ff4d4f",
                    "LIGHT", 4, "COLOR", "#f7fbf8",
                    List.of("登录背景为低饱和绿白纯色，表单卡片保持纯白")),
            new ThemePreset(
                    "blossom", "品红", CLASSIC,
                    "主色 #ED4192，圆角 16px，背景 #fff4fa。适用于面向终端用户的门户。",
                    "#ed4192", "#595959", "#52c41a", "#faad14", "#ff4d4f",
                    "LIGHT", 16, "COLOR", "#fff4fa",
                    List.of("全局 token 仅含主色与圆角，粉色系主要由 Layout 与 Menu 的组件级 token 承载",
                            "大圆角仅作用于控件与卡片，表格表头保持零圆角")),
            new ThemePreset(
                    "shadcn", "中性描边", LAYERED,
                    "主色 #262626，圆角 10px，高饱和语义色，双层柔和投影。",
                    "#262626", "#525252", "#22c55e", "#f97316", "#ef4444",
                    "LIGHT", 10, "COLOR", "#fafafa",
                    List.of("橙色语义色在白底上对比度低于 3:1，页签文字与下划线回落为近黑，"
                                    + "按钮与选中底色保持橙色。此为对比度校正规则，非配色错误")),
            new ThemePreset(
                    "lobe", "递进投影", LAYERED,
                    "五级递进投影，背景 #f8f8f8，链接强调色 #0072f5。",
                    "#222222", "#666666", "#379d4a", "#ee9e0b", "#ec5e41",
                    "LIGHT", 8, "COLOR", "#f8f8f8",
                    List.of("主色为近黑 #222222，#0072f5 仅用于信息与链接强调",
                            "预设指定的字族未内置，回落至系统无衬线字族")),
            new ThemePreset(
                    "mui", "海拔规格", LAYERED,
                    "主色 #1976d2，三级海拔投影，标准缓动曲线，间距与字号成规格。",
                    "#1976d2", "#666666", "#2e7d32", "#ed6c02", "#d32f2f",
                    "LIGHT", 4, "COLOR", "#ffffff",
                    List.of("预设指定的字族未内置，回落至系统无衬线字族",
                            "该预设 token 数量最多（623 键），间距、字号与动效曲线均按规格定义")),
            new ThemePreset(
                    "bootstrap", "紧凑描边", LAYERED,
                    "圆角 4px，进度色 #337ab7，背景 #f8f9fa，紧凑比例与明确描边。",
                    "#1677ff", "#595959", "#52c41a", "#faad14", "#ff4d4f",
                    "LIGHT", 4, "COLOR", "#f8f9fa",
                    List.of("全局 token 仅调整圆角与信息色，观感主要由 Button / Table / Card 的组件级 token 承载",
                            "进度条使用 #337ab7，与主色不同源")),
            new ThemePreset(
                    "glass", "毛玻璃", STYLIZED,
                    "半透明面板、12px 背景模糊、内高光描边，圆角 12px。需彩色底图方可呈现。",
                    "#1677ff", "#595959", "#52c41a", "#faad14", "#ff4d4f",
                    "LIGHT", 12, "COLOR", "#ffffff",
                    List.of("控制台底层铺设渐变背景；纯白背景下无法呈现模糊效果",
                            "半透明面板降低文字对比度，平台按合成后的实际底色执行对比度校正")),
            new ThemePreset(
                    "cartoon", "粗描边", STYLIZED,
                    "背景 #FAFAEE，描边色 #225555，描边宽度 2px，圆角 18px。",
                    "#225555", "#565655", "#52c41a", "#faad14", "#da8787",
                    "LIGHT", 18, "COLOR", "#fafaee",
                    List.of("圆角 18px 需平台圆角上限为 20px 才不被截断",
                            "描边宽度 2px，表格与卡片分隔线较其余预设更明显")),
            new ThemePreset(
                    "illustration", "硬阴影", STYLIZED,
                    "描边宽度 3px，硬阴影偏移，背景 #FFF9F0，基础字号 15px。",
                    "#52c41a", "#595959", "#51cf66", "#ffd93d", "#fa5252",
                    "LIGHT", 12, "COLOR", "#fff9f0",
                    List.of("投影为无模糊硬偏移（4px 4px 0），非柔和扩散投影",
                            "黄色警告色在白底上对比度不足，文字与下划线回落为近黑，底色保持黄色")),
            new ThemePreset(
                    "geek", "霓虹暗色", STYLIZED,
                    "背景 #030603，强调色 #39ff14，零圆角，描边 2px 并附内外发光。",
                    "#33dc14", "#adadad", "#49aa19", "#d89614", "#dc4446",
                    "DARK", 0, "COLOR", "#030603",
                    List.of("配色方案锁定 DARK；强调色在白底上对比度不足，切换为 LIGHT 将使该预设失效",
                            "#39ff14 为种子色，顶栏文字与侧栏选中态直接使用；主色 #33dc14 为暗色算法"
                                    + "自该种子派生的档位，与暗色预设同一口径",
                            "零圆角，且不使用柔和投影")));

    private static final Map<String, ThemePreset> BY_CODE = new LinkedHashMap<>();

    static {
        PRESETS.forEach(preset -> BY_CODE.put(preset.code(), preset));
    }

    /** 主色快捷色板，八格取自 antd 官网主题编辑器的预设色，顺序一致。 */
    private static final List<Swatch> SWATCHES = List.of(
            new Swatch("#1677FF", "拂晓蓝"),
            new Swatch("#5734d3", "酱紫"),
            new Swatch("#9E339F", "金紫"),
            new Swatch("#ED4192", "法式洋红"),
            new Swatch("#E0282E", "薄暮红"),
            new Swatch("#F4801A", "日暮橙"),
            new Swatch("#F2BD27", "金盏花"),
            new Swatch("#00B96B", "极光绿"));

    public static List<ThemePreset> presets() {
        return PRESETS;
    }

    public static ThemePreset presetOf(String code) {
        return code == null ? null : BY_CODE.get(code);
    }

    public static List<Swatch> swatches() {
        return SWATCHES;
    }
}
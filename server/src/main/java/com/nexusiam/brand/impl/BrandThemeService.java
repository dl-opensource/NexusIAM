package com.nexusiam.brand.impl;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.brand.catalog.BrandThemeCatalog;
import com.nexusiam.brand.impl.css.ColorUtils;
import com.nexusiam.brand.impl.dto.ThemeSaveRequest;
import com.nexusiam.brand.impl.entity.ConfigVersionEntity;
import com.nexusiam.brand.impl.mapper.ConfigVersionMapper;
import com.nexusiam.brand.vo.BrandThemeVO;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 自建主题：管理员创建一套配色，保存草稿并发布，此后所有具备品牌修改权限的用户均可直接应用。
 *
 * <p><b>不新建表</b>。主题直接复用 {@link BrandVersionService} 的版本机制：
 * {@code configType=THEME}、{@code configKey=主题编码}，于是「一个主题一个版本序列」天然成立，
 * 草稿 / 发布 / 归档 / 回滚 / 版本历史 / diff 全部沿用既有实现。主题与品牌配置的差别只在
 * key 的基数（品牌一租户一份，主题一租户多份），版本语义完全一致，另起一套只会得到第二份
 * 需要同步维护的状态机。</p>
 *
 * <p><b>两个可见范围</b>：{@code tenantId=0} 是平台级，所有租户的主题选择器里都会出现；
 * 其余是租户私有。范围由 {@link #resolveScope} 一处判定，写入与读取共用它，
 * 因此租户管理员即使显式传 {@code scope=PLATFORM} 也只会拿到 403，碰不到平台级那批行。</p>
 *
 * <p><b>主题是数据，不是代码</b>：快照里只有配色、明暗、圆角、字体、登录背景，以及一个受目录
 * 白名单约束的 {@code themePreset} 枚举 code，没有 customCss / customJs / themeTokens。
 * 平台级主题一发就进所有租户的登录门户，允许带脚本等于把「一个管理员能改自己的登录页」
 * 放大成「一个管理员能改所有人的登录页」。code 只是查表键，完整 token 契约在前端代码里，
 * 作者塞不进任意取值。</p>
 */
@Service
@RequiredArgsConstructor
public class BrandThemeService {

    public static final String SCOPE_PLATFORM = "PLATFORM";
    public static final String SCOPE_TENANT = "TENANT";

    private static final Long PLATFORM_TENANT = TenantContext.PLATFORM_TENANT_ID;
    private static final List<String> COLOR_SCHEMES = List.of("LIGHT", "DARK", "AUTO");

    /** 与 console/src/theme/tokens.ts 的 NEUTRAL / NEUTRAL_DARK 同值，改一边必须改另一边。 */
    private static final String LIGHT_PANEL = "#ffffff";
    private static final String DARK_PANEL = "#111111";
    private static final String LIGHT_STRONG = "#111111";
    private static final String DARK_STRONG = "#f5f5f5";
    /** 与 tokens.ts 的 MIN_CONTRAST 同值。 */
    private static final double MIN_CONTRAST = 3;

    private final ConfigVersionMapper versionMapper;
    private final BrandVersionService versionService;
    private final AuditService auditService;

    // ============================== 读 ==============================

    /**
     * 当前登录者能看到的主题：平台级那批，加上自己租户的那批。
     *
     * <p>只取 DRAFT 与 PUBLISHED 两种状态：ARCHIVED 是历史，可能攒到几十版，
     * 拉进来既撑大响应又要在折叠时逐行跳过。要看历史走 {@link #versions}。</p>
     */
    public List<BrandThemeVO> library() {
        Long mine = SecurityUtils.currentTenantId();
        List<Long> tenants = PLATFORM_TENANT.equals(mine) ? List.of(PLATFORM_TENANT) : List.of(PLATFORM_TENANT, mine);
        List<ConfigVersionEntity> rows = versionMapper.selectList(new LambdaQueryWrapper<ConfigVersionEntity>()
                .eq(ConfigVersionEntity::getConfigType, BrandVersionService.TYPE_THEME)
                .in(ConfigVersionEntity::getTenantId, tenants)
                .in(ConfigVersionEntity::getState,
                        List.of(BrandVersionService.STATE_DRAFT, BrandVersionService.STATE_PUBLISHED))
                .orderByDesc(ConfigVersionEntity::getVersion));

        // 版本号倒序 + putIfAbsent，每个 (租户, 编码) 的第一条 PUBLISHED / DRAFT 即最新那版
        Map<String, BrandThemeVO> folded = new LinkedHashMap<>();
        for (ConfigVersionEntity row : rows) {
            BrandThemeVO vo = folded.computeIfAbsent(row.getTenantId() + ":" + row.getConfigKey(),
                    key -> emptyEntry(row.getTenantId(), row.getConfigKey()));
            BrandThemeVO.Spec spec = specOf(row);
            if (BrandVersionService.STATE_PUBLISHED.equals(row.getState())) {
                if (vo.getPublished() == null) {
                    vo.setPublished(spec);
                    vo.setPublishedVersion(row.getVersion());
                    vo.setPublishedAt(row.getPublishedAt());
                    vo.setPublishedBy(row.getPublishedBy());
                }
            } else if (vo.getDraft() == null) {
                vo.setDraft(spec);
                vo.setDraftVersion(row.getVersion());
            }
        }
        List<BrandThemeVO> result = new ArrayList<>(folded.values());
        result.sort(Comparator.comparing((BrandThemeVO vo) -> SCOPE_TENANT.equals(vo.getScope()))
                .thenComparing(BrandThemeVO::getCode));
        return result;
    }

    public PageResult<ConfigVersionEntity> versions(String code, String scope, PageQuery query) {
        return versionService.list(resolveScope(scope), BrandVersionService.TYPE_THEME, requireCode(code), query);
    }

    // ============================== 写 ==============================

    @Transactional
    public BrandThemeVO saveDraft(ThemeSaveRequest request) {
        Long tenantId = resolveScope(request.getScope());
        String code = requireCode(request.getCode());
        if (BrandThemeCatalog.presetOf(code) != null) {
            // 内置预设与自建主题在前端共用一个 code 空间（选中态、key、应用都按 code 走），
            // 撞名会让选择器里出现两张同名卡片，且「正在用哪一套」的判定结果取决于遍历顺序
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "主题编码 " + code + " 与内置预设同名，请换一个");
        }
        Map<String, Object> snapshot = snapshotOf(request, code);
        validate(snapshot);
        ConfigVersionEntity version = versionService.saveDraft(tenantId,
                BrandVersionService.TYPE_THEME, code, snapshot, request.getChangeNote());
        audit(tenantId, "brand.theme.save_draft", code, "v" + version.getVersion());
        return entry(tenantId, code);
    }

    /** 发布指定版本；version 为空则发布最新草稿。发布后这套主题才进别人的选择器。 */
    @Transactional
    public BrandThemeVO publish(String code, String scope, Integer version, String changeNote) {
        Long tenantId = resolveScope(scope);
        String key = requireCode(code);
        ConfigVersionEntity published = versionService.publish(tenantId,
                BrandVersionService.TYPE_THEME, key, version, changeNote);
        audit(tenantId, "brand.theme.publish", key, "v" + published.getVersion());
        return entry(tenantId, key);
    }

    @Transactional
    public BrandThemeVO rollback(String code, String scope, Integer version) {
        if (version == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "回滚必须指定版本号");
        }
        return publish(code, scope, version, "回滚到 v" + version);
    }

    /**
     * 下架：把已发布版转成 ARCHIVED，这套主题立刻从所有人的选择器里消失。
     *
     * <p>不走 {@link BrandVersionService#publish}：那是「换一版上线」，而这里要的是「一版都不上线」。
     * 草稿留着不动，作者可以改完再发。没有这个动作，一套发错的平台级主题就只能靠再发一版好的来盖，
     * 中间那段时间所有租户都在用它。</p>
     */
    @Transactional
    public void unpublish(String code, String scope) {
        Long tenantId = resolveScope(scope);
        String key = requireCode(code);
        int updated = versionMapper.update(null, new LambdaUpdateWrapper<ConfigVersionEntity>()
                .eq(ConfigVersionEntity::getTenantId, tenantId)
                .eq(ConfigVersionEntity::getConfigType, BrandVersionService.TYPE_THEME)
                .eq(ConfigVersionEntity::getConfigKey, key)
                .eq(ConfigVersionEntity::getState, BrandVersionService.STATE_PUBLISHED)
                .set(ConfigVersionEntity::getState, BrandVersionService.STATE_ARCHIVED));
        if (updated == 0) {
            throw new BizException(ErrorCode.CONFIG_NOT_FOUND, "主题 " + key + " 没有已发布版本可下架");
        }
        audit(tenantId, "brand.theme.unpublish", key, null);
    }

    // ============================== 范围与取值 ==============================

    /**
     * 范围字符串 → 落库租户 id。<b>读写共用这一处</b>，隔离就只需要在一个地方成立。
     *
     * <p>平台级要平台管理员；租户级取 {@link SecurityUtils#currentTenantId()}，因此平台管理员
     * 「代入某租户」期间创作的是那个租户的私有主题，与他在别处的操作口径一致。</p>
     */
    private Long resolveScope(String scope) {
        String normalized = scope == null || scope.isBlank()
                ? SCOPE_TENANT : scope.trim().toUpperCase(Locale.ROOT);
        if (SCOPE_PLATFORM.equals(normalized)) {
            if (!SecurityUtils.isPlatformAdmin()) {
                throw new BizException(ErrorCode.FORBIDDEN, "只有平台管理员能创作或发布平台级主题");
            }
            return PLATFORM_TENANT;
        }
        if (!SCOPE_TENANT.equals(normalized)) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "未知的主题范围 " + scope + "，只支持 " + SCOPE_PLATFORM + "/" + SCOPE_TENANT);
        }
        return SecurityUtils.currentTenantId();
    }

    private static String requireCode(String code) {
        if (code == null || code.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "缺少主题编码");
        }
        String trimmed = code.trim();
        if (!trimmed.matches("[a-z0-9][a-z0-9-]{1,31}")) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "主题编码只能用小写字母、数字与连字符，长度 2-32：" + trimmed);
        }
        return trimmed;
    }

    /**
     * 请求 → 快照。没填的配色一律回落<b>所选预设</b>的对应取值（未选预设时即
     * {@link BrandThemeCatalog#MONO}，等于出厂默认）：半张表单也要存成一套完整可渲染的主题，
     * 而不是存进一堆 null 让应用时把品牌字段清空。
     *
     * <p>以预设为底时只改主色，其余语义色、圆角、明暗与组件观感都跟随该预设。回落取的是
     * <b>该预设的</b>值而不是全局出厂值，否则基于暗黑的自建主题会被填成亮色配色。</p>
     */
    private static Map<String, Object> snapshotOf(ThemeSaveRequest request, String code) {
        String presetCode = blankToNull(request.getThemePreset());
        BrandThemeCatalog.ThemePreset base = BrandThemeCatalog.presetOf(presetCode);
        if (base == null) {
            if (presetCode != null) {
                // 不静默回落成 mono：作者以为选了 V4，存进去却是黑白，界面上看不出任何异常
                throw new BizException(ErrorCode.BAD_REQUEST, "未知的预设主题 " + presetCode);
            }
            base = BrandThemeCatalog.MONO;
        }
        Map<String, Object> snapshot = new LinkedHashMap<>();
        snapshot.put("code", code);
        snapshot.put("name", request.getName().trim());
        snapshot.put("description", blankToNull(request.getDescription()));
        snapshot.put("themePreset", base.code());
        snapshot.put("primaryColor", colorOr(request.getPrimaryColor(), base.primaryColor()));
        snapshot.put("secondaryColor", colorOr(request.getSecondaryColor(), base.secondaryColor()));
        snapshot.put("successColor", colorOr(request.getSuccessColor(), base.successColor()));
        snapshot.put("warningColor", colorOr(request.getWarningColor(), base.warningColor()));
        snapshot.put("errorColor", colorOr(request.getErrorColor(), base.errorColor()));
        snapshot.put("colorScheme", upperOr(request.getColorScheme(), base.colorScheme()));
        snapshot.put("borderRadius", request.getBorderRadius() == null
                ? base.borderRadius() : request.getBorderRadius());
        snapshot.put("fontFamily", blankToNull(request.getFontFamily()));
        snapshot.put("loginBackgroundType", upperOr(request.getLoginBackgroundType(), base.loginBackgroundType()));
        snapshot.put("loginBackgroundValue", blankToNull(request.getLoginBackgroundValue()));
        return snapshot;
    }

    /**
     * 快照写入前校验。颜色与背景类型直接调 {@link BrandService#validateColors}（同包可见），
     * 不另抄一份白名单：主题应用后就是品牌字段，两处校验松紧不同会让主题存得下、应用后发布不了。
     */
    private static void validate(Map<String, Object> snapshot) {
        BrandService.validateColors(snapshot);

        String scheme = String.valueOf(snapshot.get("colorScheme"));
        if (!COLOR_SCHEMES.contains(scheme)) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "非法的配色方案 " + scheme + "，只支持 " + String.join("/", COLOR_SCHEMES));
        }
        int radius = (Integer) snapshot.get("borderRadius");
        if (radius < 0 || radius > BrandThemeCatalog.MAX_BORDER_RADIUS) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "圆角取值必须在 0-" + BrandThemeCatalog.MAX_BORDER_RADIUS + " 之间，当前 " + radius);
        }

        String type = String.valueOf(snapshot.get("loginBackgroundType"));
        Object raw = snapshot.get("loginBackgroundValue");
        String value = raw == null ? null : String.valueOf(raw);
        if (value == null) {
            return;
        }
        // 类型与取值必须自洽：GRADIENT 配一个 #hex 在门户上画得出来，但作者以为自己配的是渐变，
        // 而 IMAGE 配一段渐变则整屏无背景。这类错值存进库后从界面上完全看不出来
        switch (type) {
            case "COLOR" -> {
                if (!ColorUtils.isValid(value)) {
                    throw new BizException(ErrorCode.BAD_REQUEST, "纯色背景的值必须是 HEX 颜色，当前 " + value);
                }
            }
            case "GRADIENT" -> {
                String lower = value.toLowerCase(Locale.ROOT);
                if (!lower.startsWith("linear-gradient(") && !lower.startsWith("radial-gradient(")) {
                    throw new BizException(ErrorCode.BAD_REQUEST,
                            "渐变背景的值必须以 linear-gradient( 或 radial-gradient( 开头");
                }
            }
            case "IMAGE" -> {
                if (!value.startsWith("https://") && !value.startsWith("http://") && !value.startsWith("/")) {
                    throw new BizException(ErrorCode.BAD_REQUEST,
                            "图片背景的值必须是 http(s) 地址或以 / 开头的站内路径");
                }
            }
            default -> throw new BizException(ErrorCode.BAD_REQUEST, "非法的登录背景类型 " + type);
        }
    }

    // ============================== 视图 ==============================

    private BrandThemeVO entry(Long tenantId, String code) {
        List<ConfigVersionEntity> rows = versionMapper.selectList(new LambdaQueryWrapper<ConfigVersionEntity>()
                .eq(ConfigVersionEntity::getTenantId, tenantId)
                .eq(ConfigVersionEntity::getConfigType, BrandVersionService.TYPE_THEME)
                .eq(ConfigVersionEntity::getConfigKey, code)
                .in(ConfigVersionEntity::getState,
                        List.of(BrandVersionService.STATE_DRAFT, BrandVersionService.STATE_PUBLISHED))
                .orderByDesc(ConfigVersionEntity::getVersion));
        BrandThemeVO vo = emptyEntry(tenantId, code);
        for (ConfigVersionEntity row : rows) {
            if (BrandVersionService.STATE_PUBLISHED.equals(row.getState())) {
                if (vo.getPublished() == null) {
                    vo.setPublished(specOf(row));
                    vo.setPublishedVersion(row.getVersion());
                    vo.setPublishedAt(row.getPublishedAt());
                    vo.setPublishedBy(row.getPublishedBy());
                }
            } else if (vo.getDraft() == null) {
                vo.setDraft(specOf(row));
                vo.setDraftVersion(row.getVersion());
            }
        }
        return vo;
    }

    private static BrandThemeVO emptyEntry(Long tenantId, String code) {
        BrandThemeVO vo = new BrandThemeVO();
        vo.setCode(code);
        vo.setTenantId(tenantId);
        // 范围按落库租户反推，不回显请求里那个字符串：平台管理员不代入任何租户时
        // scope=TENANT 也会落到 0，直接采用请求值会把一条所有租户可见的主题标成「仅本租户」
        vo.setScope(PLATFORM_TENANT.equals(tenantId) ? SCOPE_PLATFORM : SCOPE_TENANT);
        vo.setEditable(PLATFORM_TENANT.equals(tenantId)
                ? SecurityUtils.isPlatformAdmin()
                : tenantId.equals(SecurityUtils.currentTenantId()));
        return vo;
    }

    private static BrandThemeVO.Spec specOf(ConfigVersionEntity row) {
        BrandThemeVO.Spec spec = JsonUtils.convert(JsonUtils.toMap(row.getSnapshot()), BrandThemeVO.Spec.class);
        spec.setCode(row.getConfigKey());
        spec.setNotes(notesOf(spec));
        return spec;
    }

    /**
     * 按取值算出「选了这套之后会发生什么」。
     *
     * <p>两条对比度规则与 {@code tokens.ts} 的 {@code brandPrimary} / {@code brandInk} 一一对应，
     * 包括 {@code isDarkColor} 用的是<b>线性</b>亮度而不是 WCAG 伽马校正亮度这一点 ——
     * 换成 {@link ColorUtils#luminance} 会让一批中间调主色的提示与实际渲染对不上。</p>
     */
    private static List<String> notesOf(BrandThemeVO.Spec spec) {
        List<String> notes = new ArrayList<>(4);
        BrandThemeCatalog.ThemePreset base = BrandThemeCatalog.presetOf(spec.getThemePreset());
        if (base != null && base != BrandThemeCatalog.MONO) {
            notes.add("以内置预设「" + base.name() + "」为底，字族、间距与组件观感沿用它，这里只改配色标量");
        }
        boolean dark = "DARK".equalsIgnoreCase(spec.getColorScheme());
        String panel = dark ? DARK_PANEL : LIGHT_PANEL;
        String strong = dark ? DARK_STRONG : LIGHT_STRONG;
        String primary = spec.getPrimaryColor();
        if (dark && isDarkColor(primary)) {
            notes.add("暗色基调下这个主色太深，按钮与链接会退回浅前景色 " + DARK_STRONG);
        } else if (contrastRatio(primary, panel) < MIN_CONTRAST) {
            notes.add("主色压在面板底色上对比度不足 3:1，侧栏选中与页签下划线会退回 " + strong);
        }
        if ("IMAGE".equalsIgnoreCase(spec.getLoginBackgroundType())) {
            notes.add("背景是图片地址；租户自己上传的登录背景图优先级更高，会盖住它");
        }
        return notes;
    }

    private static boolean isDarkColor(String hex) {
        int[] rgb = ColorUtils.hexToRgb(hex);
        return (0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]) / 255 < 0.4;
    }

    private static double contrastRatio(String a, String b) {
        double la = ColorUtils.luminance(a);
        double lb = ColorUtils.luminance(b);
        return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
    }

    private void audit(Long tenantId, String action, String code, String detail) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.BRAND)
                .eventType(action)
                .action(action)
                .targetType("BRAND_THEME")
                // targetId 是主题编码而不是「编码 vN」：审计按 targetId 反查一套主题的全部动作时，
                // 版本号混进 id 里会让同一套主题的每个版本各成一个目标
                .targetId(code)
                .targetName(detail)
                .build());
    }

    private static String colorOr(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value.trim();
    }

    private static String upperOr(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value.trim().toUpperCase(Locale.ROOT);
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
package com.nexusiam.brand.impl;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.nexusiam.asset.AssetService;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.brand.catalog.BrandThemeCatalog;
import com.nexusiam.brand.impl.css.CssVariableCompiler;
import com.nexusiam.brand.impl.dto.BrandSaveRequest;
import com.nexusiam.brand.impl.entity.BrandConfigEntity;
import com.nexusiam.brand.impl.entity.ConfigVersionEntity;
import com.nexusiam.brand.impl.mapper.BrandConfigMapper;
import com.nexusiam.brand.impl.view.BrandViewImpl;
import com.nexusiam.brand.spi.BrandPort;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.JsonUtils;
import com.fasterxml.jackson.core.type.TypeReference;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 品牌配置服务：CRUD、草稿-发布-回滚、CSS 变量编译、按自定义域名解析租户品牌、导入导出。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class BrandService {

    public static final String CONFIG_KEY = "BRAND";

    /**
     * 登录背景类型的允许值。渲染层（门户的 {@code backgroundStyle}）只认这三种，
     * 所以写入时就拒绝其它取值，而不是让它静默退成纯色——否则历史版本回滚、导入、
     * 直接调 API 三条路都能写进一个画不出任何东西的类型，排障时从界面上完全看不出来。
     */
    public static final List<String> BACKGROUND_TYPES = List.of("COLOR", "GRADIENT", "IMAGE");

    /**
     * 品牌上可以被「清除」的五个资源位，与 {@code nxi_brand_config} 的五张图一一对应。
     *
     * <p>名单交给 {@link SnapshotMerge}：提交 0 等于解绑这一张图，不在这个名单里的键
     * 遇到 0 仍然按普通值覆盖（{@code borderRadius = 0} 就是一个合法取值）。前端
     * {@code BrandPage#toPayload} 的五个字段与此一一对应，两边只能同时改。</p>
     */
    static final Set<String> ASSET_SLOTS = Set.of(
            "logoLightAssetId", "logoDarkAssetId", "faviconAssetId", "emailLogoAssetId", "loginBackgroundAssetId");

    private final BrandConfigMapper brandMapper;
    private final BrandVersionService versionService;
    private final CustomDomainService customDomainService;
    private final AssetService assetService;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final JdbcTemplate jdbcTemplate;

    private record BrandCacheEntry(BrandViewImpl view, long expireAt) {
    }

    private final ConcurrentHashMap<String, BrandCacheEntry> resolveCache = new ConcurrentHashMap<>();

    // ============================== 品牌解析 ==============================

    public BrandViewImpl resolveBrand(Long tenantId, String host) {
        Long effectiveTenant = resolveTenantByHost(tenantId, host);
        String cacheKey = effectiveTenant + "|" + (host == null ? "" : host);
        long now = System.currentTimeMillis();
        BrandCacheEntry cached = resolveCache.get(cacheKey);
        if (cached != null && cached.expireAt() > now) {
            return cached.view();
        }
        BrandConfigEntity entity = effective(effectiveTenant);
        BrandViewImpl view = toView(entity, effectiveTenant);
        resolveCache.put(cacheKey, new BrandCacheEntry(view, now + 15_000));
        return view;
    }

    /** 域名匹配则用域名所属租户，否则回退传入 tenantId。 */
    public Long resolveTenantByHost(Long tenantId, String host) {
        if (host != null && !host.isBlank()) {
            var domain = customDomainService.findVerifiedByHost(host);
            if (domain != null) {
                return domain.getTenantId();
            }
        }
        return tenantId == null ? 0L : tenantId;
    }

    // ============================== 查询 ==============================

    public BrandConfigEntity currentOrNull(Long tenantId) {
        return brandMapper.selectOne(new LambdaQueryWrapper<BrandConfigEntity>()
                .eq(BrandConfigEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
    }

    /** 先租户级，回退平台级（tenant_id=0），再回退内存默认值。 */
    public BrandConfigEntity effective(Long tenantId) {
        BrandConfigEntity entity = currentOrNull(tenantId);
        if (entity == null && tenantId != null && tenantId != 0L) {
            entity = currentOrNull(0L);
        }
        return entity == null ? defaults(tenantId == null ? 0L : tenantId) : entity;
    }

    private BrandConfigEntity defaults(Long tenantId) {
        BrandConfigEntity entity = new BrandConfigEntity();
        entity.setTenantId(tenantId);
        entity.setPlatformName("NexusIAM");
        entity.setPrimaryColor("#111111");
        entity.setSecondaryColor("#666666");
        entity.setSuccessColor("#237804");
        entity.setWarningColor("#ad6800");
        entity.setErrorColor("#a8071a");
        entity.setColorScheme("LIGHT");
        entity.setBorderRadius(2);
        entity.setLoginBackgroundType("COLOR");
        entity.setConsoleLayout("SIDE");
        entity.setStatus("ACTIVE");
        return entity;
    }

    /** 实时预览上下文：品牌 + CSS 变量 + Logo URL；mode=dark 时以 DARK 方案重新编译变量。 */
    public Map<String, Object> previewContext(Long tenantId, String mode, boolean fromDraft) {
        Map<String, Object> snapshot;
        if (fromDraft) {
            ConfigVersionEntity draft = versionService.latestDraft(tenantId, BrandVersionService.TYPE_BRAND, CONFIG_KEY);
            snapshot = draft != null ? JsonUtils.toMap(draft.getSnapshot()) : toSnapshot(effective(tenantId));
        } else {
            snapshot = toSnapshot(effective(tenantId));
        }
        if ("dark".equalsIgnoreCase(mode)) {
            snapshot.put("colorScheme", "DARK");
        } else if ("light".equalsIgnoreCase(mode)) {
            snapshot.put("colorScheme", "LIGHT");
        }
        BrandConfigEntity entity = fromSnapshot(tenantId, snapshot);
        BrandViewImpl view = toView(entity, tenantId);
        Map<String, Object> ctx = new LinkedHashMap<>();
        ctx.put("tenantId", tenantId);
        ctx.put("mode", mode == null ? "light" : mode);
        ctx.put("fromDraft", fromDraft);
        ctx.put("brand", snapshot);
        ctx.put("cssVariables", view.cssVariables());
        ctx.put("cssRootBlock", CssVariableCompiler.toCssRootBlock(view.cssVariables()));
        Map<String, String> logos = new LinkedHashMap<>();
        logos.put("light", view.logoLightUrl());
        logos.put("dark", view.logoDarkUrl());
        logos.put("favicon", view.faviconUrl());
        logos.put("emailLogo", assetService.urlOf(entity.getEmailLogoAssetId()));
        logos.put("loginBackground", assetService.urlOf(entity.getLoginBackgroundAssetId()));
        ctx.put("logoUrls", logos);
        return ctx;
    }

    // ============================== 草稿 / 发布 / 回滚 ==============================

    @Transactional
    public ConfigVersionEntity saveDraft(Long tenantId, BrandSaveRequest request) {
        Map<String, Object> base = latestStateSnapshot(tenantId);
        Map<String, Object> merged = mergeRequest(base, request);
        validateColors(merged);
        ConfigVersionEntity version = versionService.saveDraft(tenantId,
                BrandVersionService.TYPE_BRAND, CONFIG_KEY, merged, request.getChangeNote());
        audit(tenantId, "brand.save_draft", "v" + version.getVersion());
        return version;
    }

    public Map<String, Object> latestStateSnapshot(Long tenantId) {
        ConfigVersionEntity draft = versionService.latestDraft(tenantId, BrandVersionService.TYPE_BRAND, CONFIG_KEY);
        if (draft != null) {
            return JsonUtils.toMap(draft.getSnapshot());
        }
        return toSnapshot(effective(tenantId));
    }

    @Transactional
    public BrandConfigEntity publish(Long tenantId, Integer version, String changeNote) {
        ConfigVersionEntity published = versionService.publish(tenantId,
                BrandVersionService.TYPE_BRAND, CONFIG_KEY, version, changeNote);
        BrandConfigEntity entity = applySnapshot(tenantId, JsonUtils.toMap(published.getSnapshot()));
        invalidateCache();
        audit(tenantId, "brand.publish", "v" + published.getVersion());
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.BRAND_UPDATED, tenantId)
                .with("version", published.getVersion()));
        return entity;
    }

    @Transactional
    public BrandConfigEntity rollback(Long tenantId, Integer version) {
        return publish(tenantId, version, "回滚到 v" + version);
    }

    /** 快照回写主表（不存在则创建）。 */
    public BrandConfigEntity applySnapshot(Long tenantId, Map<String, Object> snapshot) {
        BrandConfigEntity entity = fromSnapshot(tenantId, snapshot);
        BrandConfigEntity existing = currentOrNull(tenantId);
        try {
            if (existing == null) {
                brandMapper.insert(entity);
            } else {
                entity.setId(existing.getId());
                entity.setCreatedAt(existing.getCreatedAt());
                brandMapper.updateById(entity);
                // updateById 忽略 null 字段，需要显式清空的可空列
                brandMapper.update(null, new LambdaUpdateWrapper<BrandConfigEntity>()
                        .eq(BrandConfigEntity::getId, existing.getId())
                        .set(BrandConfigEntity::getSlogan, entity.getSlogan())
                        .set(BrandConfigEntity::getCopyrightText, entity.getCopyrightText())
                        .set(BrandConfigEntity::getCustomCss, entity.getCustomCss())
                        .set(BrandConfigEntity::getCustomJs, entity.getCustomJs())
                        .set(BrandConfigEntity::getCustomHeadHtml, entity.getCustomHeadHtml())
                        .set(BrandConfigEntity::getFontFamily, entity.getFontFamily())
                        .set(BrandConfigEntity::getThemePreset, entity.getThemePreset())
                        .set(BrandConfigEntity::getThemeTokens, entity.getThemeTokens())
                        .set(BrandConfigEntity::getFooterLinks, entity.getFooterLinks())
                        .set(BrandConfigEntity::getLoginBackgroundValue, entity.getLoginBackgroundValue())
                        // 这五个资源位是「清除」按钮唯一的落点：草稿里已经把键删了（见 SnapshotMerge），
                        // 这里就必须真的写 NULL。updateById 会忽略 null 字段，少了这一段等于
                        // 「草稿清了、发布后图还在」，而那正是用户报的现象。
                        .set(BrandConfigEntity::getLogoLightAssetId, entity.getLogoLightAssetId())
                        .set(BrandConfigEntity::getLogoDarkAssetId, entity.getLogoDarkAssetId())
                        .set(BrandConfigEntity::getFaviconAssetId, entity.getFaviconAssetId())
                        .set(BrandConfigEntity::getEmailLogoAssetId, entity.getEmailLogoAssetId())
                        .set(BrandConfigEntity::getLoginBackgroundAssetId, entity.getLoginBackgroundAssetId()));
            }
            return entity;
        } catch (Exception e) {
            throw new BizException(ErrorCode.CONFIG_PUBLISH_FAILED, "品牌配置回写失败: " + e.getMessage(), e);
        }
    }

    public void invalidateCache() {
        resolveCache.clear();
    }

    // ============================== 导入 / 导出 ==============================

    public Map<String, Object> exportSnapshot(Long tenantId) {
        Map<String, Object> export = new LinkedHashMap<>();
        export.put("type", "BRAND");
        export.put("tenantId", tenantId);
        export.put("exportedAt", java.time.LocalDateTime.now().toString());
        export.put("brand", toSnapshot(effective(tenantId)));
        return export;
    }

    @Transactional
    public ConfigVersionEntity importAsDraft(Long tenantId, Map<String, Object> brandSnapshot) {
        if (brandSnapshot == null || brandSnapshot.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "导入内容为空");
        }
        validateColors(brandSnapshot);
        ConfigVersionEntity version = versionService.saveDraft(tenantId,
                BrandVersionService.TYPE_BRAND, CONFIG_KEY, brandSnapshot, "导入自外部环境");
        audit(tenantId, "brand.import", "v" + version.getVersion());
        return version;
    }

    // ============================== 快照转换 ==============================

    public Map<String, Object> toSnapshot(BrandConfigEntity entity) {
        Map<String, Object> m = JsonUtils.parse(JsonUtils.toJson(entity), new TypeReference<>() {
        });
        if (m == null) {
            m = new LinkedHashMap<>();
        }
        // JSON 列还原为结构化对象，便于前端编辑与 diff
        m.put("themeTokens", JsonUtils.toMap(entity.getThemeTokens()));
        m.put("footerLinks", JsonUtils.parse(entity.getFooterLinks(), new TypeReference<List<Map<String, Object>>>() {
        }));
        m.remove("id");
        m.remove("createdAt");
        m.remove("updatedAt");
        m.remove("deleted");
        return m;
    }

    public BrandConfigEntity fromSnapshot(Long tenantId, Map<String, Object> snapshot) {
        BrandConfigEntity entity = new BrandConfigEntity();
        entity.setTenantId(tenantId);
        entity.setPlatformName(str(snapshot, "platformName", "NexusIAM"));
        entity.setShortName(str(snapshot, "shortName", null));
        entity.setSlogan(str(snapshot, "slogan", null));
        entity.setCopyrightText(str(snapshot, "copyrightText", null));
        entity.setLogoLightAssetId(assetId(snapshot, "logoLightAssetId"));
        entity.setLogoDarkAssetId(assetId(snapshot, "logoDarkAssetId"));
        entity.setFaviconAssetId(assetId(snapshot, "faviconAssetId"));
        entity.setEmailLogoAssetId(assetId(snapshot, "emailLogoAssetId"));
        entity.setPrimaryColor(str(snapshot, "primaryColor", "#111111"));
        entity.setSecondaryColor(str(snapshot, "secondaryColor", "#666666"));
        entity.setSuccessColor(str(snapshot, "successColor", "#237804"));
        entity.setWarningColor(str(snapshot, "warningColor", "#ad6800"));
        entity.setErrorColor(str(snapshot, "errorColor", "#a8071a"));
        entity.setColorScheme(str(snapshot, "colorScheme", "LIGHT"));
        Object radius = snapshot.get("borderRadius");
        entity.setBorderRadius(radius instanceof Number n ? n.intValue() : 2);
        entity.setFontFamily(str(snapshot, "fontFamily", null));
        entity.setThemePreset(str(snapshot, "themePreset", null));
        entity.setThemeTokens(jsonOf(snapshot.get("themeTokens")));
        entity.setLoginBackgroundType(str(snapshot, "loginBackgroundType", "COLOR"));
        entity.setLoginBackgroundValue(str(snapshot, "loginBackgroundValue", null));
        entity.setLoginBackgroundAssetId(assetId(snapshot, "loginBackgroundAssetId"));
        entity.setConsoleLayout(str(snapshot, "consoleLayout", "SIDE"));
        entity.setFooterLinks(jsonOf(snapshot.get("footerLinks")));
        entity.setCustomCss(str(snapshot, "customCss", null));
        entity.setCustomJs(str(snapshot, "customJs", null));
        entity.setCustomHeadHtml(str(snapshot, "customHeadHtml", null));
        entity.setStatus(str(snapshot, "status", "ACTIVE"));
        entity.setUpdatedBy(SecurityUtils.currentUsername());
        return entity;
    }

    /**
     * 请求并到基线快照。包内可见只为单测能直接调起来（照 {@link #validateColors} 的先例）：
     * 走 saveDraft 就得把两张 Mapper、审计与事件发布全套 mock 一遍，而这里不看任何实例状态。
     */
    static Map<String, Object> mergeRequest(Map<String, Object> base, BrandSaveRequest request) {
        Map<String, Object> patch = JsonUtils.parse(JsonUtils.toJson(request), new TypeReference<>() {
        });
        if (patch != null) {
            patch.remove("changeNote");
        }
        return SnapshotMerge.apply(base, patch, ASSET_SLOTS);
    }

    /**
     * 快照写入前的取值校验。包内可见只为单测能直接调起来：走 saveDraft 就要把
     * jdbcTemplate 与两张 Mapper 全套 mock 一遍，而这里没有任何实例状态。
     */
    static void validateColors(Map<String, Object> snapshot) {
        for (String key : List.of("primaryColor", "secondaryColor", "successColor", "warningColor", "errorColor")) {
            Object v = snapshot.get(key);
            if (v != null && !com.nexusiam.brand.impl.css.ColorUtils.isValid(String.valueOf(v))) {
                throw new BizException(ErrorCode.BAD_REQUEST, "非法颜色值 " + key + "=" + v);
            }
        }
        Object type = snapshot.get("loginBackgroundType");
        if (type != null && !type.toString().isBlank()
                && !BACKGROUND_TYPES.contains(type.toString().trim().toUpperCase())) {
            // 这里刻意不调 normalizeBackgroundType：它认不出时返回 COLOR，而 COLOR 永远在白名单里，
            // 套上它就等于把这条校验变成永不触发的死代码（写第一版时就是这么错的）。
            // 归一是渲染层的兜底，写入层要把错值当场拦下来：错到库里，发布后只会得到一片无背景。
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "非法的登录背景类型 " + type + "，只支持 " + String.join("/", BACKGROUND_TYPES));
        }
        Object preset = snapshot.get("themePreset");
        if (preset != null && !preset.toString().isBlank()
                && BrandThemeCatalog.presetOf(preset.toString().trim()) == null) {
            // 预设 code 是前端查 token 契约表的唯一键。放一个目录里没有的 code 进库，
            // 前端查不到就静默回落成黑白 —— 表现为所选主题未生效，且缺少可定位的错误信息。
            throw new BizException(ErrorCode.BAD_REQUEST, "未知的预设主题 " + preset);
        }
    }

    // ============================== 视图 ==============================

    public BrandViewImpl toView(BrandConfigEntity entity, Long tenantId) {
        LoginBackground background = effectiveLoginBackground(entity);
        CssVariableCompiler.Input input = new CssVariableCompiler.Input();
        input.setPrimaryColor(entity.getPrimaryColor());
        input.setSecondaryColor(entity.getSecondaryColor());
        input.setSuccessColor(entity.getSuccessColor());
        input.setWarningColor(entity.getWarningColor());
        input.setErrorColor(entity.getErrorColor());
        input.setColorScheme(entity.getColorScheme());
        input.setBorderRadius(entity.getBorderRadius());
        input.setFontFamily(entity.getFontFamily());
        input.setThemeTokensJson(entity.getThemeTokens());
        Map<String, String> vars = CssVariableCompiler.compile(input);

        List<Map<String, Object>> footerLinks =
                JsonUtils.parse(entity.getFooterLinks(), new TypeReference<>() {
                });
        return new BrandViewImpl(
                entity.getTenantId() == null ? tenantId : entity.getTenantId(),
                tenantCode(entity.getTenantId() == null ? tenantId : entity.getTenantId()),
                entity.getPlatformName(),
                entity.getShortName(),
                entity.getSlogan(),
                entity.getCopyrightText(),
                assetService.urlOf(entity.getLogoLightAssetId()),
                assetService.urlOf(entity.getLogoDarkAssetId()),
                assetService.urlOf(entity.getFaviconAssetId()),
                entity.getPrimaryColor(),
                entity.getColorScheme(),
                background.type(),
                background.value(),
                entity.getBorderRadius(),
                entity.getFontFamily(),
                entity.getThemePreset(),
                vars,
                JsonUtils.toMap(entity.getThemeTokens()),
                footerLinks == null ? List.of() : footerLinks,
                entity.getCustomCss(),
                entity.getCustomJs(),
                entity.getCustomHeadHtml(),
                entity.getConsoleLayout());
    }

    /**
     * 生效的登录背景：类型与取值成对给出，调用方不许各取一半。
     *
     * <p>公开可见以便登录页快照下发同一份取值。此处语义为<b>素材优先</b>；
     * 若调用方另实现「手填值优先」，两者同时配置背景图时会渲染出
     * {@code background-image: url("#112233")}，浏览器无法显示，且品牌配置页预览不受影响。
     *
     * <p>类型随取值确定：取到素材地址即按 IMAGE 下发。否则配置未切换类型或残留旧素材时，
     * 渲染层会以 URL 走 COLOR 分支，同样得到空白背景。
     */
    public LoginBackground effectiveLoginBackground(BrandConfigEntity entity) {
        if (entity.getLoginBackgroundAssetId() != null) {
            String url = assetService.urlOf(entity.getLoginBackgroundAssetId());
            if (!isBlank(url)) {
                return new LoginBackground("IMAGE", url);
            }
        }
        String manual = entity.getLoginBackgroundValue();
        return new LoginBackground(normalizeBackgroundType(entity.getLoginBackgroundType()),
                isBlank(manual) ? null : manual.trim());
    }

    /** 背景类型归一：大小写与空白随便填，认不出的一律按 COLOR 渲染。 */
    public static String normalizeBackgroundType(String raw) {
        String type = raw == null ? "" : raw.trim().toUpperCase();
        return BACKGROUND_TYPES.contains(type) ? type : "COLOR";
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    /** 生效登录背景的一对取值；{@code value} 为 null 表示没有可用背景，渲染层回落纯色。 */
    public record LoginBackground(String type, String value) {
    }

    private String tenantCode(Long tenantId) {
        if (tenantId == null || tenantId == 0L) {
            return "platform";
        }
        try {
            List<String> codes = jdbcTemplate.queryForList(
                    "SELECT code FROM nxi_tenant WHERE id = ?", String.class, tenantId);
            return codes.isEmpty() ? null : codes.get(0);
        } catch (Exception e) {
            log.debug("load tenant code failed: {}", e.getMessage());
            return null;
        }
    }

    /** 租户默认语言（nxi_tenant.default_locale），失败回退 zh-CN。 */
    public String tenantDefaultLocale(Long tenantId) {
        if (tenantId == null || tenantId == 0L) {
            return "zh-CN";
        }
        try {
            List<String> locales = jdbcTemplate.queryForList(
                    "SELECT default_locale FROM nxi_tenant WHERE id = ?", String.class, tenantId);
            return locales.isEmpty() || locales.get(0) == null ? "zh-CN" : locales.get(0);
        } catch (Exception e) {
            return "zh-CN";
        }
    }

    public String tenantDisplayName(Long tenantId) {
        if (tenantId == null || tenantId == 0L) {
            return null;
        }
        try {
            List<String> names = jdbcTemplate.queryForList(
                    "SELECT COALESCE(display_name, name) FROM nxi_tenant WHERE id = ?", String.class, tenantId);
            return names.isEmpty() ? null : names.get(0);
        } catch (Exception e) {
            return null;
        }
    }

    private void audit(Long tenantId, String action, String detail) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.BRAND)
                .eventType(action)
                .action(action)
                .targetType("BRAND_CONFIG")
                .targetId(String.valueOf(tenantId))
                .targetName(detail)
                .build());
    }

    private static String str(Map<String, Object> m, String key, String def) {
        Object v = m.get(key);
        return v == null ? def : String.valueOf(v);
    }

    private static Long lng(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (v instanceof Number n) {
            return n.longValue();
        }
        if (v instanceof String s && !s.isBlank()) {
            try {
                return Long.parseLong(s);
            } catch (NumberFormatException ignore) {
                return null;
            }
        }
        return null;
    }

    /**
     * 读快照里的资源位，把 0 归一成 null。
     *
     * <p>正常链路里 0 到不了这一步（{@link SnapshotMerge} 已经把键删了），但导入与手改快照是
     * 另一条入口：那里出现 0 就该按「无」读，而不是往主表写一个指不到资产的外键值 —— 资产主键自增从 1 起。</p>
     */
    private static Long assetId(Map<String, Object> m, String key) {
        Long id = lng(m, key);
        return id == null || id <= 0L ? null : id;
    }

    private static String jsonOf(Object v) {
        if (v == null) {
            return null;
        }
        if (v instanceof String s) {
            return s.isBlank() ? null : s;
        }
        if (v instanceof Map<?, ?> map && map.isEmpty()) {
            return null;
        }
        if (v instanceof List<?> list && list.isEmpty()) {
            return null;
        }
        return JsonUtils.toJson(v);
    }
}

package com.nexusiam.brand.impl;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.fasterxml.jackson.core.type.TypeReference;
import com.nexusiam.asset.AssetService;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.brand.impl.css.CssVariableCompiler;
import com.nexusiam.brand.impl.dto.LoginPageSaveRequest;
import com.nexusiam.brand.impl.entity.BrandConfigEntity;
import com.nexusiam.brand.impl.entity.ConfigVersionEntity;
import com.nexusiam.brand.impl.entity.LoginPageConfigEntity;
import com.nexusiam.brand.impl.mapper.LoginPageConfigMapper;
import com.nexusiam.brand.impl.view.LoginPageViewImpl;
import com.nexusiam.brand.spi.BrandPort;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.JsonUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 登录/注册页配置：按页面类型（LOGIN/REGISTER/FORGOT/MFA/CONSENT）草稿-发布-回滚，
 * 输出登录门户渲染契约（布局 + 开关 + 社交按钮 + 注册字段 + 登录方式 + i18n + CSS 变量 + 版本号）。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class LoginPageService {

    public static final List<String> PAGE_TYPES = List.of("LOGIN", "REGISTER", "FORGOT", "MFA", "CONSENT");
    private static final List<String> METHOD_DEFAULT_ORDER = List.of(
            "PASSWORD", "SMS_OTP", "EMAIL_OTP", "PASSKEY", "SOCIAL", "ENTERPRISE_SSO", "MAGIC_LINK");
    private static final List<String> JSON_COLUMNS = List.of(
            "socialProviders", "registerFields", "agreementLinks", "i18nOverrides");

    /**
     * 可以用「0 = 解绑」清掉的资源位，语义见 {@link SnapshotMerge}。
     *
     * <p>登录页只有分栏图一张图，Logo / favicon / 背景都归品牌配置管，
     * 本页改了也不生效（{@link #resolveLoginPage} 里那一段只读副本就是这个意思）。</p>
     */
    static final Set<String> ASSET_SLOTS = Set.of("splitImageAssetId");

    /**
     * 注册页的出厂默认字段，控制台「填入默认字段配置」取的也是这一份，两边不各写字面量。
     *
     * <p>仅含邮箱一项。用户名、口令、确认口令由 {@code RegisterService.mergeFields} 固定提供，
     * 写在这里只会变成一份管理员可以删掉的重复定义 —— 删了门户仍画，配置与行为对不上。</p>
     *
     * <p>邮箱是刻意选的：{@code registerNeedVerify} 出厂就是 1，而核验通道是从字段里推出来的
     * （{@code RegisterService.verifyChannelsOf} 只认名为 email 或类型为 email 的字段），
     * 没有邮箱字段时「注册后需验证」是个假开关 —— 既不发码也不校验，界面上却显示为打开。
     * 补上邮箱，这个出厂开关才真的等于「邮箱验证码注册」。</p>
     */
    public static final List<Map<String, Object>> DEFAULT_REGISTER_FIELDS = defaultRegisterFields();

    private static List<Map<String, Object>> defaultRegisterFields() {
        Map<String, Object> email = new LinkedHashMap<>();
        email.put("name", "email");
        email.put("label", "邮箱");
        email.put("type", "email");
        email.put("required", true);
        email.put("placeholder", "用于接收注册验证码与找回密码");
        // 该常量经 HTTP 端点对外暴露，声明为不可变以防止调用方修改
        return List.of(Collections.unmodifiableMap(email));
    }

    private final LoginPageConfigMapper pageMapper;
    private final BrandVersionService versionService;
    private final BrandService brandService;
    private final AssetService assetService;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final JdbcTemplate jdbcTemplate;

    // ============================== 解析 ==============================

    public BrandPort.LoginPageView resolveLoginPage(Long tenantId, String pageType, String host) {
        Long tenant = brandService.resolveTenantByHost(tenantId, host);
        String type = normalizePageType(pageType);
        LoginPageConfigEntity entity = effective(tenant, type);
        BrandConfigEntity brand = brandService.effective(tenant);

        CssVariableCompiler.Input input = new CssVariableCompiler.Input();
        input.setPrimaryColor(brand.getPrimaryColor());
        input.setSecondaryColor(brand.getSecondaryColor());
        input.setSuccessColor(brand.getSuccessColor());
        input.setWarningColor(brand.getWarningColor());
        input.setErrorColor(brand.getErrorColor());
        input.setColorScheme(brand.getColorScheme());
        input.setBorderRadius(brand.getBorderRadius());
        input.setFontFamily(brand.getFontFamily());
        input.setThemeTokensJson(brand.getThemeTokens());
        Map<String, String> cssVariables = CssVariableCompiler.compile(input);

        Map<String, Object> config = toSnapshot(entity);
        config.put("splitImageUrl", assetService.urlOf(entity.getSplitImageAssetId()));
        /*
         * 以下这一段全部是品牌配置的只读副本，不是登录页自己的列。
         *
         * nxi_login_page_config 里没有 platform_name / logo_* / login_background_* /
         * copyright_text / footer_links 这几列（fromSnapshot 也会把它们剔掉），租户在本页
         * 无论怎么改都改不动它们。之所以还要放进登录页快照，是为了兼容只带 loginPage 一段的
         * 旧响应与门户渲染：渲染层一律按 snapshot.x ?? brand.x 取值，两边同源，结果就是
         * 这些字段永远等于品牌里那一份。要改请去品牌配置。
         */
        BrandService.LoginBackground background = brandService.effectiveLoginBackground(brand);
        config.put("loginBackgroundType", background.type());
        config.put("loginBackgroundValue", background.value());
        config.put("showLogo", entity.getShowLogo());
        config.put("logoLightUrl", assetService.urlOf(brand.getLogoLightAssetId()));
        config.put("logoDarkUrl", assetService.urlOf(brand.getLogoDarkAssetId()));
        config.put("platformName", brand.getPlatformName());
        config.put("slogan", brand.getSlogan());
        config.put("copyrightText", brand.getCopyrightText());
        config.put("footerLinks", JsonUtils.parse(brand.getFooterLinks(), new TypeReference<List<Map<String, Object>>>() {
        }));

        ConfigVersionEntity published = versionService.published(tenant, BrandVersionService.TYPE_LOGIN_PAGE, type);
        return new LoginPageViewImpl(
                tenant,
                type,
                entity.getLayout(),
                config,
                socialProviders(tenant, entity),
                registerFields(entity),
                enabledMethods(entity),
                entity.getDefaultMethod() == null ? "PASSWORD" : entity.getDefaultMethod(),
                flattenI18nOverrides(entity.getI18nOverrides()),
                cssVariables,
                entity.getAllowSelfRegister() != null && entity.getAllowSelfRegister() == 1,
                published == null ? 0 : published.getVersion());
    }

    public LoginPageConfigEntity effective(Long tenantId, String pageType) {
        LoginPageConfigEntity entity = currentOrNull(tenantId, pageType);
        if (entity == null && tenantId != null && tenantId != 0L) {
            entity = currentOrNull(0L, pageType);
        }
        return entity == null ? defaults(tenantId == null ? 0L : tenantId, pageType) : entity;
    }

    public LoginPageConfigEntity currentOrNull(Long tenantId, String pageType) {
        return pageMapper.selectOne(new LambdaQueryWrapper<LoginPageConfigEntity>()
                .eq(LoginPageConfigEntity::getTenantId, tenantId)
                .eq(LoginPageConfigEntity::getPageType, pageType)
                .last("LIMIT 1"));
    }

    private LoginPageConfigEntity defaults(Long tenantId, String pageType) {
        LoginPageConfigEntity e = fromSnapshot(tenantId, Map.of("pageType", pageType));
        e.setTenantId(tenantId);
        e.setPageType(pageType);
        e.setLayout("CENTER_CARD");
        e.setSplitRatio(50);
        e.setShowLogo(1);
        e.setShowSlogan(0);
        e.setShowBackground(1);
        e.setShowLanguageSwitch(1);
        e.setShowThemeSwitch(0);
        e.setShowFooter(1);
        e.setEnablePassword(1);
        e.setEnableSmsOtp(0);
        e.setEnableEmailOtp(1);
        e.setEnablePasskey(1);
        e.setEnableSocial(0);
        e.setEnableEnterpriseSso(0);
        e.setEnableMagicLink(0);
        e.setEnableCaptcha(0);
        e.setDefaultMethod("PASSWORD");
        e.setMethodOrder(String.join(",", METHOD_DEFAULT_ORDER));
        /*
         * 自助注册出厂默认开放：这是「装完就能用」的一部分，装好没人能自己注册、
         * 必须先进控制台翻到品牌定制里打开，等于把产品最常规的一步变成了排障。
         * 要关随时在这一栏关掉再发布。这两列只对 REGISTER 页有意义，
         * 给其余页面类型填值只会在它们的草稿快照里留下一段没人读的配置。
         */
        boolean register = "REGISTER".equals(pageType);
        e.setAllowSelfRegister(register ? 1 : 0);
        e.setRegisterNeedVerify(1);
        /*
         * 出厂停在「核验通过之后仍要管理员放行」：这一列默认 1 的话，
         * 装了就走自动放行的新租户与存量租户被增量 DDL 填成 0 的老租户行为不一致，
         * 而前者更松 —— 松的那一档不该是新装安装的默认值。管理员想省掉放行那一步，本页拨一下即可。
         */
        e.setRegisterAutoActivate(0);
        e.setRegisterCaptcha(0);
        if (register) {
            e.setRegisterFields(JsonUtils.toJson(DEFAULT_REGISTER_FIELDS));
        }
        e.setAgreementRequired(0);
        e.setMobileOptimized(1);
        e.setStatus("ACTIVE");
        return e;
    }

    /** 社交按钮：优先取配置 JSON；为空且启用社交登录时读取 nxi_upstream_idp（只读）。 */
    public List<Map<String, Object>> socialProviders(Long tenantId, LoginPageConfigEntity entity) {
        List<Map<String, Object>> configured = JsonUtils.parse(entity.getSocialProviders(), new TypeReference<>() {
        });
        if (configured != null && !configured.isEmpty()) {
            return configured;
        }
        if (entity.getEnableSocial() == null || entity.getEnableSocial() != 1) {
            return List.of();
        }
        return availableIdps(tenantId);
    }

    /**
     * 只读查询 nxi_upstream_idp（该表由身份联邦模块负责，这里不建实体，仅 JdbcTemplate 读取展示字段）。
     */
    public List<Map<String, Object>> availableIdps(Long tenantId) {
        try {
            List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                    "SELECT code, name, logo, icon, button_text, show_on_login_page, sort_no, status "
                            + "FROM nxi_upstream_idp WHERE tenant_id = ? AND deleted = 0 ORDER BY sort_no ASC, id ASC",
                    tenantId);
            List<Map<String, Object>> result = new ArrayList<>();
            int sort = 0;
            for (Map<String, Object> row : rows) {
                Map<String, Object> button = new LinkedHashMap<>();
                button.put("idpCode", row.get("code"));
                Object buttonText = row.get("button_text");
                button.put("label", buttonText == null ? row.get("name") : buttonText);
                button.put("icon", row.get("icon"));
                button.put("logo", row.get("logo"));
                button.put("sort", row.get("sort_no") == null ? sort : row.get("sort_no"));
                boolean show = row.get("show_on_login_page") != null
                        && ((Number) row.get("show_on_login_page")).intValue() == 1;
                boolean active = "ACTIVE".equals(row.get("status"));
                button.put("enabled", show && active);
                result.add(button);
                sort++;
            }
            return result;
        } catch (Exception e) {
            log.debug("load upstream idps failed: {}", e.getMessage());
            return List.of();
        }
    }

    private List<Map<String, Object>> registerFields(LoginPageConfigEntity entity) {
        List<Map<String, Object>> fields = JsonUtils.parse(entity.getRegisterFields(), new TypeReference<>() {
        });
        return fields == null ? List.of() : fields;
    }

    /** 启用的登录方式，按 method_order 排序。 */
    public static List<String> enabledMethods(LoginPageConfigEntity e) {
        Map<String, Boolean> enabled = new LinkedHashMap<>();
        enabled.put("PASSWORD", on(e.getEnablePassword()));
        enabled.put("SMS_OTP", on(e.getEnableSmsOtp()));
        enabled.put("EMAIL_OTP", on(e.getEnableEmailOtp()));
        enabled.put("PASSKEY", on(e.getEnablePasskey()));
        enabled.put("SOCIAL", on(e.getEnableSocial()));
        enabled.put("ENTERPRISE_SSO", on(e.getEnableEnterpriseSso()));
        enabled.put("MAGIC_LINK", on(e.getEnableMagicLink()));
        List<String> order = e.getMethodOrder() == null || e.getMethodOrder().isBlank()
                ? METHOD_DEFAULT_ORDER
                : Arrays.stream(e.getMethodOrder().split(",")).map(String::trim)
                .filter(s -> !s.isEmpty()).toList();
        List<String> result = new ArrayList<>();
        for (String method : order) {
            if (Boolean.TRUE.equals(enabled.remove(method))) {
                result.add(method);
            }
        }
        enabled.forEach((method, v) -> {
            if (Boolean.TRUE.equals(v)) {
                result.add(method);
            }
        });
        return result;
    }

    private static boolean on(Integer flag) {
        return flag != null && flag == 1;
    }

    /** {locale:{key:value}} 扁平化为 "locale.key" -> value，供门户按语言取覆盖文案。 */
    public static Map<String, String> flattenI18nOverrides(String i18nOverridesJson) {
        Map<String, Object> raw = JsonUtils.toMap(i18nOverridesJson);
        Map<String, String> flat = new LinkedHashMap<>();
        raw.forEach((locale, value) -> {
            if (value instanceof Map<?, ?> messages) {
                messages.forEach((k, v) -> {
                    if (k != null && v != null) {
                        flat.put(locale + "." + k, String.valueOf(v));
                    }
                });
            }
        });
        return flat;
    }

    // ============================== 草稿 / 发布 / 回滚 ==============================

    @Transactional
    public ConfigVersionEntity saveDraft(Long tenantId, LoginPageSaveRequest request) {
        String pageType = normalizePageType(request.getPageType());
        Map<String, Object> base = latestStateSnapshot(tenantId, pageType);
        Map<String, Object> merged = mergeRequest(base, request);
        merged.put("pageType", pageType);
        ConfigVersionEntity version = versionService.saveDraft(tenantId,
                BrandVersionService.TYPE_LOGIN_PAGE, pageType, merged, request.getChangeNote());
        audit(tenantId, "login_page.save_draft", pageType + " v" + version.getVersion());
        return version;
    }

    /**
     * 请求并到基线快照。包内可见只为单测能直接调起来（照 {@link BrandService} 的先例）：
     * 走 saveDraft 就得把 Mapper、版本服务、审计与事件全套 mock 一遍，而这里不看任何实例状态。
     */
    static Map<String, Object> mergeRequest(Map<String, Object> base, LoginPageSaveRequest request) {
        Map<String, Object> patch = JsonUtils.parse(JsonUtils.toJson(request), new TypeReference<>() {
        });
        if (patch != null) {
            patch.remove("changeNote");
        }
        return SnapshotMerge.apply(base, patch, ASSET_SLOTS);
    }

    public Map<String, Object> latestStateSnapshot(Long tenantId, String pageType) {
        ConfigVersionEntity draft = versionService.latestDraft(tenantId,
                BrandVersionService.TYPE_LOGIN_PAGE, pageType);
        if (draft != null) {
            return JsonUtils.toMap(draft.getSnapshot());
        }
        return toSnapshot(effective(tenantId, pageType));
    }

    @Transactional
    public LoginPageConfigEntity publish(Long tenantId, String pageType, Integer version, String changeNote) {
        String type = normalizePageType(pageType);
        ConfigVersionEntity published = versionService.publish(tenantId,
                BrandVersionService.TYPE_LOGIN_PAGE, type, version, changeNote);
        LoginPageConfigEntity entity = applySnapshot(tenantId, type, JsonUtils.toMap(published.getSnapshot()));
        audit(tenantId, "login_page.publish", type + " v" + published.getVersion());
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.LOGIN_PAGE_PUBLISHED, tenantId)
                .with("pageType", type)
                .with("version", published.getVersion()));
        return entity;
    }

    @Transactional
    public LoginPageConfigEntity rollback(Long tenantId, String pageType, Integer version) {
        return publish(tenantId, pageType, version, "回滚到 v" + version);
    }

    public LoginPageConfigEntity applySnapshot(Long tenantId, String pageType, Map<String, Object> snapshot) {
        LoginPageConfigEntity entity = fromSnapshot(tenantId, snapshot);
        entity.setPageType(pageType);
        LoginPageConfigEntity existing = currentOrNull(tenantId, pageType);
        try {
            if (existing == null) {
                pageMapper.insert(entity);
            } else {
                entity.setId(existing.getId());
                entity.setCreatedAt(existing.getCreatedAt());
                pageMapper.updateById(entity);
                // updateById 忽略 null 字段：草稿里已经把 splitImageAssetId 这个键删了（见 SnapshotMerge），
                // 这里不显式写 NULL，「清除分栏图」按下去就只是把草稿改了，发布后图还在。
                pageMapper.update(null, new LambdaUpdateWrapper<LoginPageConfigEntity>()
                        .eq(LoginPageConfigEntity::getId, existing.getId())
                        .set(LoginPageConfigEntity::getSplitImageAssetId, entity.getSplitImageAssetId()));
            }
            return entity;
        } catch (Exception e) {
            throw new BizException(ErrorCode.CONFIG_PUBLISH_FAILED, "登录页配置回写失败: " + e.getMessage(), e);
        }
    }

    // ============================== 导入 / 导出 ==============================

    public List<Map<String, Object>> exportAll(Long tenantId) {
        List<Map<String, Object>> result = new ArrayList<>();
        for (String pageType : PAGE_TYPES) {
            result.add(toSnapshot(effective(tenantId, pageType)));
        }
        return result;
    }

    @Transactional
    public int importAsDraft(Long tenantId, List<Map<String, Object>> snapshots) {
        int count = 0;
        for (Map<String, Object> snapshot : snapshots) {
            Object pageType = snapshot.get("pageType");
            if (pageType == null) {
                continue;
            }
            versionService.saveDraft(tenantId, BrandVersionService.TYPE_LOGIN_PAGE,
                    normalizePageType(String.valueOf(pageType)), snapshot, "导入自外部环境");
            count++;
        }
        audit(tenantId, "login_page.import", count + " 个页面");
        return count;
    }

    // ============================== 快照转换 ==============================

    public Map<String, Object> toSnapshot(LoginPageConfigEntity entity) {
        Map<String, Object> m = JsonUtils.parse(JsonUtils.toJson(entity), new TypeReference<>() {
        });
        if (m == null) {
            m = new LinkedHashMap<>();
        }
        for (String column : JSON_COLUMNS) {
            Object raw = m.get(column);
            if (raw instanceof String s && !s.isBlank()) {
                m.put(column, JsonUtils.parse(s, Object.class));
            }
        }
        m.remove("id");
        m.remove("createdAt");
        m.remove("updatedAt");
        m.remove("deleted");
        m.remove("tenantId");
        return m;
    }

    public LoginPageConfigEntity fromSnapshot(Long tenantId, Map<String, Object> snapshot) {
        Map<String, Object> copy = new LinkedHashMap<>(snapshot);
        for (String column : JSON_COLUMNS) {
            Object raw = copy.get(column);
            if (raw != null && !(raw instanceof String)) {
                copy.put(column, JsonUtils.toJson(raw));
            }
        }
        copy.remove("id");
        copy.remove("createdAt");
        copy.remove("updatedAt");
        copy.remove("deleted");
        copy.remove("splitImageUrl");
        // 资源位的读侧归一：0 是「解绑」哨兵，不能原样写进主表变成一个指不到资产的外键值（见 SnapshotMerge）。
        if (copy.get("splitImageAssetId") instanceof Number n && n.longValue() <= 0L) {
            copy.remove("splitImageAssetId");
        }
        copy.remove("loginBackgroundType");
        copy.remove("loginBackgroundValue");
        copy.remove("logoLightUrl");
        copy.remove("logoDarkUrl");
        copy.remove("platformName");
        copy.remove("slogan");
        copy.remove("copyrightText");
        copy.remove("footerLinks");
        LoginPageConfigEntity entity = JsonUtils.convert(copy, LoginPageConfigEntity.class);
        if (entity == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "登录页配置快照解析失败");
        }
        entity.setId(null);
        entity.setTenantId(tenantId);
        entity.setUpdatedBy(SecurityUtils.currentUsername());
        entity.setStatus("ACTIVE");
        return entity;
    }

    public static String normalizePageType(String pageType) {
        String type = pageType == null || pageType.isBlank() ? "LOGIN" : pageType.trim().toUpperCase();
        if (!PAGE_TYPES.contains(type)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "不支持的页面类型: " + pageType);
        }
        return type;
    }

    private void audit(Long tenantId, String action, String detail) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.BRAND)
                .eventType(action)
                .action(action)
                .targetType("LOGIN_PAGE_CONFIG")
                .targetId(String.valueOf(tenantId))
                .targetName(detail)
                .build());
    }
}

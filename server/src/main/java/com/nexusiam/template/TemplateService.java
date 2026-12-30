package com.nexusiam.template;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.fasterxml.jackson.core.type.TypeReference;
import com.nexusiam.asset.AssetService;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.brand.impl.BrandService;
import com.nexusiam.brand.impl.entity.BrandConfigEntity;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.i18n.I18nService;
import com.nexusiam.template.entity.MsgTemplateEntity;
import com.nexusiam.template.entity.MsgTemplateI18nEntity;
import com.nexusiam.template.entity.MsgTemplateVersionEntity;
import com.nexusiam.template.mapper.MsgTemplateI18nMapper;
import com.nexusiam.template.mapper.MsgTemplateMapper;
import com.nexusiam.template.mapper.MsgTemplateVersionMapper;
import com.nexusiam.template.render.TemplateRenderer;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.time.Year;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 消息模板中心：四渠道 CRUD、多语言版本、版本历史与回滚、渲染（品牌联动）、内置模板种子。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class TemplateService {

    public static final List<String> CHANNELS = List.of("EMAIL", "SMS", "INBOX", "WEBHOOK");

    /**
     * {@link #renderTemplate} 在渲染前自动注入的变量名，顺序即控制台占位符插入器里的顺序。
     *
     * <p>调用方传入的变量在它们<b>之后</b> putAll，因此同名时以调用方为准——
     * 为某封邮件指定不同平台名时传入 {@code platformName} 即可，无需修改品牌配置。</p>
     *
     * <p>这份清单只覆盖每个模板都可取得的变量。每个模板自行声明的变量存在
     * {@code nxi_msg_template.variables} 里，随场景而变（例如治理模板的 {@code reviewUrl}），
     * 由控制台直接读模板行，不在此处枚举。</p>
     */
    public static final List<String> AUTO_INJECTED_VARIABLES = List.of(
            "platformName", "companyName", "logoUrl", "primaryColor",
            "copyright", "currentYear", "baseUrl", "unsubscribeUrl");

    private final MsgTemplateMapper templateMapper;
    private final MsgTemplateI18nMapper i18nMapper;
    private final MsgTemplateVersionMapper versionMapper;
    private final BrandService brandService;
    private final AssetService assetService;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;

    @Value("${nexusiam.base-url:http://localhost:8080}")
    private String baseUrl;

    /**
     * 控制台对外地址。邮件 / 短信 / Webhook 里的链接必须是绝对地址：收件人在浏览器之外打开，
     * 相对路径无从解析。站内信不走这里，前端按自己的源解析相对路径。
     */
    @Value("${nexusiam.frontend.console-url:http://localhost:5173}")
    private String consoleUrl;

    /** 承载控制台路由的模板变量名，渲染前统一补成绝对地址。 */
    private static final List<String> CONSOLE_LINK_KEYS =
            List.of("consoleUrl", "actionUrl", "linkUrl", "link", "reviewUrl");

    @Data
    @Schema(description = "模板保存请求")
    public static class SaveRequest {
        private Long id;
        @NotBlank
        private String code;
        @NotBlank
        private String name;
        @NotBlank
        private String channel;
        @NotBlank
        private String scene;
        private String subjectTemplate;
        private String contentTemplate;
        private List<Map<String, Object>> blocks;
        private String contentType;
        @Schema(description = "VISUAL/SOURCE")
        private String editorMode;
        private List<Map<String, Object>> variables;
        private String defaultLocale;
        private Integer inheritBrand;
        private Integer footerEnabled;
        private Integer unsubscribeEnabled;
        private String smsSignName;
        private String smsTplId;
        private String changeNote;
    }

    @Data
    @Builder
    @Schema(description = "渲染产物")
    public static class RenderedMessage {
        private Long templateId;
        private String code;
        private String channel;
        private String scene;
        private String locale;
        private String subject;
        private String content;
        private String contentType;
        private String smsSignName;
        private String smsTplId;
        private Integer unsubscribeEnabled;
        @Schema(description = "最终参与渲染的变量（含品牌自动注入）")
        private Map<String, Object> variables;
    }

    // ============================== CRUD ==============================

    public PageResult<MsgTemplateEntity> page(Long tenantId, String channel, String scene, PageQuery query) {
        LambdaQueryWrapper<MsgTemplateEntity> wrapper = new LambdaQueryWrapper<MsgTemplateEntity>()
                .and(w -> w.eq(MsgTemplateEntity::getTenantId, tenantId)
                        .or().eq(MsgTemplateEntity::getTenantId, 0L))
                .eq(channel != null && !channel.isBlank(), MsgTemplateEntity::getChannel, channel)
                .eq(scene != null && !scene.isBlank(), MsgTemplateEntity::getScene, scene)
                .orderByDesc(MsgTemplateEntity::getUpdatedAt);
        if (query.getKeyword() != null) {
            wrapper.and(w -> w.like(MsgTemplateEntity::getCode, query.getKeyword())
                    .or().like(MsgTemplateEntity::getName, query.getKeyword()));
        }
        IPage<MsgTemplateEntity> page = templateMapper.selectPage(
                Page.of(query.getPageNum(), query.getPageSize()), wrapper);
        return PageResult.of(page.getRecords(), page.getTotal(), page.getCurrent(), page.getSize());
    }

    public MsgTemplateEntity require(Long tenantId, Long id) {
        MsgTemplateEntity entity = templateMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.TEMPLATE_NOT_FOUND, "模板不存在");
        }
        if (!entity.getTenantId().equals(tenantId) && !entity.getTenantId().equals(0L)
                && !SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN);
        }
        return entity;
    }

    /** 先租户级，回退平台级（tenant_id=0）。 */
    public MsgTemplateEntity findByCode(Long tenantId, String code) {
        MsgTemplateEntity entity = templateMapper.selectOne(new LambdaQueryWrapper<MsgTemplateEntity>()
                .eq(MsgTemplateEntity::getTenantId, tenantId)
                .eq(MsgTemplateEntity::getCode, code)
                .last("LIMIT 1"));
        if (entity == null && tenantId != null && tenantId != 0L) {
            entity = templateMapper.selectOne(new LambdaQueryWrapper<MsgTemplateEntity>()
                    .eq(MsgTemplateEntity::getTenantId, 0L)
                    .eq(MsgTemplateEntity::getCode, code)
                    .last("LIMIT 1"));
        }
        return entity;
    }

    @Transactional
    public MsgTemplateEntity save(Long tenantId, SaveRequest request) {
        if (!CHANNELS.contains(request.getChannel().toUpperCase())) {
            throw new BizException(ErrorCode.BAD_REQUEST, "不支持的渠道: " + request.getChannel());
        }
        if (!TemplateSeedData.SCENES.contains(request.getScene().toUpperCase())) {
            throw new BizException(ErrorCode.BAD_REQUEST, "不支持的场景: " + request.getScene());
        }
        MsgTemplateEntity entity = request.getId() == null ? null : require(tenantId, request.getId());
        boolean create = entity == null;
        if (create) {
            MsgTemplateEntity exists = findByCode(tenantId, request.getCode());
            if (exists != null && exists.getTenantId().equals(tenantId)) {
                throw new BizException(ErrorCode.CONFLICT, "模板编码已存在: " + request.getCode());
            }
            entity = new MsgTemplateEntity();
            entity.setTenantId(tenantId);
            entity.setCode(request.getCode().trim());
            entity.setCurrentVersion(1);
            entity.setSystemBuiltin(0);
            entity.setCreatedBy(SecurityUtils.currentUsername());
        } else {
            guardBuiltin(entity);
            // require() 放行 tenant_id=0 是为了「读得到平台模板」，不是「改得动平台模板」。
            // 更新分支必须保留 delete() 那道租户相等校验，否则任一租户管理员都能改写平台级非内置模板
            // 的内容，所有未自建同 code 模板的租户随之变化。
            if (!entity.getTenantId().equals(tenantId)) {
                throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                        "平台级模板不可修改，可新建同 code 的租户模板覆盖");
            }
        }
        entity.setName(request.getName());
        entity.setChannel(request.getChannel().toUpperCase());
        entity.setScene(request.getScene().toUpperCase());
        entity.setSubjectTemplate(request.getSubjectTemplate());
        entity.setContentTemplate(request.getContentTemplate() == null ? "" : request.getContentTemplate());
        entity.setBlocksJson(request.getBlocks() == null || request.getBlocks().isEmpty()
                ? null : JsonUtils.toJson(request.getBlocks()));
        entity.setContentType(request.getContentType() == null ? "HTML" : request.getContentType().toUpperCase());
        entity.setEditorMode(request.getEditorMode() == null ? "VISUAL" : request.getEditorMode().toUpperCase());
        entity.setVariables(request.getVariables() == null ? null : JsonUtils.toJson(request.getVariables()));
        entity.setDefaultLocale(request.getDefaultLocale() == null ? "zh-CN" : request.getDefaultLocale());
        entity.setInheritBrand(request.getInheritBrand() == null ? 1 : request.getInheritBrand());
        entity.setFooterEnabled(request.getFooterEnabled() == null ? 1 : request.getFooterEnabled());
        entity.setUnsubscribeEnabled(request.getUnsubscribeEnabled() == null ? 0 : request.getUnsubscribeEnabled());
        entity.setSmsSignName(request.getSmsSignName());
        entity.setSmsTplId(request.getSmsTplId());
        entity.setStatus("ACTIVE");
        entity.setUpdatedBy(SecurityUtils.currentUsername());

        if (create) {
            templateMapper.insert(entity);
            recordVersion(entity, entity.getDefaultLocale(), request.getChangeNote() == null ? "初始版本" : request.getChangeNote());
        } else {
            entity.setCurrentVersion(entity.getCurrentVersion() == null ? 1 : entity.getCurrentVersion() + 1);
            templateMapper.updateById(entity);
            recordVersion(entity, entity.getDefaultLocale(), request.getChangeNote());
        }
        audit(tenantId, create ? "template.create" : "template.update", entity);
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.TEMPLATE_UPDATED, tenantId)
                .with("templateCode", entity.getCode())
                .with("channel", entity.getChannel())
                .with("version", entity.getCurrentVersion()));
        return entity;
    }

    public void delete(Long tenantId, Long id) {
        MsgTemplateEntity entity = require(tenantId, id);
        guardBuiltin(entity);
        if (!entity.getTenantId().equals(tenantId)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "平台内置模板不可删除，可新建同 code 的租户模板覆盖");
        }
        templateMapper.deleteById(id);
        i18nMapper.delete(new LambdaQueryWrapper<MsgTemplateI18nEntity>()
                .eq(MsgTemplateI18nEntity::getTemplateId, id));
        audit(tenantId, "template.delete", entity);
    }

    private void guardBuiltin(MsgTemplateEntity entity) {
        if (entity.getSystemBuiltin() != null && entity.getSystemBuiltin() == 1
                && entity.getTenantId() == 0L && !SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "平台内置模板仅平台管理员可修改");
        }
    }

    // ============================== 多语言版本 ==============================

    public List<MsgTemplateI18nEntity> listI18n(Long tenantId, Long templateId) {
        MsgTemplateEntity template = require(tenantId, templateId);
        return i18nMapper.selectList(new LambdaQueryWrapper<MsgTemplateI18nEntity>()
                .eq(MsgTemplateI18nEntity::getTemplateId, template.getId())
                .orderByAsc(MsgTemplateI18nEntity::getLocale));
    }

    @Transactional
    public MsgTemplateI18nEntity saveI18n(Long tenantId, Long templateId, String locale,
                                          String subjectTemplate, String contentTemplate,
                                          List<Map<String, Object>> blocks, String changeNote) {
        MsgTemplateEntity template = require(tenantId, templateId);
        MsgTemplateI18nEntity entity = i18nMapper.selectOne(new LambdaQueryWrapper<MsgTemplateI18nEntity>()
                .eq(MsgTemplateI18nEntity::getTemplateId, template.getId())
                .eq(MsgTemplateI18nEntity::getLocale, locale)
                .last("LIMIT 1"));
        boolean create = entity == null;
        if (create) {
            entity = new MsgTemplateI18nEntity();
            entity.setTenantId(template.getTenantId());
            entity.setTemplateId(template.getId());
            entity.setLocale(locale);
            entity.setCurrentVersion(1);
            entity.setStatus("ACTIVE");
        } else {
            entity.setCurrentVersion(entity.getCurrentVersion() == null ? 1 : entity.getCurrentVersion() + 1);
        }
        entity.setSubjectTemplate(subjectTemplate);
        entity.setContentTemplate(contentTemplate == null ? "" : contentTemplate);
        entity.setBlocksJson(blocks == null || blocks.isEmpty() ? null : JsonUtils.toJson(blocks));
        if (create) {
            i18nMapper.insert(entity);
        } else {
            i18nMapper.updateById(entity);
        }
        MsgTemplateVersionEntity version = new MsgTemplateVersionEntity();
        version.setTenantId(template.getTenantId());
        version.setTemplateId(template.getId());
        version.setLocale(locale);
        version.setVersion(entity.getCurrentVersion());
        version.setSubjectTemplate(entity.getSubjectTemplate());
        version.setContentTemplate(entity.getContentTemplate());
        version.setBlocksJson(entity.getBlocksJson());
        version.setChangeNote(changeNote == null ? (create ? "新增语言版本" : "更新语言版本") : changeNote);
        version.setCreatedBy(SecurityUtils.currentUsername());
        versionMapper.insert(version);
        audit(tenantId, "template.i18n.save", template);
        return entity;
    }

    public void deleteI18n(Long tenantId, Long i18nId) {
        MsgTemplateI18nEntity entity = i18nMapper.selectById(i18nId);
        if (entity == null) {
            throw new BizException(ErrorCode.TEMPLATE_NOT_FOUND, "语言版本不存在");
        }
        MsgTemplateEntity template = require(tenantId, entity.getTemplateId());
        if (entity.getLocale().equals(template.getDefaultLocale())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "默认语言版本不可删除");
        }
        i18nMapper.deleteById(i18nId);
        audit(tenantId, "template.i18n.delete", template);
    }

    // ============================== 版本历史与回滚 ==============================

    private void recordVersion(MsgTemplateEntity entity, String locale, String changeNote) {
        MsgTemplateVersionEntity version = new MsgTemplateVersionEntity();
        version.setTenantId(entity.getTenantId());
        version.setTemplateId(entity.getId());
        version.setLocale(locale == null ? entity.getDefaultLocale() : locale);
        version.setVersion(entity.getCurrentVersion());
        version.setSubjectTemplate(entity.getSubjectTemplate());
        version.setContentTemplate(entity.getContentTemplate());
        version.setBlocksJson(entity.getBlocksJson());
        version.setChangeNote(changeNote);
        version.setCreatedBy(SecurityUtils.currentUsername());
        versionMapper.insert(version);
    }

    public PageResult<MsgTemplateVersionEntity> versions(Long tenantId, Long templateId, String locale, PageQuery query) {
        require(tenantId, templateId);
        IPage<MsgTemplateVersionEntity> page = versionMapper.selectPage(
                Page.of(query.getPageNum(), query.getPageSize()),
                new LambdaQueryWrapper<MsgTemplateVersionEntity>()
                        .eq(MsgTemplateVersionEntity::getTemplateId, templateId)
                        .eq(locale != null && !locale.isBlank(), MsgTemplateVersionEntity::getLocale, locale)
                        .orderByDesc(MsgTemplateVersionEntity::getVersion));
        return PageResult.of(page.getRecords(), page.getTotal(), page.getCurrent(), page.getSize());
    }

    @Transactional
    public void rollback(Long tenantId, Long templateId, Long versionId) {
        MsgTemplateEntity template = require(tenantId, templateId);
        MsgTemplateVersionEntity version = versionMapper.selectById(versionId);
        if (version == null || !version.getTemplateId().equals(template.getId())) {
            throw new BizException(ErrorCode.TEMPLATE_NOT_FOUND, "模板版本不存在");
        }
        boolean isDefaultLocale = version.getLocale() == null
                || version.getLocale().equals(template.getDefaultLocale());
        if (isDefaultLocale) {
            guardBuiltin(template);
            template.setSubjectTemplate(version.getSubjectTemplate());
            template.setContentTemplate(version.getContentTemplate());
            template.setBlocksJson(version.getBlocksJson());
            template.setCurrentVersion(template.getCurrentVersion() == null ? 1 : template.getCurrentVersion() + 1);
            template.setUpdatedBy(SecurityUtils.currentUsername());
            templateMapper.updateById(template);
            recordVersion(template, template.getDefaultLocale(), "回滚到 v" + version.getVersion());
        } else {
            saveI18n(tenantId, templateId, version.getLocale(), version.getSubjectTemplate(),
                    version.getContentTemplate(),
                    JsonUtils.parse(version.getBlocksJson(), new TypeReference<>() {
                    }), "回滚到 v" + version.getVersion());
        }
        audit(tenantId, "template.rollback", template);
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.TEMPLATE_UPDATED, tenantId)
                .with("templateCode", template.getCode())
                .with("op", "rollback")
                .with("fromVersion", version.getVersion()));
    }

    // ============================== 渲染 ==============================

    /** 按模板编码渲染（含品牌变量自动注入与多语言选择），供通知服务与预览共用。 */
    public RenderedMessage renderByCode(Long tenantId, String code, String locale, Map<String, Object> variables) {
        MsgTemplateEntity template = findByCode(tenantId == null ? 0L : tenantId, code);
        if (template == null) {
            throw new BizException(ErrorCode.TEMPLATE_NOT_FOUND, "消息模板不存在: " + code);
        }
        return renderTemplate(tenantId == null ? 0L : tenantId, template, locale, variables);
    }

    public RenderedMessage renderById(Long tenantId, Long templateId, String locale, Map<String, Object> variables) {
        return renderTemplate(tenantId, require(tenantId, templateId), locale, variables);
    }

    public RenderedMessage renderTemplate(Long tenantId, MsgTemplateEntity template,
                                          String locale, Map<String, Object> variables) {
        LocaleContent content = selectLocaleContent(template, locale);
        BrandConfigEntity brand = brandService.effective(template.getTenantId() == 0L ? tenantId : template.getTenantId());

        Map<String, Object> vars = new LinkedHashMap<>();
        vars.put("platformName", brand.getPlatformName());
        vars.put("companyName", brandService.tenantDisplayName(brand.getTenantId()));
        vars.put("logoUrl", assetService.urlOf(brand.getEmailLogoAssetId()) != null
                ? assetService.urlOf(brand.getEmailLogoAssetId())
                : assetService.urlOf(brand.getLogoLightAssetId()));
        vars.put("primaryColor", brand.getPrimaryColor());
        vars.put("copyright", brand.getCopyrightText());
        vars.put("currentYear", String.valueOf(Year.now().getValue()));
        vars.put("baseUrl", baseUrl);
        vars.put("unsubscribeUrl", baseUrl + "/unsubscribe?tenantId=" + brand.getTenantId()
                + "&code=" + template.getCode());
        if (variables != null) {
            vars.putAll(variables);
        }
        absolutizeConsoleLinks(template.getChannel(), vars);
        absolutizeLogoUrl(template.getChannel(), vars);

        TemplateRenderer.RenderResult rendered = TemplateRenderer.render(TemplateRenderer.RenderRequest.builder()
                .channel(template.getChannel())
                .contentType(content.contentType(template))
                .editorMode(template.getEditorMode())
                .contentTemplate(content.content())
                .blocksJson(content.blocksJson())
                .subjectTemplate(content.subject())
                .variables(vars)
                .inheritBrand(on(template.getInheritBrand()))
                .footerEnabled(on(template.getFooterEnabled()))
                .unsubscribeEnabled(on(template.getUnsubscribeEnabled()))
                .platformName(brand.getPlatformName())
                .tenantName(brandService.tenantDisplayName(brand.getTenantId()))
                .logoUrl((String) vars.get("logoUrl"))
                .primaryColor(brand.getPrimaryColor())
                .copyrightText(brand.getCopyrightText())
                .currentYear(String.valueOf(Year.now().getValue()))
                .unsubscribeUrl((String) vars.get("unsubscribeUrl"))
                .build());

        return RenderedMessage.builder()
                .templateId(template.getId())
                .code(template.getCode())
                .channel(template.getChannel())
                .scene(template.getScene())
                .locale(content.locale())
                .subject(rendered.getSubject())
                .content(rendered.getContent())
                .contentType(content.contentType(template))
                .smsSignName(template.getSmsSignName())
                .smsTplId(template.getSmsTplId())
                .unsubscribeEnabled(template.getUnsubscribeEnabled())
                .variables(vars)
                .build();
    }

    /**
     * 把控制台相对路由补成绝对地址。
     *
     * <p>只修改以 {@code /} 开头的值：{@code PushAuthService} 之类的调用方会自行拼好 {@code baseUrl}，
     * 已是绝对地址的再套一层会得到 {@code http://host/http://host/...}。站内信渠道整体跳过——
     * 前端按当前源解析相对路径，写死域名会在更换域名或经网关时指向错误地址。</p>
     */
    private void absolutizeConsoleLinks(String channel, Map<String, Object> vars) {
        if ("INBOX".equalsIgnoreCase(channel)) {
            return;
        }
        String base = consoleUrl == null ? "" : consoleUrl.trim().replaceAll("/+$", "");
        if (base.isEmpty()) {
            return;
        }
        for (String key : CONSOLE_LINK_KEYS) {
            if (vars.get(key) instanceof String path && path.startsWith("/")) {
                vars.put(key, base + path);
            }
        }
    }

    /**
     * 把邮件里的品牌图地址补成绝对地址。
     *
     * <p>与 {@link #absolutizeConsoleLinks} 同一理由，只是变量不在一起：邮件客户端没有浏览器的
     * 「当前源」，而 {@code AssetService.urlOf} 给出的是永久代理路径 {@code /api/v1/assets/raw/…}，
     * 相对路径在浏览器里可显示，在 Gmail、Outlook 里则无法加载。不补全时，
     * 修复图片过期问题会同时破坏邮件签名档的 Logo。</p>
     *
     * <p>补的是 {@code nexusiam.base-url}（与 {@code unsubscribeUrl} 同源）而不是控制台地址：
     * 该路径由服务端自身提供。站内信整体跳过（前端按自己的源解析），已带主机的原样保留
     * （调用方自行传入的图片、上游 IdP 的 CDN 地址）。</p>
     */
    private void absolutizeLogoUrl(String channel, Map<String, Object> vars) {
        if ("INBOX".equalsIgnoreCase(channel)) {
            return;
        }
        String base = baseUrl == null ? "" : baseUrl.trim().replaceAll("/+$", "");
        if (base.isEmpty()) {
            return;
        }
        if (vars.get("logoUrl") instanceof String path && path.startsWith("/")) {
            vars.put("logoUrl", base + path);
        }
    }

    private record LocaleContent(String locale, String subject, String content, String blocksJson) {
        String contentType(MsgTemplateEntity template) {
            return template.getContentType();
        }
    }

    /** 多语言选择：请求 locale → 回退候选（zh-CN/en-US）→ 模板默认语言。 */
    private LocaleContent selectLocaleContent(MsgTemplateEntity template, String requestedLocale) {
        List<MsgTemplateI18nEntity> i18nRows = i18nMapper.selectList(new LambdaQueryWrapper<MsgTemplateI18nEntity>()
                .eq(MsgTemplateI18nEntity::getTemplateId, template.getId()));
        Map<String, MsgTemplateI18nEntity> byLocale = new LinkedHashMap<>();
        i18nRows.forEach(row -> byLocale.put(row.getLocale(), row));
        for (String candidate : I18nService.localeCandidates(requestedLocale)) {
            MsgTemplateI18nEntity row = byLocale.get(candidate);
            if (row != null) {
                return new LocaleContent(candidate,
                        row.getSubjectTemplate() == null ? template.getSubjectTemplate() : row.getSubjectTemplate(),
                        row.getContentTemplate(),
                        row.getBlocksJson() == null ? template.getBlocksJson() : row.getBlocksJson());
            }
        }
        return new LocaleContent(template.getDefaultLocale(), template.getSubjectTemplate(),
                template.getContentTemplate(), template.getBlocksJson());
    }

    private static boolean on(Integer flag) {
        return flag != null && flag == 1;
    }

    // ============================== 内置模板种子 ==============================

    /** 幂等注册内置模板（tenant_id=0 平台级）：邮件 zh-CN 主版本 + en-US 语言版本。 */
    @Transactional
    public int seedIfAbsent(Long tenantId) {
        long seedTenant = tenantId == null ? 0L : tenantId;
        int seeded = 0;
        for (TemplateSeedData.SeedTemplate seed : TemplateSeedData.builtinTemplates()) {
            MsgTemplateEntity exists = templateMapper.selectOne(new LambdaQueryWrapper<MsgTemplateEntity>()
                    .eq(MsgTemplateEntity::getTenantId, seedTenant)
                    .eq(MsgTemplateEntity::getCode, seed.getCode())
                    .last("LIMIT 1"));
            if (exists != null) {
                continue;
            }
            MsgTemplateEntity entity = TemplateSeedData.toEntity(seed, seedTenant);
            entity.setSubjectTemplate(seed.getSubjectZh());
            entity.setContentTemplate(loadContent(seed.getContentZh()));
            templateMapper.insert(entity);

            MsgTemplateVersionEntity version = new MsgTemplateVersionEntity();
            version.setTenantId(seedTenant);
            version.setTemplateId(entity.getId());
            version.setLocale("zh-CN");
            version.setVersion(1);
            version.setSubjectTemplate(entity.getSubjectTemplate());
            version.setContentTemplate(entity.getContentTemplate());
            version.setChangeNote("内置模板初始化");
            version.setCreatedBy("system");
            versionMapper.insert(version);

            if (seed.getContentEn() != null) {
                MsgTemplateI18nEntity en = new MsgTemplateI18nEntity();
                en.setTenantId(seedTenant);
                en.setTemplateId(entity.getId());
                en.setLocale("en-US");
                en.setSubjectTemplate(seed.getSubjectEn());
                en.setContentTemplate(loadContent(seed.getContentEn()));
                en.setCurrentVersion(1);
                en.setStatus("ACTIVE");
                i18nMapper.insert(en);

                MsgTemplateVersionEntity enVersion = new MsgTemplateVersionEntity();
                enVersion.setTenantId(seedTenant);
                enVersion.setTemplateId(entity.getId());
                enVersion.setLocale("en-US");
                enVersion.setVersion(1);
                enVersion.setSubjectTemplate(en.getSubjectTemplate());
                enVersion.setContentTemplate(en.getContentTemplate());
                enVersion.setChangeNote("内置模板初始化");
                enVersion.setCreatedBy("system");
                versionMapper.insert(enVersion);
            }
            seeded++;
        }
        if (seeded > 0) {
            log.info("seeded {} builtin message templates for tenant {}", seeded, seedTenant);
        }
        return seeded;
    }

    private String loadContent(String source) {
        if (source == null) {
            return "";
        }
        if (!source.startsWith("classpath:")) {
            return source;
        }
        try {
            ClassPathResource resource = new ClassPathResource(source.substring("classpath:".length()));
            return resource.getContentAsString(StandardCharsets.UTF_8);
        } catch (Exception e) {
            log.warn("load builtin template {} failed: {}", source, e.getMessage());
            return "";
        }
    }

    private void audit(Long tenantId, String action, MsgTemplateEntity entity) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.TEMPLATE)
                .eventType(action)
                .action(action)
                .targetType("MSG_TEMPLATE")
                .targetId(String.valueOf(entity.getId()))
                .targetName(entity.getCode())
                .detail(Map.of("channel", String.valueOf(entity.getChannel()),
                        "scene", String.valueOf(entity.getScene())))
                .build());
    }
}

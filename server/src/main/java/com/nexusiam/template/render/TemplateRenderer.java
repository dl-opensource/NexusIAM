package com.nexusiam.template.render;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import lombok.Builder;
import lombok.Data;
import lombok.extern.slf4j.Slf4j;
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.context.Context;
import org.thymeleaf.templatemode.TemplateMode;
import org.thymeleaf.templateresolver.StringTemplateResolver;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 模板渲染引擎：
 * <ol>
 *   <li>VISUAL 模式下 blocks_json 先渲染为内层 HTML；SOURCE 模式直接使用 content_template</li>
 *   <li>SOURCE 模式下 Thymeleaf 先处理标签内表达式（th:*、[[${...}]]）</li>
 *   <li>最后做 {{var}} 与标签外的 ${var} 占位符替换——变量值不参与模板语法解析</li>
 *   <li>邮件渠道且 inherit_brand 时套品牌外壳（Logo/主题色/页脚/退订）</li>
 * </ol>
 */
@Slf4j
public final class TemplateRenderer {

    private static final TemplateEngine HTML_ENGINE = htmlEngine();
    private static final TemplateEngine TEXT_ENGINE = textEngine();

    private TemplateRenderer() {
    }

    @Data
    @Builder
    public static class RenderRequest {
        private String channel;
        private String contentType;
        private String editorMode;
        private String contentTemplate;
        private String blocksJson;
        private String subjectTemplate;
        @Builder.Default
        private Map<String, Object> variables = new LinkedHashMap<>();
        private boolean inheritBrand;
        private boolean footerEnabled;
        private boolean unsubscribeEnabled;
        // 品牌上下文
        private String platformName;
        private String tenantName;
        private String logoUrl;
        private String primaryColor;
        private String copyrightText;
        private String currentYear;
        private String unsubscribeUrl;
    }

    @Data
    @Builder
    public static class RenderResult {
        private String subject;
        private String content;
    }

    public static RenderResult render(RenderRequest request) {
        Map<String, Object> vars = request.getVariables() == null
                ? new LinkedHashMap<>() : request.getVariables();
        String subject = renderSubject(request.getSubjectTemplate(), vars);
        String content = renderContent(request, vars);
        return RenderResult.builder().subject(subject).content(content).build();
    }

    public static String renderSubject(String subjectTemplate, Map<String, Object> vars) {
        if (subjectTemplate == null || subjectTemplate.isBlank()) {
            return null;
        }
        return PlaceholderResolver.resolve(subjectTemplate, vars);
    }

    public static String renderContent(RenderRequest request, Map<String, Object> vars) {
        boolean html = request.getContentType() == null || "HTML".equalsIgnoreCase(request.getContentType())
                || "CARD".equalsIgnoreCase(request.getContentType());
        boolean visual = !"SOURCE".equalsIgnoreCase(request.getEditorMode())
                && request.getBlocksJson() != null && !request.getBlocksJson().isBlank()
                && !"[]".equals(request.getBlocksJson().trim());

        String inner;
        if (visual) {
            /*
             * 可视化区块的契约是「区块字段里的 {{var}} 由 BlockRenderer 替换」（见 BlockRenderer 类注释），
             * Thymeleaf 不参与这条路径：BlockRenderer 的输出里已带变量值，再交给表达式引擎
             * 等于把用户可控的值（昵称、User-Agent 派生的设备名、IP）当模板语法解析，
             * 而 SpEL 的 T() 可以直接反射执行命令。th:* / [[${...}]] 只在 SOURCE 模式下有效。
             */
            inner = BlockRenderer.render(request.getBlocksJson(), vars, request.getPrimaryColor());
            inner = PlaceholderResolver.resolve(inner, vars, html ? PlaceholderResolver::escapeHtml : null);
        } else {
            String source = request.getContentTemplate() == null ? "" : request.getContentTemplate();
            /*
             * 顺序必须相反：先让 Thymeleaf 解析作者写的原文，再做占位符替换。
             * 若先替换、再用替换结果判断是否执行 Thymeleaf，变量值里只要带
             * [[${...}]] 或 th:，一个纯静态模板就会被当作表达式求值，构成同样的远程代码执行。
             * 值不得被当作模板语法解析，因此只能在最后一步作为纯文本填入。
             *
             * 代价是 th:attr="{{var}}" 这种把自有占位符写进 Thymeleaf 属性的写法不再可用
             * （引擎会在替换之前报表达式非法）；按文档应写 th:attr="${var}"，两种写法
             * 在本仓的种子模板与前端示例里均未出现。
             */
            if (source.contains("th:") || source.contains("[[") || source.contains("[(")) {
                source = thymeleaf(source, vars, html ? TemplateMode.HTML : TemplateMode.TEXT);
            }
            inner = PlaceholderResolver.resolve(source, vars, html ? PlaceholderResolver::escapeHtml : null);
        }

        boolean email = request.getChannel() == null || "EMAIL".equalsIgnoreCase(request.getChannel());
        if (email && html && request.isInheritBrand()) {
            inner = BrandShellRenderer.render(BrandShellRenderer.ShellInput.builder()
                    .logoUrl(request.getLogoUrl())
                    .platformName(request.getPlatformName())
                    .tenantName(request.getTenantName())
                    .primaryColor(request.getPrimaryColor())
                    .innerHtml(inner)
                    .footerEnabled(request.isFooterEnabled())
                    .copyrightText(request.getCopyrightText())
                    .currentYear(request.getCurrentYear())
                    .unsubscribeEnabled(request.isUnsubscribeEnabled())
                    .unsubscribeUrl(request.getUnsubscribeUrl())
                    .build());
        }
        return inner;
    }

    private static String thymeleaf(String template, Map<String, Object> vars, TemplateMode mode) {
        try {
            TemplateEngine engine = mode == TemplateMode.TEXT ? TEXT_ENGINE : HTML_ENGINE;
            Context context = new Context();
            context.setVariables(vars);
            return engine.process(template, context);
        } catch (Exception e) {
            log.warn("thymeleaf render failed: {}", e.getMessage());
            throw new BizException(ErrorCode.TEMPLATE_RENDER_FAILED, "模板渲染失败: " + e.getMessage(), e);
        }
    }

    private static TemplateEngine htmlEngine() {
        StringTemplateResolver resolver = new StringTemplateResolver();
        resolver.setTemplateMode(TemplateMode.HTML);
        resolver.setCacheable(false);
        TemplateEngine engine = new TemplateEngine();
        engine.setTemplateResolver(resolver);
        return engine;
    }

    private static TemplateEngine textEngine() {
        StringTemplateResolver resolver = new StringTemplateResolver();
        resolver.setTemplateMode(TemplateMode.TEXT);
        resolver.setCacheable(false);
        TemplateEngine engine = new TemplateEngine();
        engine.setTemplateResolver(resolver);
        return engine;
    }
}

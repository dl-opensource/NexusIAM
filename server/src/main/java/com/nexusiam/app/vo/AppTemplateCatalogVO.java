package com.nexusiam.app.vo;

import com.nexusiam.app.catalog.AppTemplateCatalog;
import com.nexusiam.app.catalog.AppTemplateCatalog.AppTemplate;
import com.nexusiam.app.catalog.AppTemplateCatalog.Archetype;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Data
@Schema(description = "应用接入模板目录：接入形态预设 + 具名应用模板")
public class AppTemplateCatalogVO {

    @Schema(description = "接入形态预设，配置取值全部由后端担保；不知道选哪个具名应用时按形态选")
    private List<Preset> archetypes;

    @Schema(description = "具名应用模板，按 category 归节；配置已从所属形态摊平，可直接预填表单")
    private List<TemplateGroup> templates;

    @Data
    @Schema(description = "一种接入形态的预设配置")
    public static class Preset {

        @Schema(description = "形态编码", example = "SPA_PKCE")
        private String code;

        @Schema(description = "中文显示名", example = "单页应用（浏览器）")
        private String name;

        private String description;

        @Schema(description = "协议", example = "OIDC")
        private String protocol;

        @Schema(description = "授权类型；为空表示该协议不读这个键")
        private List<String> grantTypes;

        @Schema(description = "允许的 scope；为空表示不写这个键、由后端取默认值")
        private List<String> scopes;

        @Schema(description = "客户端认证方式；为空表示该协议不读这个键")
        private List<String> clientAuthenticationMethods;

        @Schema(description = "是否强制 PKCE；null 表示该协议不读这个键")
        private Boolean requireProofKey;

        @Schema(description = "是否要求同意页；null 表示该协议不读这个键")
        private Boolean requireAuthorizationConsent;

        @Schema(description = "选了这个形态之后必须知道的后果")
        private List<String> notes;
    }

    @Data
    @Schema(description = "一个具名应用模板")
    public static class Template {

        @Schema(description = "模板编码", example = "grafana")
        private String code;

        private String name;

        private String description;

        @Schema(description = "所属接入形态编码", example = "WEB_SERVER")
        private String archetype;

        @Schema(description = "所属形态的中文名，供界面直接显示", example = "服务端 Web 应用")
        private String archetypeName;

        @Schema(description = "回调地址线索，带 {host} 占位符。需按应用官方文档核对，"
                + "界面只作参考展示、不自动写入回调白名单")
        private List<String> redirectUriHints;

        @Schema(description = "接入该应用时的注意事项")
        private List<String> notes;

        private String protocol;

        private List<String> grantTypes;

        private List<String> scopes;

        private List<String> clientAuthenticationMethods;

        private Boolean requireProofKey;

        private Boolean requireAuthorizationConsent;
    }

    @Data
    @Schema(description = "一组同场景的模板")
    public static class TemplateGroup {

        @Schema(description = "场景分类", example = "运维监控")
        private String category;

        private List<Template> items;
    }

    /**
     * 把目录摊平成控制台要的形状：模板按 {@code category} 归节、顺序沿用目录本身，
     * 并把所属形态的配置复制进每条模板。复制在服务端做一次，控制台无需再维护一份形态查找逻辑。
     * 分组与摊平的理由同 {@code OidcClaimCatalogVO}。
     */
    public static AppTemplateCatalogVO of(List<Archetype> archetypes, List<AppTemplate> templates) {
        AppTemplateCatalogVO vo = new AppTemplateCatalogVO();
        vo.setArchetypes(archetypes.stream().map(AppTemplateCatalogVO::preset).toList());
        Map<String, List<Template>> grouped = new LinkedHashMap<>();
        for (AppTemplate template : templates) {
            grouped.computeIfAbsent(template.category(), key -> new ArrayList<>()).add(template(template));
        }
        List<TemplateGroup> groups = new ArrayList<>(grouped.size());
        grouped.forEach((category, items) -> {
            TemplateGroup group = new TemplateGroup();
            group.setCategory(category);
            group.setItems(items);
            groups.add(group);
        });
        vo.setTemplates(groups);
        return vo;
    }

    private static Preset preset(Archetype archetype) {
        Preset preset = new Preset();
        preset.setCode(archetype.code());
        preset.setName(archetype.name());
        preset.setDescription(archetype.description());
        preset.setProtocol(archetype.protocol());
        preset.setGrantTypes(archetype.grantTypes());
        preset.setScopes(archetype.scopes());
        preset.setClientAuthenticationMethods(archetype.clientAuthenticationMethods());
        preset.setRequireProofKey(archetype.requireProofKey());
        preset.setRequireAuthorizationConsent(archetype.requireAuthorizationConsent());
        preset.setNotes(archetype.notes());
        return preset;
    }

    private static Template template(AppTemplate source) {
        Template target = new Template();
        target.setCode(source.code());
        target.setName(source.name());
        target.setDescription(source.description());
        target.setArchetype(source.archetype());
        target.setRedirectUriHints(source.redirectUriHints());
        target.setNotes(source.notes());
        Archetype archetype = AppTemplateCatalog.archetypeOf(source.archetype());
        if (archetype != null) {
            target.setArchetypeName(archetype.name());
            target.setProtocol(archetype.protocol());
            target.setGrantTypes(archetype.grantTypes());
            target.setScopes(archetype.scopes());
            target.setClientAuthenticationMethods(archetype.clientAuthenticationMethods());
            target.setRequireProofKey(archetype.requireProofKey());
            target.setRequireAuthorizationConsent(archetype.requireAuthorizationConsent());
        }
        return target;
    }
}
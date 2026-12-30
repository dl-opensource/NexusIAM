package com.nexusiam.auth;

import com.nexusiam.identity.entity.UserAttrSchemaEntity;
import com.nexusiam.identity.service.UserAttributeService;
import com.nexusiam.meta.BaseUserFields;
import com.nexusiam.meta.IamFieldOption;
import com.nexusiam.meta.IamFieldProvider;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 「品牌定制 → 注册页 → 注册字段 → 字段名」下拉框的候选来源，usage = {@value #USAGE}。
 *
 * <p>候选主要是两类，因为 extras 里的值只有两条生效的去向（见 {@link RegisterBaseFields}
 * 与 {@link RegisterService} 的 {@code splitExtras}）：</p>
 * <ol>
 *   <li>{@code nxi_user} 的资料列；</li>
 *   <li>租户定义过的扩展属性。</li>
 * </ol>
 *
 * <p>刻意不提供任意命名的第三类。第三种去向是 {@code extra.registration.fields}
 * 快照：值可接收，但用户列表、用户详情、令牌声明里都不含它，管理员配置后只能查阅 JSON。
 * 遗留配置仍然可用；新配置若要收集清单外的信息，须先在「身份管理 → 扩展属性」定义
 * 自定义属性，该属性随后出现在这里。下拉框提供一个无法写入任何列的名字，比不提供下拉框更差。</p>
 *
 * <p>username / password / email / mobile / mobileCountryCode / displayName 不在候选里：
 * 它们是 {@code RegisterRequest} 的一级字段，控制台的注册字段编辑器已将其固定为不可删除的行，
 * 再出现在「新增字段」的下拉框里会使管理员配置出重复副本。</p>
 *
 * <p>{@code invitationCode} 是唯一的例外，且是刻意保留的：它同样是一级字段，但<b>不是</b>恒定行，
 * 「本租户的注册是否需要邀请码」这一决定表达为「该行是否存在、是否勾选必填」。
 * 不提供候选项时管理员在下拉框里找不到它，邀请码功能无法启用。</p>
 */
@Component
@RequiredArgsConstructor
public class RegisterFieldProvider implements IamFieldProvider {

    static final String USAGE = "register";

    /** 与 {@code RegisterRequest.invitationCode}、{@code RegisterService.requireConfiguredFields} 的 case 同名。 */
    private static final String INVITATION_FIELD = "invitationCode";

    private final UserAttributeService attributeService;

    @Override
    public String usage() {
        return USAGE;
    }

    @Override
    public List<IamFieldOption> options(Long tenantId) {
        List<IamFieldOption> options = new ArrayList<>(RegisterBaseFields.options());
        options.add(IamFieldOption.of(INVITATION_FIELD, "注册邀请码", BaseUserFields.GROUP_ACCOUNT, "text",
                "不写入任何用户列：它是注册的准入凭据，值只留在注册快照与审计里。"
                        + "勾上必填，本租户的自助注册就必须持有效邀请码；"
                        + "邀请码本身在「身份管理 → 注册邀请码」里发放"));
        Set<String> taken = new LinkedHashSet<>(RegisterBaseFields.names());
        taken.add(INVITATION_FIELD);
        for (UserAttrSchemaEntity schema : attributeService.activeSchemas(tenantId)) {
            String key = schema.getFieldKey();
            if (key == null || !taken.add(key.trim())) {
                // 与资料列同名时只保留资料列那一行：两行同名候选的选中结果相同，
                // 但会呈现为配置错误
                continue;
            }
            options.add(IamFieldOption.custom(key.trim(), labelOf(schema), typeOf(schema.getFieldType()),
                    hintOf(schema)));
        }
        return options;
    }

    private static String labelOf(UserAttrSchemaEntity schema) {
        return schema.getFieldLabel() == null || schema.getFieldLabel().isBlank()
                ? schema.getFieldKey() : schema.getFieldLabel();
    }

    /**
     * 扩展属性的类型 → 字段目录的类型词表。
     *
     * <p>与 {@link RegisterService#attributeType} 是两套映射，因为两者回答的问题不同：
     * 后者决定门户渲染哪种控件（契约里只有七种，JSON 也用单行框接收），
     * 本方法只描述该字段的数据类型，NUMBER 在此映射为 number。</p>
     */
    private static String typeOf(String fieldType) {
        String type = fieldType == null ? "STRING" : fieldType.trim().toUpperCase(Locale.ROOT);
        return switch (type) {
            case "DATE" -> "date";
            case "ENUM" -> "select";
            case "BOOLEAN" -> "boolean";
            case "NUMBER" -> "number";
            default -> "text";
        };
    }

    private static String hintOf(UserAttrSchemaEntity schema) {
        StringBuilder hint = new StringBuilder("写入用户扩展属性 attributes.")
                .append(schema.getFieldKey())
                .append("，在「身份管理 → 扩展属性」里定义与维护");
        if (Integer.valueOf(1).equals(schema.getMasked())) {
            hint.append("；已开启脱敏，控制台里显示为掩码，也不会作为令牌声明下发");
        }
        if (Integer.valueOf(1).equals(schema.getRequired())) {
            hint.append("；该属性是必填的，即使不勾选注册页展示也会被强制加入注册表单");
        }
        return hint.toString();
    }
}

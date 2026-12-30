package com.nexusiam.identity.service;

import com.nexusiam.identity.entity.UserAttrSchemaEntity;
import com.nexusiam.meta.BaseUserFields;
import com.nexusiam.meta.IamFieldOption;
import com.nexusiam.meta.IamFieldProvider;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 用户 CSV 导入的表头词表。
 *
 * <p>名称取自 {@link UserService#IMPORT_BASE_COLUMNS}，即 {@code UserService.importRow}
 * 中 {@code get(record, …)} 实际读取的表头；中文名与分组沿用 {@link BaseUserFields}，
 * 只将命名形式改为导入器接受的 snake_case。此处另补两个 {@code nxi_user} 中不存在的列
 * （{@code org_code} 按租户组织编码解析、{@code initial_password} 涉及口令），
 * 以及导入器独有的行为：单元格留空不清空已有值、日期只接受 yyyy-MM-dd、
 * 已存在用户的状态变更须通过状态机。</p>
 *
 * <p>使用独立 usage 而不复用其它词表：表头由整份文件共用，不在清单中的表头会被作为扩展
 * 属性键，导致<b>每一行都失败</b>。字段目录先确定表头名，再由
 * {@code GET /api/v1/users/import-template} 按选中的表头生成模板。</p>
 */
@Component
@RequiredArgsConstructor
public class CsvImportFieldProvider implements IamFieldProvider {

    public static final String USAGE = "csvImport";

    /** 这两列不是 {@code nxi_user} 的列，导入器另有解释逻辑，只能在消费方这边描述。 */
    private static final Map<String, IamFieldOption> IMPORT_ONLY_COLUMNS = importOnlyColumns();

    /** 导入器对这些列有特例处理，在此显式说明。 */
    private static final Map<String, String> HINT_OVERRIDES = hintOverrides();

    private final UserAttributeService attributeService;

    @Override
    public String usage() {
        return USAGE;
    }

    @Override
    public List<IamFieldOption> options(Long tenantId) {
        List<IamFieldOption> options = new ArrayList<>();
        for (String column : UserService.IMPORT_BASE_COLUMNS) {
            options.add(describe(column));
        }
        options.addAll(attributeColumns(tenantId));
        return options;
    }

    private IamFieldOption describe(String column) {
        IamFieldOption option = IMPORT_ONLY_COLUMNS.containsKey(column)
                ? IMPORT_ONLY_COLUMNS.get(column)
                : rename(BaseUserFields.find(camelCase(column)), column);
        if (option == null) {
            // importRow 读了一个既不是 nxi_user 列、也没在这里登记的表头。此处选择报错而不是
            // 少列一项：缺项会让保存期校验连带拒绝该表头，新列只能手填。
            throw new IllegalStateException("CSV 导入表头缺少字段描述: " + column);
        }
        String hint = HINT_OVERRIDES.get(column);
        return hint == null ? option : option.withHint(hint);
    }

    private static IamFieldOption rename(IamFieldOption option, String column) {
        return option == null ? null : option.withName(column);
    }

    /** snake_case 表头 → {@code BaseUserFields} 用的 camelCase 字段名。 */
    private static String camelCase(String column) {
        StringBuilder builder = new StringBuilder(column.length());
        boolean upperNext = false;
        for (char c : column.toCharArray()) {
            if (c == '_') {
                upperNext = true;
            } else if (upperNext) {
                builder.append(Character.toUpperCase(c));
                upperNext = false;
            } else {
                builder.append(c);
            }
        }
        return builder.toString();
    }

    /**
     * 本租户已定义的扩展属性，表头名就是字段键本身。
     *
     * <p>只列已定义的：{@code importRow} 把不认识的表头按原键名收进 {@code nxi_user.attributes}，
     * 随后以「未定义的扩展字段」校验失败；表头整份文件共用，因此失败的是每一行。</p>
     */
    private List<IamFieldOption> attributeColumns(Long tenantId) {
        if (tenantId == null) {
            return List.of();
        }
        List<IamFieldOption> options = new ArrayList<>();
        for (UserAttrSchemaEntity schema : attributeService.activeSchemas(tenantId)) {
            options.add(UserAttributeService.fieldOption(schema, schema.getFieldKey(),
                    "表头名就是扩展字段键，值一律按文本读入再按字段类型转换；"
                            + "必填字段留空或键名不存在都会让该行失败"));
        }
        return options;
    }

    private static Map<String, IamFieldOption> importOnlyColumns() {
        Map<String, IamFieldOption> map = new LinkedHashMap<>();
        map.put("org_code", IamFieldOption.of("org_code", "组织编码",
                BaseUserFields.GROUP_ORG, "text",
                "按本租户的组织编码解析成主组织 ID，不是组织名也不是组织 ID；"
                        + "编码不存在该行以「组织编码不存在」失败，留空则不动该用户已有的主组织"));
        map.put("initial_password", IamFieldOption.of("initial_password", "初始口令",
                BaseUserFields.GROUP_STATE, "text",
                "新建用户时非空值作为初始口令，并要求首次登录改口令；对已存在的用户，非空值会"
                        + "直接重置其口令并要求改口令 —— 拿一份带这一列的文件做批量更新，等于给填了值的人全部改口令。"
                        + "另外只要模板里有这一列，新建的用户一律被标记为首次登录必须改口令，单元格留空也一样"));
        map.put("password_hash", IamFieldOption.of("password_hash", "存量口令哈希",
                BaseUserFields.GROUP_STATE, "text",
                "从外部身份平台迁移时填对方的哈希串，原样落库不重新哈希，"
                        + "用户带着原口令继续登录，也不要求首次改口令；弱算法会在首次登录时透明升级成当前首选算法。"
                        + "必须同时填 password_algorithm。与 initial_password 同时给值该行失败"));
        map.put("password_algorithm", IamFieldOption.of("password_algorithm", "存量口令算法",
                BaseUserFields.GROUP_STATE, "text",
                "哈希串对应的算法：bcrypt / argon2 / sm3-pbkdf2 / pbkdf2-django / pbkdf2-salt / "
                        + "md5-user-salt / sha256-salt / sha512-salt。不接受 plain —— 明文请填 initial_password。"
                        + "声明与哈希形态不一致该行当场失败，而不是导入成功后全员登不进来"));
        map.put("password_salt", IamFieldOption.of("password_salt", "存量口令盐",
                BaseUserFields.GROUP_STATE, "text",
                "外部盐。pbkdf2-salt 必填且为 base64，缺盐时校验恒为 false；"
                        + "md5/sha256/sha512-user-salt 按对方库里的原文填，无盐库留空；"
                        + "bcrypt / argon2 / sm3-pbkdf2 / pbkdf2-django 的盐已内嵌在哈希串里，留空即可"));
        return Collections.unmodifiableMap(map);
    }

    private static Map<String, String> hintOverrides() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("username", "每一行都必须有值，否则该行以「username 不能为空」失败。"
                + "同一租户内已存在该登录名时这一行按更新处理，不存在时按新建处理，不会重复建号；"
                + "它同时是更新路径下唯一被读的定位列，登录名以外的列无法修改登录名本身");
        map.put("email", "留空的单元格不会清空库里已有的邮箱；与别人的邮箱撞上时该行以唯一性校验失败");
        map.put("mobile", "留空的单元格不会清空库里已有的手机号；与别人的手机号撞上时该行以唯一性校验失败");
        map.put("birth_date", "只接受 yyyy-MM-dd，其它写法（含 2000/01/01、Excel 序列号）让该行以"
                + "「日期格式不正确」失败，而不会退化成留空");
        map.put("hire_date", "与 birth_date 一样只接受 yyyy-MM-dd；留空不会清空已有值");
        map.put("status", "新建时直接落库；已存在的用户走状态机，不允许的跃迁（例如 OFFBOARDED 改回 ACTIVE）"
                + "让该行失败，其余列的改动仍然生效");
        map.put("user_type", "落库前整体转成大写，默认 EMPLOYEE");
        map.put("gender", "库里是自由文本，没有枚举约束，写什么存什么");
        return Collections.unmodifiableMap(map);
    }
}

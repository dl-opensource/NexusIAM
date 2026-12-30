package com.nexusiam.sso.saml;

import com.nexusiam.identity.entity.UserAttrSchemaEntity;
import com.nexusiam.identity.service.UserAttributeService;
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
 * SAML SP「属性映射」里的源字段（IAM 字段）词表。
 *
 * <p>名字一律取自 {@link SamlAttributeResolver#SUPPORTED_FIELDS}，也就是
 * {@code SamlAttributeResolver.values} 里那个 switch 认得的字段；映射的<b>值</b>是 SP 侧的
 * SAML Attribute Name，由管理员按对端要求自填，不在这份词表里。
 * 拼法与 {@code nxi_user} 的列名一致的部分直接沿用 {@link BaseUserFields} 的中文名，
 * 不一致的部分（{@code phone} / {@code orgName} / {@code userId}）在 hint 里说明取的是哪一列，
 * 因为管理员照着 IAM 的用户列表找 {@code mobile} 却在下拉框里只看到 {@code phone} 时，
 * 第一反应是「这个字段没实现」。</p>
 *
 * <p>消费方 {@code SamlSpService} 早在保存时就会拒绝词表外的名字，
 * 所以这里存在的意义是让管理员在填之前就看得见可选项，而不是保存失败后去读报错。</p>
 */
@Component
@RequiredArgsConstructor
public class SamlAttributeFieldProvider implements IamFieldProvider {

    public static final String USAGE = "samlAttribute";

    /** 这些字段要么不是 {@code nxi_user} 的列，要么拼法与列名不同，{@link BaseUserFields} 里没有。 */
    private static final Map<String, IamFieldOption> SAML_ONLY_FIELDS = samlOnlyFields();

    /** 解析器对这些字段做了不显而易见的加工，不写出来管理员一定会踩。 */
    private static final Map<String, String> HINT_OVERRIDES = hintOverrides();

    private final UserAttributeService attributeService;

    @Override
    public String usage() {
        return USAGE;
    }

    @Override
    public List<IamFieldOption> options(Long tenantId) {
        List<IamFieldOption> options = new ArrayList<>();
        for (String field : SamlAttributeResolver.SUPPORTED_FIELDS) {
            options.add(describe(field));
        }
        options.addAll(attributeFields(tenantId));
        return options;
    }

    private IamFieldOption describe(String field) {
        IamFieldOption option = SAML_ONLY_FIELDS.containsKey(field)
                ? SAML_ONLY_FIELDS.get(field)
                : BaseUserFields.find(field);
        if (option == null) {
            // 走到这里说明 values 的 switch 加了一个既不是 nxi_user 列、也没在这里登记的字段。
            // 下拉框报错优于缺项：缺项意味着管理员在界面上选不到一个实际可用的字段。
            throw new IllegalStateException("SAML 属性源字段缺少描述: " + field);
        }
        String hint = HINT_OVERRIDES.get(field);
        return hint == null ? option : option.withHint(hint);
    }

    /**
     * 本租户已定义的扩展属性，源字段名是 {@code attr.<字段键>}。
     *
     * <p>只列已定义的：{@code attr.} 前缀取的是会话主体上已经带着的扩展属性，
     * 键名对不上时解析结果是「一个值都没有」，SP 侧收不到该 Attribute，
     * 既不报错也不留日志，只能靠对端的报错反推。</p>
     */
    private List<IamFieldOption> attributeFields(Long tenantId) {
        if (tenantId == null) {
            return List.of();
        }
        List<IamFieldOption> options = new ArrayList<>();
        for (UserAttrSchemaEntity schema : attributeService.activeSchemas(tenantId)) {
            options.add(UserAttributeService.fieldOption(schema,
                    SamlAttributeResolver.EXTENDED_PREFIX + schema.getFieldKey(),
                    "取自会话主体携带的扩展属性，源字段名必须带 "
                            + SamlAttributeResolver.EXTENDED_PREFIX + " 前缀；值是集合时展开成多值 Attribute"));
        }
        return options;
    }

    private static Map<String, IamFieldOption> samlOnlyFields() {
        Map<String, IamFieldOption> map = new LinkedHashMap<>();
        // phone 借用「手机号」那一列的中文名与控件类型，只把名字换成 SAML 生态惯用的拼法
        map.put("phone", borrow("mobile", "phone",
                "取的是 nxi_user.mobile 这一列，SAML 生态惯用 phone 这个拼法，库里没有叫 phone 的列；"
                        + "国家码是另一列，不会拼进来，SP 侧需要完整号码时要另外映射"));
        map.put("userId", IamFieldOption.of("userId", "用户主键", BaseUserFields.GROUP_ACCOUNT, "number",
                "IAM 里的数字主键 nxi_user.id 的十进制字符串，不是登录名也不是身份源里的外部标识；"
                        + "改名不会让它变，删号重建会"));
        map.put("tenantId", IamFieldOption.of("tenantId", "租户主键", BaseUserFields.GROUP_ACCOUNT, "number",
                "主体所属租户的数字主键"));
        map.put("tenantCode", IamFieldOption.of("tenantCode", "租户编码", BaseUserFields.GROUP_ACCOUNT, "text",
                "租户编码，比主键稳定，跨系统区分租户时优先用它"));
        map.put("principalType", IamFieldOption.of("principalType", "主体类型",
                BaseUserFields.GROUP_STATE, "select",
                "USER / SERVICE_ACCOUNT / AGENT；SP 侧靠它把人和机器账号分开，"
                        + "服务账号与智能体没有邮箱、手机号这类联系信息"));
        map.put("orgName", IamFieldOption.of("orgName", "主组织名称", BaseUserFields.GROUP_ORG, "text",
                "取的是主组织的名称，不是组织 ID 也不是组织编码；用户没有主组织时该 Attribute 一个值都不带，"
                        + "SP 侧按组织名授权要知道名称改了授权就断了"));
        map.put("orgIds", IamFieldOption.of("orgIds", "所属组织 ID 列表", BaseUserFields.GROUP_ORG, "list",
                "主体所属全部组织的主键 ID，展开成多值 Attribute；要组织名或组织编码得走扩展属性或 orgName"));
        map.put("groups", IamFieldOption.of("groups", "用户组编码列表", BaseUserFields.GROUP_ORG, "list",
                "主体所属用户组的编码，展开成多值 Attribute；是编码不是组名"));
        map.put("roles", IamFieldOption.of("roles", "角色编码列表", BaseUserFields.GROUP_ORG, "list",
                "主体持有的角色编码，展开成多值 Attribute；是编码不是角色名"));
        map.put("lastLoginAt", IamFieldOption.of("lastLoginAt", "本次登录时间",
                BaseUserFields.GROUP_STATE, "text",
                "会话建立那一刻的时间，也就是<b>本次</b>登录，不是上一次；"
                        + "格式化成 UTC 的 yyyy-MM-dd'T'HH:mm:ss'Z'，与库里的本地时间不是同一个时区"));
        map.put("mfaAuthenticated", IamFieldOption.of("mfaAuthenticated", "是否已过 MFA",
                BaseUserFields.GROUP_STATE, "boolean",
                "值恒为字符串 true 或 false，没做 MFA 时是 \"false\" 而不是缺这个 Attribute，"
                        + "SP 侧不要按「属性不存在」判断未认证"));
        return Collections.unmodifiableMap(map);
    }

    /**
     * 借用 {@link BaseUserFields} 里另一列的中文名、分组与控件类型，只换成 SAML 的拼法与说明。
     *
     * <p>借不到就抛异常而不是就地写死一份中文名：{@code BaseUserFields} 是唯一一份手写清单，
     * 在此处重复一份会重新引入两边不一致的可能。</p>
     */
    private static IamFieldOption borrow(String baseField, String name, String hint) {
        IamFieldOption base = BaseUserFields.find(baseField);
        if (base == null) {
            throw new IllegalStateException("SAML 属性源字段借用的基础字段不存在: " + baseField);
        }
        return IamFieldOption.of(name, base.label(), base.group(), base.type(), hint);
    }

    private static Map<String, String> hintOverrides() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("displayName", "主体没有显示名时回落到登录名，所以这一项几乎总有值；"
                + "库里显示名与登录名都可能为空，那时该 Attribute 一个值都不带");
        map.put("username", "登录名，可改可复用；SP 侧拿它当持久标识时，用户改名就等于换了个人，"
                + "跨系统关联更稳妥的是 userId");
        map.put("email", "邮箱为空时该 Attribute 一个值都不带，不会下发空字符串；"
                + "邮箱是否已验证是另一回事，这里不带验证标记");
        return Collections.unmodifiableMap(map);
    }
}

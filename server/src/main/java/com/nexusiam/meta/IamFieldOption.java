package com.nexusiam.meta;

/**
 * 字段目录中的一条候选项，对应控制台下拉框中的一行。
 *
 * <p>采用统一形状的原因：项目中有十余处需要管理员指定 IAM 字段
 * （注册页字段、同步器映射目标、合并字段、SAML / CAS / 上游 IdP / 代理路由的属性释放、
 * CSV 导入表头等），若各处使用自由输入的文本框或 JSON 文本框，则各自维护一份词表副本。
 * 一个字母的拼写错误在不同消费方产生不同后果：SAML 在保存时报错，CAS 静默不下发该属性，
 * 上游 IdP 只记一条 debug 日志，同步器将拼错的名字作为扩展属性键，
 * 使该行同步返回「未定义的扩展字段」，CSV 导入则使整个文件的每一行都失败。
 * 下拉框的作用是在录入阶段排除这类错误。</p>
 *
 * @param name   提交给后端的字段名，命名形式由消费方决定（同步器是 camelCase，
 *               CSV 导入是 snake_case，SAML 使用其自身的 16 个名称，代理路由用主体字段编码）
 * @param label  中文显示名
 * @param group  分组名，下拉框按其分节展示
 * @param type   控件类型提示：text / email / mobile / date / number / boolean / select / textarea / list
 * @param hint   简短说明，重点写明选择该项后的实际效果，尤其是与预期不符之处
 * @param custom 是否本租户的自定义属性（区别于平台内置字段）
 */
public record IamFieldOption(
        String name,
        String label,
        String group,
        String type,
        String hint,
        boolean custom) {

    public static IamFieldOption of(String name, String label, String group, String type) {
        return new IamFieldOption(name, label, group, type, null, false);
    }

    public static IamFieldOption of(String name, String label, String group, String type, String hint) {
        return new IamFieldOption(name, label, group, type, hint, false);
    }

    /** 自定义属性：名字就是 {@code nxi_user_attr_schema.field_key}。 */
    public static IamFieldOption custom(String name, String label, String type, String hint) {
        return new IamFieldOption(name, label, BaseUserFields.GROUP_CUSTOM, type, hint, true);
    }

    /** 改用另一种命名形式（例如 CSV 导入表头用 snake_case），其余描述不变。 */
    public IamFieldOption withName(String renamed) {
        return new IamFieldOption(renamed, label, group, type, hint, custom);
    }

    public IamFieldOption withHint(String text) {
        return new IamFieldOption(name, label, group, type, text, custom);
    }

    public IamFieldOption withGroup(String regrouped) {
        return new IamFieldOption(name, label, regrouped, type, hint, custom);
    }
}

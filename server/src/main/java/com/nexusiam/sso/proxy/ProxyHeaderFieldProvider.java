package com.nexusiam.sso.proxy;

import com.nexusiam.meta.BaseUserFields;
import com.nexusiam.meta.IamFieldOption;
import com.nexusiam.meta.IamFieldProvider;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 反向代理路由 {@code header_mappings} 可引用的主体字段词表。
 *
 * <p>候选项直接来自 {@link ForwardAuthPrincipalField#describe()}，也就是那份字段码白名单本身：
 * 名字是字段码、中文名是它的 description，这里只补下拉框需要的分组、控件类型与 hint。
 * 白名单是消费方唯一的事实来源，provider 不另行维护一份字段码。</p>
 *
 * <p>hint 的重点是「取不到值时会怎样」：{@code extract} 返回 null 时那个头<b>不会被注入</b>，
 * 而不是注入一个空头。上游应用如果按「头存在即已认证」写判断，缺头与空头的区别就是
 * 「拒绝访问」与「落到默认账号」的区别，该语义必须对配置者可见。</p>
 *
 * <p>分组按枚举常量登记（{@link EnumMap} + {@link EnumSet}），不按字段码字符串：
 * 新增一个字段码却没归组，启动时就报错，而不是在下拉框里静默少一项。</p>
 */
@Component
public class ProxyHeaderFieldProvider implements IamFieldProvider {

    public static final String USAGE = "proxyHeader";

    /** 这两组不是 {@code BaseUserFields} 里的分组：会话与委派信息不属于用户资料。 */
    private static final String GROUP_SESSION = "会话与风险";
    private static final String GROUP_DELEGATION = "委派代理";

    private static final Map<ForwardAuthPrincipalField, String> GROUPS = groups();
    private static final Map<ForwardAuthPrincipalField, String> TYPES = types();
    private static final Map<ForwardAuthPrincipalField, String> HINTS = hints();

    /** 布尔字段的值恒有，与其余字段「取不到就不注入」的行为正好相反，必须分开说。 */
    private static final String BOOLEAN_HINT =
            "值恒为字符串 true 或 false，这个头一定会被注入；上游不要按「头不存在」判断否定情况";

    private static final String LIST_HINT = "多个值以英文逗号连接成单个头值"
            + "（与 oauth2-proxy 的 X-Auth-Request-Groups 事实标准一致）；一个值都没有时不注入这个头";

    private static final String NULL_HINT = "主体上该字段为 null 或空白时不注入这个头（绝不注入空值），"
            + "上游必须能处理它缺失的情况";

    @Override
    public String usage() {
        return USAGE;
    }

    @Override
    public List<IamFieldOption> options(Long tenantId) {
        // 与租户无关：header_mappings 引用的是会话主体字段，租户扩展属性不在这份白名单里
        // （扩展属性不是可信身份断言，注入给上游等于把内部字段名暴露给所有接入方）
        List<IamFieldOption> options = new ArrayList<>();
        for (Map<String, String> item : ForwardAuthPrincipalField.describe()) {
            String code = item.get("code");
            ForwardAuthPrincipalField field = ForwardAuthPrincipalField.byCode(code)
                    .orElseThrow(() -> new IllegalStateException("代理头字段码无法回查枚举: " + code));
            options.add(new IamFieldOption(code, item.get("description"), GROUPS.get(field),
                    TYPES.getOrDefault(field, "text"), hint(field), false));
        }
        return options;
    }

    private static String hint(ForwardAuthPrincipalField field) {
        String specific = HINTS.get(field);
        if (specific != null) {
            return specific;
        }
        if (TYPES.get(field) == null) {
            return NULL_HINT;
        }
        return switch (TYPES.get(field)) {
            case "boolean" -> BOOLEAN_HINT;
            case "list" -> LIST_HINT;
            default -> NULL_HINT;
        };
    }

    private static Map<ForwardAuthPrincipalField, String> groups() {
        Map<ForwardAuthPrincipalField, String> map = new EnumMap<>(ForwardAuthPrincipalField.class);
        assign(map, BaseUserFields.GROUP_ACCOUNT, EnumSet.of(
                ForwardAuthPrincipalField.ID, ForwardAuthPrincipalField.SUB, ForwardAuthPrincipalField.UID,
                ForwardAuthPrincipalField.USERNAME, ForwardAuthPrincipalField.USER,
                ForwardAuthPrincipalField.PREFERRED_USERNAME, ForwardAuthPrincipalField.TENANT_ID,
                ForwardAuthPrincipalField.TENANT_CODE, ForwardAuthPrincipalField.PRINCIPAL_TYPE));
        assign(map, BaseUserFields.GROUP_CONTACT, EnumSet.of(
                ForwardAuthPrincipalField.EMAIL, ForwardAuthPrincipalField.MOBILE,
                ForwardAuthPrincipalField.PHONE, ForwardAuthPrincipalField.PHONE_NUMBER));
        assign(map, BaseUserFields.GROUP_PROFILE, EnumSet.of(
                ForwardAuthPrincipalField.DISPLAY_NAME, ForwardAuthPrincipalField.NAME,
                ForwardAuthPrincipalField.GIVEN_NAME, ForwardAuthPrincipalField.AVATAR,
                ForwardAuthPrincipalField.PICTURE, ForwardAuthPrincipalField.LOCALE));
        assign(map, BaseUserFields.GROUP_ORG, EnumSet.of(
                ForwardAuthPrincipalField.PRIMARY_ORG_ID, ForwardAuthPrincipalField.PRIMARY_ORG_NAME,
                ForwardAuthPrincipalField.ORG_IDS, ForwardAuthPrincipalField.ROLES,
                ForwardAuthPrincipalField.GROUPS, ForwardAuthPrincipalField.PERMISSIONS,
                ForwardAuthPrincipalField.SCOPES));
        assign(map, BaseUserFields.GROUP_STATE, EnumSet.of(
                ForwardAuthPrincipalField.STATUS, ForwardAuthPrincipalField.PLATFORM_ADMIN,
                ForwardAuthPrincipalField.TENANT_ADMIN, ForwardAuthPrincipalField.MFA_ENABLED,
                ForwardAuthPrincipalField.MFA_COMPLETED, ForwardAuthPrincipalField.MFA_FACTORS));
        assign(map, GROUP_SESSION, EnumSet.of(
                ForwardAuthPrincipalField.SESSION_ID, ForwardAuthPrincipalField.DEVICE_FINGERPRINT,
                ForwardAuthPrincipalField.LOGIN_IP, ForwardAuthPrincipalField.LAST_LOGIN_AT,
                ForwardAuthPrincipalField.RISK_SCORE));
        assign(map, GROUP_DELEGATION, EnumSet.of(
                ForwardAuthPrincipalField.ON_BEHALF_OF_USER_ID, ForwardAuthPrincipalField.DELEGATION_ID));

        List<String> unclassified = new ArrayList<>();
        for (ForwardAuthPrincipalField field : ForwardAuthPrincipalField.values()) {
            if (!map.containsKey(field)) {
                unclassified.add(field.code());
            }
        }
        if (!unclassified.isEmpty()) {
            // 白名单加了字段码却忘了归组：下拉框会少一项，而保存期校验仍然接受它，
            // 于是「界面上选不到、手填却能存」——正是这份目录要消灭的那种不一致
            throw new IllegalStateException("代理头字段未归组: " + unclassified);
        }
        return map;
    }

    private static void assign(Map<ForwardAuthPrincipalField, String> map, String group,
                               Set<ForwardAuthPrincipalField> fields) {
        for (ForwardAuthPrincipalField field : fields) {
            map.put(field, group);
        }
    }

    /** 只登记非普通文本的字段；其余一律 text，避免每新增一个字段码都需在此声明。 */
    private static Map<ForwardAuthPrincipalField, String> types() {
        Map<ForwardAuthPrincipalField, String> map = new EnumMap<>(ForwardAuthPrincipalField.class);
        assignType(map, "number", EnumSet.of(
                ForwardAuthPrincipalField.ID, ForwardAuthPrincipalField.SUB, ForwardAuthPrincipalField.UID,
                ForwardAuthPrincipalField.TENANT_ID, ForwardAuthPrincipalField.PRIMARY_ORG_ID,
                ForwardAuthPrincipalField.ON_BEHALF_OF_USER_ID, ForwardAuthPrincipalField.RISK_SCORE));
        assignType(map, "email", EnumSet.of(ForwardAuthPrincipalField.EMAIL));
        assignType(map, "mobile", EnumSet.of(
                ForwardAuthPrincipalField.MOBILE, ForwardAuthPrincipalField.PHONE,
                ForwardAuthPrincipalField.PHONE_NUMBER));
        assignType(map, "list", EnumSet.of(
                ForwardAuthPrincipalField.ORG_IDS, ForwardAuthPrincipalField.ROLES,
                ForwardAuthPrincipalField.GROUPS, ForwardAuthPrincipalField.PERMISSIONS,
                ForwardAuthPrincipalField.SCOPES));
        assignType(map, "boolean", EnumSet.of(
                ForwardAuthPrincipalField.PLATFORM_ADMIN, ForwardAuthPrincipalField.TENANT_ADMIN,
                ForwardAuthPrincipalField.MFA_ENABLED, ForwardAuthPrincipalField.MFA_COMPLETED));
        assignType(map, "select", EnumSet.of(
                ForwardAuthPrincipalField.PRINCIPAL_TYPE, ForwardAuthPrincipalField.STATUS));
        return map;
    }

    private static void assignType(Map<ForwardAuthPrincipalField, String> map, String type,
                                   Set<ForwardAuthPrincipalField> fields) {
        for (ForwardAuthPrincipalField field : fields) {
            map.put(field, type);
        }
    }

    private static Map<ForwardAuthPrincipalField, String> hints() {
        Map<ForwardAuthPrincipalField, String> map = new EnumMap<>(ForwardAuthPrincipalField.class);
        map.put(ForwardAuthPrincipalField.NAME, "displayName 为空时回落到登录名，两者都为空才不注入这个头");
        map.put(ForwardAuthPrincipalField.EMAIL, NULL_HINT + "；这里不带「邮箱是否已验证」标记，"
                + "上游按邮箱自动关联账号时要自己判断可信度");
        map.put(ForwardAuthPrincipalField.LAST_LOGIN_AT, "值是本次会话建立那一刻的登录时间，"
                + "ISO-8601 本地时间、不带时区偏移；上游需要 UTC 得自己换算");
        map.put(ForwardAuthPrincipalField.PERMISSIONS, LIST_HINT + "；权限码可能很多，拼出来的头值很长，"
                + "有的网关对单个头长度有限制（常见 8KB），全量注入前先确认上游收得下");
        map.put(ForwardAuthPrincipalField.SCOPES, LIST_HINT + "；普通用户会话上通常没有 scope，"
                + "此时不注入这个头，它主要对服务账号与智能体主体有值");
        map.put(ForwardAuthPrincipalField.MFA_FACTORS, NULL_HINT + "；值是主体上原样存放的因子串，"
                + "「本次会话是否真的过了 MFA」请看 mfa_completed");
        map.put(ForwardAuthPrincipalField.SESSION_ID, NULL_HINT + "；会话 ID 是可被劫持的凭据标识，"
                + "注入给上游等于把会话标识交给接入方，除非上游确实要拿它做单点登出，否则不要映射");
        map.put(ForwardAuthPrincipalField.DEVICE_FINGERPRINT, NULL_HINT + "；指纹是内部风控用的派生值，"
                + "上游拿到也只能存着，不具备跨系统可比性");
        return map;
    }
}

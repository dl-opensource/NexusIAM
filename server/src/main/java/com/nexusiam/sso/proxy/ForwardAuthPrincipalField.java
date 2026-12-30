package com.nexusiam.sso.proxy;

import com.nexusiam.identity.principal.UserPrincipal;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

/**
 * {@code header_mappings} 里允许引用的 UserPrincipal 字段白名单。
 *
 * <p>为什么必须是白名单而不是「随便写个字段名，取不到就注入空头」：这些头是发给上游应用的
 * <b>可信身份断言</b>，上游会直接采信。如果运维写错字段名（例如把 {@code email} 写成 {@code mail}），
 * 静默注入空头会让上游把「没有邮箱」误判成合法状态，甚至落到默认账号上——这类身份混淆事故
 * 排查起来极其困难。所以这里对每个字段码做严格登记，保存路由时校验不通过就直接拒绝并回显可选值。</p>
 *
 * <p>集合类字段（角色码、组码、权限码、scope、组织 ID）统一以英文逗号连接为单个头值，
 * 与 oauth2-proxy 的 {@code X-Auth-Request-Groups} 事实标准保持一致。</p>
 */
public enum ForwardAuthPrincipalField {

    ID("id", "用户/主体 ID", p -> text(p.getId())),
    // 标签不再说「等价于 id」：OIDC 的 sub 现在按应用可配（数据库主键 / uuid / 邮箱）。
    // 但取值刻意保持 p.getId() 不变——正向代理这条路上没有「哪个应用」，无从解析按应用的来源；
    // 而改动这个头的取值会让已经部署、按它做匹配与授权的代理规则静默失配。
    // 这里刻意也没有新增一项 uuid：这些头是发给上游应用的可信身份断言，
    // 扩大白名单必须是一次明确的需求，不得随其他改动附带引入。
    SUB("sub", "OIDC sub 声明，取值由应用的 sub 来源配置决定；此处恒为数字主键", p -> text(p.getId())),
    UID("uid", "用户 ID 字符串形式，等价于 id", p -> text(p.getId())),
    USERNAME("username", "登录名", UserPrincipal::getUsername),
    USER("user", "登录名，oauth2-proxy 语义别名", UserPrincipal::getUsername),
    PREFERRED_USERNAME("preferred_username", "OIDC preferred_username，等价于 username",
            UserPrincipal::getUsername),
    DISPLAY_NAME("displayName", "显示名", UserPrincipal::getDisplayName),
    NAME("name", "OIDC name 声明，displayName 为空时回落 username",
            p -> firstNonBlank(p.getDisplayName(), p.getUsername())),
    GIVEN_NAME("given_name", "OIDC given_name，取 displayName", UserPrincipal::getDisplayName),
    EMAIL("email", "邮箱", UserPrincipal::getEmail),
    MOBILE("mobile", "手机号", UserPrincipal::getMobile),
    PHONE("phone", "手机号，mobile 的别名", UserPrincipal::getMobile),
    PHONE_NUMBER("phone_number", "OIDC phone_number，等价于 mobile", UserPrincipal::getMobile),
    AVATAR("avatar", "头像地址", UserPrincipal::getAvatar),
    PICTURE("picture", "OIDC picture，等价于 avatar", UserPrincipal::getAvatar),
    LOCALE("locale", "语言区域", UserPrincipal::getLocale),
    TENANT_ID("tenant_id", "租户 ID", p -> text(p.getTenantId())),
    TENANT_CODE("tenant_code", "租户编码", UserPrincipal::getTenantCode),
    PRINCIPAL_TYPE("principal_type", "USER / SERVICE_ACCOUNT / AGENT", UserPrincipal::getPrincipalType),
    STATUS("status", "主体状态", UserPrincipal::getStatus),
    PRIMARY_ORG_ID("primary_org_id", "主组织 ID", p -> text(p.getPrimaryOrgId())),
    PRIMARY_ORG_NAME("primary_org_name", "主组织名称", UserPrincipal::getPrimaryOrgName),
    ORG_IDS("org_ids", "所属组织 ID，逗号分隔", p -> joinLongs(p.safeOrgIds())),
    ROLES("roles", "角色码，逗号分隔", p -> join(p.safeRoleCodes())),
    GROUPS("groups", "用户组码，逗号分隔", p -> join(p.safeGroupCodes())),
    PERMISSIONS("permissions", "权限码，逗号分隔", p -> join(p.safePermissionCodes())),
    SCOPES("scopes", "授权 scope，逗号分隔", p -> join(p.getScopes())),
    SESSION_ID("session_id", "当前会话 ID", UserPrincipal::getSessionId),
    DEVICE_FINGERPRINT("device_fingerprint", "登录设备指纹", UserPrincipal::getDeviceFingerprint),
    LOGIN_IP("login_ip", "登录 IP", UserPrincipal::getLoginIp),
    LAST_LOGIN_AT("last_login_at", "本次登录时间 ISO-8601",
            p -> iso(p.getLastLoginAt())),
    PLATFORM_ADMIN("platform_admin", "是否平台管理员 true/false", p -> flag(p.getPlatformAdmin())),
    TENANT_ADMIN("tenant_admin", "是否租户管理员 true/false", p -> flag(p.getTenantAdmin())),
    MFA_ENABLED("mfa_enabled", "是否启用 MFA true/false", p -> flag(p.getMfaEnabled())),
    MFA_COMPLETED("mfa_completed", "本次会话是否已完成 MFA true/false", p -> flag(p.getMfaCompleted())),
    MFA_FACTORS("mfa_factors", "已启用的 MFA 因子", UserPrincipal::getMfaFactors),
    RISK_SCORE("risk_score", "登录风险评分", p -> text(p.getRiskScore())),
    ON_BEHALF_OF_USER_ID("on_behalf_of_user_id", "委派场景下被代理的用户 ID",
            p -> text(p.getOnBehalfOfUserId())),
    DELEGATION_ID("delegation_id", "委派凭证 ID", UserPrincipal::getDelegationId);

    private final String code;
    private final String description;
    private final Function<UserPrincipal, String> extractor;

    ForwardAuthPrincipalField(String code, String description, Function<UserPrincipal, String> extractor) {
        this.code = code;
        this.description = description;
        this.extractor = extractor;
    }

    public String code() {
        return code;
    }

    public String description() {
        return description;
    }

    /** 取值；主体为空或字段本身为 null 时返回 null（调用方据此跳过头注入，绝不注入空值）。 */
    public String extract(UserPrincipal principal) {
        if (principal == null) {
            return null;
        }
        String value = extractor.apply(principal);
        return value == null || value.isBlank() ? null : value;
    }

    public static Optional<ForwardAuthPrincipalField> byCode(String raw) {
        if (raw == null) {
            return Optional.empty();
        }
        String normalized = raw.trim();
        if (normalized.isEmpty()) {
            return Optional.empty();
        }
        for (ForwardAuthPrincipalField field : values()) {
            // 必须整体忽略大小写而不是先把入参转小写：字段码里有 displayName 这种驼峰写法，
            // 只把入参转小写会让它永远匹配不上自己 —— 下拉框里给出的值保存时反被拒绝
            if (field.code.equalsIgnoreCase(normalized)) {
                return Optional.of(field);
            }
        }
        return Optional.empty();
    }

    public static String resolve(UserPrincipal principal, String code) {
        return byCode(code).map(field -> field.extract(principal)).orElse(null);
    }

    public static List<String> codes() {
        List<String> codes = new ArrayList<>(values().length);
        for (ForwardAuthPrincipalField field : values()) {
            codes.add(field.code);
        }
        return codes;
    }

    /** 供管理端「可选字段」下拉框使用。 */
    public static List<Map<String, String>> describe() {
        List<Map<String, String>> list = new ArrayList<>(values().length);
        for (ForwardAuthPrincipalField field : values()) {
            Map<String, String> item = new LinkedHashMap<>(4);
            item.put("code", field.code);
            item.put("description", field.description);
            list.add(item);
        }
        return list;
    }

    private static String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static String iso(LocalDateTime value) {
        return value == null ? null : DateTimeFormatter.ISO_LOCAL_DATE_TIME.format(value);
    }

    private static String flag(Boolean value) {
        return Boolean.TRUE.equals(value) ? "true" : "false";
    }

    private static String firstNonBlank(String first, String second) {
        return first != null && !first.isBlank() ? first : second;
    }

    private static String join(Collection<String> values) {
        if (values == null || values.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (String value : values) {
            if (value == null || value.isBlank()) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(value.trim());
        }
        return sb.length() == 0 ? null : sb.toString();
    }

    private static String joinLongs(Collection<Long> values) {
        if (values == null || values.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (Long value : values) {
            if (value == null) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(value);
        }
        return sb.length() == 0 ? null : sb.toString();
    }
}

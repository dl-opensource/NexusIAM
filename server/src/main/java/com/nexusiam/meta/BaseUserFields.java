package com.nexusiam.meta;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * {@code nxi_user} 里「可以拿给外部系统看」的那些列，连同它们的中文名与对应的 OIDC 声明名。
 *
 * <p>这是字段目录唯一一份手写的静态清单，各消费方的 provider 从这里挑自己认得的字段，
 * 于是中文名与分组只写一次。它刻意<b>不</b>去反射 {@code UserEntity}：
 * 反射出来的是全部列，包括口令生命周期、登录失败计数、锁定时间、MFA 注册情况这些
 * 一旦下发给接入方就等于给攻击者画地图的列。</p>
 *
 * <p>防漂移靠 {@code BaseUserFieldsDriftTest}：它反射 {@code UserEntity} 的字段，
 * 断言每一个字段要么在 {@link #BASE} 里、要么在 {@link #EXCLUDED} 里并写明理由。
 * 给 {@code nxi_user} 加一列而忘了来这里表态，测试会失败。</p>
 */
public final class BaseUserFields {

    private BaseUserFields() {
    }

    public static final String GROUP_ACCOUNT = "账号标识";
    public static final String GROUP_CONTACT = "联系方式";
    public static final String GROUP_PROFILE = "基础资料";
    public static final String GROUP_ORG = "组织与人事";
    public static final String GROUP_STATE = "账号状态";
    public static final String GROUP_CUSTOM = "自定义属性";

    /** 可暴露的基础字段，键是 {@code UserEntity} 的 camelCase 字段名。 */
    private static final Map<String, IamFieldOption> BASE = base();

    /** 基础字段名 → OIDC 标准声明名（IAM 自有的用 snake_case 声明名）。 */
    private static final Map<String, String> CLAIMS = claims();

    /**
     * 刻意不进入任何下拉框的 {@code UserEntity} 字段，以及各自的原因。
     *
     * <p>本清单与 {@link #BASE} 共同构成对 {@code UserEntity} 的完整声明，
     * 漂移测试按其逐项核对。清单置于此处而非仅置于测试中，
     * 原因是排除理由本身需要被读到：
     * 开放 {@code mfaEnrolledFactors} 之前应先看到其被排除的原因。</p>
     */
    private static final Map<String, String> EXCLUDED = excluded();

    public static List<IamFieldOption> all() {
        return List.copyOf(BASE.values());
    }

    public static Set<String> names() {
        return BASE.keySet();
    }

    /** 取一个基础字段的描述；名字不在清单里返回 null（消费方应当据此拒绝，而不是当普通文本放行）。 */
    public static IamFieldOption find(String name) {
        return name == null ? null : BASE.get(name.trim());
    }

    public static boolean contains(String name) {
        return name != null && BASE.containsKey(name.trim());
    }

    /** 该基础字段对应的 OIDC 声明名；没有对应声明时返回 null。 */
    public static String claimOf(String name) {
        return name == null ? null : CLAIMS.get(name.trim());
    }

    public static Map<String, String> exclusions() {
        return EXCLUDED;
    }

    private static Map<String, IamFieldOption> base() {
        Map<String, IamFieldOption> map = new LinkedHashMap<>();
        put(map, "username", "登录名", GROUP_ACCOUNT, "text",
                "用户的登录标识，全局唯一，可改可复用，所以不适合当跨系统的关联主键");
        put(map, "externalId", "外部标识", GROUP_ACCOUNT, "text",
                "身份源里的唯一标识，由同步器写入；手工改动会在下一次同步时被覆盖");
        put(map, "email", "邮箱", GROUP_CONTACT, "email", null);
        put(map, "mobile", "手机号", GROUP_CONTACT, "mobile", null);
        put(map, "mobileCountryCode", "手机号国家码", GROUP_CONTACT, "text",
                "形如 +86，与手机号分开存放；默认 +86");
        put(map, "displayName", "显示名", GROUP_PROFILE, "text",
                "门户与各应用里默认展示的名字");
        put(map, "nickname", "昵称", GROUP_PROFILE, "text", null);
        put(map, "realName", "真实姓名", GROUP_PROFILE, "text", null);
        put(map, "avatar", "头像", GROUP_PROFILE, "text", "头像地址或资产 ID");
        put(map, "gender", "性别", GROUP_PROFILE, "select",
                "库里是自由文本（VARCHAR(16)），没有枚举约束，取值由录入方决定");
        put(map, "birthDate", "出生日期", GROUP_PROFILE, "date", null);
        put(map, "locale", "语言区域", GROUP_PROFILE, "text", "形如 zh-CN，默认 zh-CN");
        put(map, "timezone", "时区", GROUP_PROFILE, "text", "形如 Asia/Shanghai");
        put(map, "primaryOrgId", "主组织 ID", GROUP_ORG, "number",
                "组织主键 ID，不是组织编码。同步器与 CSV 导入用的是组织编码 / 组织外部标识，别混");
        put(map, "employeeNo", "工号", GROUP_ORG, "text", null);
        put(map, "jobTitle", "职位", GROUP_ORG, "text", null);
        put(map, "hireDate", "入职日期", GROUP_ORG, "date", null);
        put(map, "leaveDate", "离职日期", GROUP_ORG, "date", null);
        put(map, "status", "账号状态", GROUP_STATE, "select",
                "ACTIVE / PENDING_ACTIVATION / LOCKED / DISABLED / OFFBOARDED 等，非 ACTIVE 的账号登不进来");
        put(map, "userType", "用户类型", GROUP_STATE, "select", "默认 EMPLOYEE");
        put(map, "remark", "备注", GROUP_STATE, "textarea", "最长 512 字");
        // 不用 Map.copyOf：它会打乱 LinkedHashMap 的顺序，下拉框里的分组顺序就变成每次启动都不一样
        return Collections.unmodifiableMap(map);
    }

    private static void put(Map<String, IamFieldOption> map, String name, String label,
                            String group, String type, String hint) {
        map.put(name, IamFieldOption.of(name, label, group, type, hint));
    }

    private static Map<String, String> claims() {
        Map<String, String> map = new LinkedHashMap<>();
        // 前十个是 OIDC Core 定义的标准声明，命名必须遵循标准，修改后客户端库无法识别
        map.put("username", "preferred_username");
        map.put("displayName", "name");
        map.put("email", "email");
        map.put("mobile", "phone_number");
        map.put("avatar", "picture");
        map.put("locale", "locale");
        map.put("nickname", "nickname");
        map.put("gender", "gender");
        map.put("birthDate", "birthdate");
        map.put("timezone", "zoneinfo");
        // 其余是 IAM 自有声明，用 snake_case，接入方按名字取
        map.put("realName", "real_name");
        map.put("employeeNo", "employee_no");
        map.put("jobTitle", "job_title");
        map.put("hireDate", "hire_date");
        map.put("leaveDate", "leave_date");
        map.put("mobileCountryCode", "mobile_country_code");
        map.put("primaryOrgId", "primary_org_id");
        map.put("externalId", "external_id");
        map.put("status", "status");
        map.put("userType", "user_type");
        map.put("remark", "remark");
        return Collections.unmodifiableMap(map);
    }

    private static Map<String, String> excluded() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("id", "数据库主键，是否作为 sub 下发由应用的「sub 来源」配置决定，不作为可选字段");
        map.put("uuid", "系统生成的对外主体标识，恒定作为 uuid 声明下发；它不是可填写的资料，"
                + "也不该由外部系统指定，唯一的写入路径是同步字段映射（仅创建时）");
        map.put("tenantId", "已经作为 tenant_id 声明恒定下发，不需要再让管理员选一次");
        map.put("passwordChangedAt", "口令生命周期，下发给接入方等于告诉对方该账号多久没换过口令");
        map.put("passwordExpiredAt", "口令生命周期，暴露它等于告诉对方什么时候可以期待一次改密窗口");
        map.put("mustChangePassword", "口令生命周期标记，属于首登改密流程的内部状态，对外没有意义");
        map.put("failedLoginCount", "登录失败计数是攻击探测指标，下发等于给撞库方实时反馈进度");
        map.put("lockedUntil", "锁定到期时间同属攻击探测指标，会让攻击者知道还能再试几次");
        map.put("lastLoginAt", "登录行为遥测，不是身份资料，接入方拿它只会做无谓的画像");
        map.put("lastLoginIp", "登录来源 IP 属敏感网络遥测，泄露后可用于定位与绕过风控");
        map.put("mfaEnabled", "是否启用多因素认证是安全姿态，下发等于标出哪些账号没有第二道防线");
        map.put("mfaEnrolledFactors", "已注册的因素类型比 mfaEnabled 更详细，攻击者可据此挑选最弱的绕过路径");
        map.put("emailVerified", "由验证码流程写入的信任标记，不是可填写的资料字段，也不该由外部系统读到");
        map.put("mobileVerified", "由验证码流程写入的信任标记，同 emailVerified，只作为 OIDC 标准声明按需下发");
        map.put("isPlatformAdmin", "平台超管标记，下发等于在给接入方画高价值目标的地图");
        map.put("idSourceId", "内部同步关联主键，对外部系统没有意义，泄露后只便于摸清内部拓扑");
        map.put("attributes", "自定义属性容器，按属性逐个开放，不整体下发，否则新建属性会自动流进所有应用");
        map.put("extra", "系统内部记账（注册来源快照、同步缺失标记、SCIM 多值溢出），不是用户资料");
        map.put("createdAt", "审计元数据，记录行何时入库，与身份资料无关");
        map.put("updatedAt", "审计元数据，记录行何时被改，与身份资料无关");
        map.put("createdBy", "审计元数据，会把操作人账号名带进令牌，形成二次信息泄露");
        map.put("updatedBy", "审计元数据，同 createdBy，会把最近一次操作人带进令牌");
        map.put("deleted", "逻辑删除墓碑，只对 ORM 有意义");
        return Collections.unmodifiableMap(map);
    }
}

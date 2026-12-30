package com.nexusiam.app.provisioning;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.support.UserStatusFlow;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 把平台账号翻译成 SCIM 2.0 User（RFC 7643 §4.1）。
 *
 * <p><b>externalId 恒定取 {@code nxi_user.uuid}，不看开通参数。</b>它是平台为这个人分配的
 * 不透明键，永不变更也不复用；而 {@code username} 可改、可比对、在别的租户可能撞名。
 * 开通参数里的 {@code matchAttribute} 只决定「拿哪个值去下游查重」，两者是两件事：
 * 就算下游按 {@code userName} 查重，载荷里的 {@code externalId} 仍然是 uuid，
 * 这样下游从"按用户名匹配"切到"按外部标识匹配"时，历史账号仍然认得出来。</p>
 *
 * <p>刻意<b>不</b>发 {@code groups}：成员关系属于「应用内角色 / 组」的下游表达，
 * 而本平台的分组语义（组、组织、角色三层）与下游的 group 不是一一对应，
 * 硬映射会把两套权限模型搅在一起。需要同步成员关系时由下游自己按 {@code externalId} 关联。</p>
 */
public final class ScimUserPayload {

    public static final String SCHEMA_USER = "urn:ietf:params:scim:schemas:core:2.0:User";

    private ScimUserPayload() {
    }

    /**
     * 该用户在下游应当是「启用」还是「禁用」。
     *
     * <p><b>{@code LOCKED} 算启用。</b>锁定是登录期的一次性风控（口令连续失败，策略到期自动放行），
     * 它只终止会话与吊销令牌，<b>不是</b>离职也不是停用——{@code operationFor} 刻意不为
     * {@code user.locked} 生成任何投递（见那里的两条理由）。把这里算成禁用，就等于把那个口子
     * 从侧门重新打开：锁定期内只要发生一次与锁定无关的 UPSERT（管理员改个昵称、点一次全量同步），
     * 下游账号仍会被停掉，而且要等下一个解锁事件才恢复——而解锁事件只在下一次成功登录
     * （或管理员手工解锁）时才发出来，这个人短期内不登录，下游就一直停在停用状态。
     * 真正要切断下游访问的是 {@code SUSPENDED} / {@code OFFBOARDED}。</p>
     */
    public static boolean active(UserEntity user) {
        return UserStatusFlow.ACTIVE.equals(user.getStatus())
                || UserStatusFlow.PENDING_ACTIVATION.equals(user.getStatus())
                || UserStatusFlow.LOCKED.equals(user.getStatus());
    }

    /**
     * 完整载荷。{@code activeOverride} 为 {@code null} 时按用户当前状态推导，
     * 非空时强制取该值（停用推送用它把同一个人压成 {@code active=false}）。
     */
    public static Map<String, Object> build(UserEntity user, Boolean activeOverride) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("schemas", List.of(SCHEMA_USER));
        body.put("externalId", externalId(user));
        body.put("userName", user.getUsername());
        String displayName = firstNonBlank(user.getDisplayName(), user.getRealName(), user.getNickname(),
                user.getUsername());
        if (displayName != null) {
            body.put("displayName", displayName);
            Map<String, Object> name = new LinkedHashMap<>();
            name.put("formatted", displayName);
            body.put("name", name);
        }
        if (hasText(user.getEmail())) {
            Map<String, Object> email = new LinkedHashMap<>();
            email.put("value", user.getEmail());
            email.put("type", "work");
            email.put("primary", true);
            body.put("emails", List.of(email));
        }
        if (hasText(user.getMobile())) {
            Map<String, Object> phone = new LinkedHashMap<>();
            phone.put("value", user.getMobile());
            phone.put("type", "mobile");
            phone.put("primary", true);
            body.put("phoneNumbers", List.of(phone));
        }
        if (hasText(user.getJobTitle())) {
            body.put("title", user.getJobTitle());
        }
        if (hasText(user.getEmployeeNo())) {
            body.put("employeeNumber", user.getEmployeeNo());
        }
        body.put("active", activeOverride == null ? active(user) : activeOverride);
        return body;
    }

    /**
     * 平台给这个人分配的稳定外部标识。
     *
     * <p>{@code uuid} 在首启脚本里就是 {@code NOT NULL} 加唯一键，理论上必然非空；仍保留回落是
     * 因为空串与不经 {@code UserService} 的直接 SQL 写入都能把它留成一个空值，而一次数据缺陷
     * 不该把整条推送链打断 —— 此时用 {@code u-{id}}，
     * 它同样在同租户内唯一且不变。</p>
     */
    public static String externalId(UserEntity user) {
        if (hasText(user.getUuid())) {
            return user.getUuid().trim();
        }
        return "u-" + user.getId();
    }

    /**
     * 按 {@code matchAttribute} 取查重值，缺失时回落到 externalId。
     *
     * <p>回落是必要的：{@code email} 是可选列，选它查重的租户里只要有一个人没填邮箱，
     * 这条推送就会变成一条「匹配值为空」的非法过滤表达式而被下游 400 打回，
     * 重试到 DEAD 也不会自愈。</p>
     */
    public static String matchValue(ProvisioningConfig config, UserEntity user) {
        String attribute = config == null ? null : config.matchAttribute();
        if (ProvisioningConfig.MATCH_ATTRIBUTE_USER_NAME.equalsIgnoreCase(attribute) && hasText(user.getUsername())) {
            return user.getUsername().trim();
        }
        if (ProvisioningConfig.MATCH_ATTRIBUTE_EMAIL.equalsIgnoreCase(attribute) && hasText(user.getEmail())) {
            return user.getEmail().trim();
        }
        return externalId(user);
    }

    /**
     * 实际生效的匹配属性。它与 {@link #matchValue} 是一对：值回落了，属性也必须跟着回落，
     * 否则会拿 uuid 去 {@code userName eq} 查，永远查不到 —— 每次都 POST，每次 409。
     */
    public static String effectiveAttribute(ProvisioningConfig config, UserEntity user) {
        String attribute = config == null ? null : config.matchAttribute();
        if (ProvisioningConfig.MATCH_ATTRIBUTE_USER_NAME.equalsIgnoreCase(attribute) && hasText(user.getUsername())) {
            return ProvisioningConfig.MATCH_ATTRIBUTE_USER_NAME;
        }
        if (ProvisioningConfig.MATCH_ATTRIBUTE_EMAIL.equalsIgnoreCase(attribute) && hasText(user.getEmail())) {
            return ProvisioningConfig.MATCH_ATTRIBUTE_EMAIL;
        }
        return ProvisioningConfig.DEFAULT_MATCH_ATTRIBUTE;
    }

    /** SCIM 过滤表达式。{@code email} 在 SCIM 里是复数属性，路径必须写成 {@code emails.value}。 */
    public static String filter(String matchAttribute, String value) {
        String attribute = ProvisioningConfig.MATCH_ATTRIBUTE_EMAIL.equalsIgnoreCase(matchAttribute)
                ? "emails.value"
                : ProvisioningConfig.MATCH_ATTRIBUTE_USER_NAME.equalsIgnoreCase(matchAttribute)
                        ? "userName" : "externalId";
        return attribute + " eq \"" + encode(value) + "\"";
    }

    /**
     * 把一份既有载荷的 {@code active} 改成指定值，其余字段原样保留。
     *
     * <p>用于「用户已被删除，但应用要求停用而不是删除」：账号行已经读不到了，
     * 只能复用上次推送的载荷。{@code PUT} 是<b>全量替换</b>，拿一份最小载荷去停用
     * 会把下游的姓名、邮箱、工号一并抹掉 —— 那是比停用更大的破坏。</p>
     */
    public static String withActive(String json, boolean active) {
        Map<String, Object> body = json == null || json.isBlank() ? null : JsonUtils.toMap(json);
        if (body == null || body.isEmpty()) {
            return null;
        }
        body.put("active", active);
        return toJson(body);
    }

    /**
     * 只有身份定位信息的最小载荷：没有历史载荷可用时的最后一线，仅用于停用/删除前定位账号。
     *
     * <p>上游 {@code userName} 缺失时也要保留 {@code externalId}：SCIM 服务端要求
     * {@code userName} 非空，缺了会被 400 打回，而那种报错很难从「用户已删除」这个前提推出来。</p>
     */
    public static String minimalPayload(String externalId, String userName, boolean active) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("schemas", List.of(SCHEMA_USER));
        if (hasText(externalId)) {
            body.put("externalId", externalId);
        }
        if (hasText(userName)) {
            body.put("userName", userName);
        }
        body.put("active", active);
        return toJson(body);
    }

    /** 载荷 → JSON。落 {@code request_body} 与出站请求体用的是同一份字节。 */
    public static String toJson(Map<String, Object> body) {
        return JsonUtils.toJson(body);
    }

    /** RFC 7644 §3.4.2.2 的字符串字面量转义。 */
    private static String encode(String value) {
        return value == null ? "" : value.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (hasText(value)) {
                return value.trim();
            }
        }
        return null;
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}

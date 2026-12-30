package com.nexusiam.sync.outbound;

import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.DatabasePushPlan;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 六类出站对象的字段词表。
 *
 * <p>词表是保存期校验与控制台下拉的唯一依据：管理员在「列映射」里能选的 IAM 字段只能来自这里，
 * {@code DatabaseObjectPushPlan} 也只接受这里的名字。两侧读同一份，才不会出现「界面上选得到、
 * 保存时被拒」或反过来的情况。</p>
 *
 * <p><b>用户这一类刻意不在本类里另立一份</b>：它的词表就是 {@link DatabasePushPlan#PUSH_FIELDS}，
 * 已有 33 个测试覆盖，重复一份会在某个字段上产生不一致。{@link #namesOf} 对 USER 直接返回它。</p>
 *
 * <p>关系类对象（用户组织关系、角色权限关系）没有自增 ID 可推 —— IAM 的 {@code nxi_user_org.id}
 * 与 {@code nxi_role_permission.id} 在外部库里没有任何意义，推过去只是占一列。它们的身份由两端
 * 的自然键构成，所以词表里给的是<b>两端各自的多种候选键</b>（外部 ID、编码、UUID、用户名），
 * 由管理员按自己库里的列挑一对。</p>
 */
public final class OutboundFields {

    /** 一个可映射的 IAM 字段。{@code hint} 会显示在控制台下拉的选项说明里。 */
    public record Field(String name, String label, String hint) {
    }

    /** {@code nxi_org} 的可推字段。 */
    public static final List<Field> ORG = List.of(
            new Field("id", "组织 ID", "IAM 内部自增 ID，外部库里通常没有对应含义，一般不用映射"),
            new Field("externalId", "外部组织 ID", "上游身份源里的组织 ID；本条组织若是 IAM 自己建的则为空"),
            new Field("code", "组织编码", "同一租户内唯一，通常作为外部库认「同一个组织」的自然键"),
            new Field("name", "组织名称", null),
            new Field("parentCode", "上级组织编码", "上级组织的 code；根组织为空。外部库靠它重建父子关系"),
            new Field("parentExternalId", "上级组织外部 ID", "上级组织的 externalId，同样是根组织为空"),
            new Field("type", "组织类型", null),
            new Field("path", "物化路径", "形如 /1/5/12 的祖先 ID 链，是 IAM 内部口径，外部库一般用不上"),
            new Field("level", "层级", "根组织为 1"),
            new Field("sortNo", "排序号", null),
            new Field("leaderUsername", "负责人用户名", "组织负责人的用户名；没有负责人则为空"),
            new Field("phone", "联系电话", null),
            new Field("email", "联系邮箱", null),
            new Field("status", "状态", "IAM 的组织状态词表（ACTIVE / DISABLED 等），原样推出，不做映射转换"));

    /** {@code nxi_user_org} 的可推字段。两端各给多种候选键，由管理员按外部库的列挑。 */
    public static final List<Field> USER_ORG = List.of(
            new Field("userExternalId", "用户外部 ID", "该用户在身份源里的 ID；IAM 自建用户为空"),
            new Field("userUuid", "用户 UUID",
                    "系统生成、永不复用的用户标识；IAM 自建的用户没有外部 ID，这一列是唯一稳定的回指键。"
                            + "入站认用户用的是 userExternalId 与 username，所以它推过去之后读不回来"),
            new Field("username", "用户名", null),
            new Field("orgExternalId", "组织外部 ID", "该组织在身份源里的 ID；IAM 自建组织为空"),
            new Field("orgCode", "组织编码", null),
            new Field("orgName", "组织名称",
                    "把组织名称写进目标列，方便客户方在关系表里直接看到这一行挂的是哪个组织；"
                            + "入站不读它，认组织用的是 orgCode 与 orgExternalId"),
            new Field("primaryFlag", "是否主组织", "1 = 主组织，0 = 兼职组织"),
            new Field("jobTitle", "在该组织的职务", null),
            new Field("sortNo", "排序号", null));

    /** {@code nxi_role} 的可推字段。 */
    public static final List<Field> ROLE = List.of(
            new Field("id", "角色 ID", "IAM 内部自增 ID，外部库里通常没有对应含义，一般不用映射"),
            new Field("externalId", "外部角色 ID", "上游身份源里的角色 ID；IAM 自己建的角色为空"),
            new Field("code", "角色编码", "同一应用命名空间内唯一，通常作为外部库认「同一个角色」的自然键"),
            new Field("name", "角色名称", null),
            new Field("description", "描述", null),
            new Field("type", "角色类型", "SYSTEM / CUSTOM / APP"),
            new Field("riskLevel", "风险等级", "LOW / MEDIUM / HIGH / CRITICAL"),
            new Field("status", "状态", "ACTIVE / DISABLED"),
            new Field("maxMembers", "成员上限", "0 表示不限制"),
            new Field("reviewIntervalDays", "复核周期（天）", "0 表示不需要定期复核"));

    /** {@code nxi_permission} 的可推字段。 */
    public static final List<Field> PERMISSION = List.of(
            new Field("id", "权限点 ID", "IAM 内部自增 ID，外部库里通常没有对应含义，一般不用映射"),
            new Field("externalId", "外部权限点 ID", "上游身份源里的权限点 ID；IAM 自己建的为空"),
            new Field("code", "权限编码", "同一应用命名空间内唯一，形如 finance:invoice:approve"),
            new Field("name", "权限名称", null),
            new Field("description", "描述", null),
            new Field("resourceType", "资源类型", null),
            new Field("resourcePattern", "资源匹配模式", "支持通配，如 invoice:*"),
            new Field("action", "动作", "read / write / delete / approve / *"),
            new Field("category", "所属模块", "权限编码冒号前的部分"),
            new Field("riskLevel", "风险等级", "LOW / MEDIUM / HIGH / CRITICAL"),
            new Field("status", "状态", "ACTIVE / DISABLED"));

    /** {@code nxi_role_permission} 的可推字段。这一类没有可推的 ID，身份由两端自然键构成。 */
    public static final List<Field> ROLE_PERMISSION = List.of(
            new Field("roleExternalId", "角色外部 ID",
                    "入站靠它把关系行对应到本轮落库的角色，因此这一项必须映射。IAM 自建的角色推出去时它是空的；"
                            + "源库按编码关联时，让角色块只映射 code、不映射 externalId，"
                            + "连接器会拿编码当外部标识，两端就对得上了"),
            new Field("roleCode", "角色编码",
                    "把角色编码写进目标列，方便客户方按编码建外键。入站不用它定位两端 —— "
                            + "那一列请映射到 roleExternalId，否则保存时会被判为缺少入站定位字段"),
            new Field("permissionExternalId", "权限点外部 ID",
                    "入站定位权限点用的就是它，必须映射；源库按编码关联时的做法同 roleExternalId"),
            new Field("permissionCode", "权限编码",
                    "推送权限编码；入站不用它定位两端，理由同 roleCode"),
            new Field("effect", "效果", "ALLOW / DENY。入站同步只落 ALLOW，出站两类都推"));

    private static final Map<String, List<Field>> BY_OBJECT_TYPE = Map.of(
            SyncConstants.OBJECT_ORG, ORG,
            SyncConstants.OBJECT_USER_ORG, USER_ORG,
            SyncConstants.OBJECT_ROLE, ROLE,
            SyncConstants.OBJECT_PERMISSION, PERMISSION,
            SyncConstants.OBJECT_ROLE_PERMISSION, ROLE_PERMISSION);

    /**
     * 只出站、不入站的字段在控制台下拉里挂的提示前缀。
     *
     * <p>与 {@code SyncPushFieldProvider.INBOUND_ONLY_PREFIX} 是同一个问题的两个方向，
     * 走的也是同一条通道：hint 会原样成为下拉选项的 hover 文案
     * （{@code console/src/api/meta.ts} 把它写进 {@code title}）。放在这里而不是在两个
     * provider 里各写一份，是因为标记必须与 {@code OUTBOUND_ONLY} 一起修改才不会不一致。</p>
     */
    public static final String OUTBOUND_ONLY_PREFIX = "【只用于出站】";

    /**
     * 各类对象里<b>只出站、不入站</b>的字段。
     *
     * <p>判据是 {@code DatabaseConnector} 的五个行归一方法（{@code toSourceOrg}、
     * {@code toSourceUserOrg}、{@code toSourceRole}、{@code toSourcePermission}、
     * {@code toSourceRolePermission}）逐字段核对得到的：这些字段在词表里，出站会把它们写进目标列，
     * 但归一方法不读对应的列，所以入站永远读不回来，界面上看不出区别：
     * 管理员映射了 {@code ORG.level}，出站那一列写对了，同步回来时该列的值被丢弃。</p>
     *
     * <p>词表照给不删：客户方确实需要把 IAM 的层级、风险等级、成员上限推到自己的库里。
     * 要做的是说明方向 —— {@code SyncPushObjectFieldProviders} 读这一份给对应字段的 hint 打上
     * {@link #OUTBOUND_ONLY_PREFIX}。{@code OutboundFieldsTest} 校验这一份里的每个名字都在词表里，
     * 改字段名不会留下一个无效名字。</p>
     */
    private static final Map<String, Set<String>> OUTBOUND_ONLY = Map.of(
            SyncConstants.OBJECT_ORG, Set.of("id", "path", "level", "leaderUsername", "status"),
            SyncConstants.OBJECT_USER_ORG, Set.of("userUuid", "orgName"),
            SyncConstants.OBJECT_ROLE, Set.of("id", "maxMembers", "reviewIntervalDays"),
            SyncConstants.OBJECT_PERMISSION, Set.of("id"),
            SyncConstants.OBJECT_ROLE_PERMISSION, Set.of("roleCode", "permissionCode"));

    private OutboundFields() {
    }

    /** 该对象类型可映射的字段；未知类型返回空集，调用方据此拒绝而不是放行一切。 */
    public static List<Field> of(String objectType) {
        return BY_OBJECT_TYPE.getOrDefault(objectType, List.of());
    }

    /**
     * 该对象类型里只出站、不入站的字段名；未知类型返回空集。
     *
     * <p>USER 不在这一份里：它的方向标记由 {@code SyncPushFieldProvider} 自己维护 ——
     * 那一类的入站专用字段是 {@code ObjectSyncConfig.USER_INBOUND_ONLY}，
     * 出站专用的只有 {@code id} 与 {@code attributes.*}，两份都长在用户特有的语义上。</p>
     */
    public static Set<String> outboundOnlyOf(String objectType) {
        return OUTBOUND_ONLY.getOrDefault(objectType, Set.of());
    }

    /**
     * 该对象类型可映射的字段名。
     *
     * <p>USER 走 {@link DatabasePushPlan#PUSH_FIELDS}：那一份是既有用户推送的词表，
     * 还额外允许 {@code attributes.*} 前缀取租户自定义属性，两个特性都不适用于其余五类。</p>
     */
    public static Set<String> namesOf(String objectType) {
        if (SyncConstants.OBJECT_USER.equals(objectType)) {
            return DatabasePushPlan.PUSH_FIELDS;
        }
        return of(objectType).stream().map(Field::name).collect(java.util.stream.Collectors.toUnmodifiableSet());
    }

    /** 对象类型的人话名称，同步明细与报错文案用；未知类型原样回显，不猜。 */
    public static String labelOf(String objectType) {
        if (objectType == null) {
            return "对象";
        }
        return switch (objectType) {
            case SyncConstants.OBJECT_USER -> "用户";
            case SyncConstants.OBJECT_ORG -> "组织";
            case SyncConstants.OBJECT_USER_ORG -> "用户组织关系";
            case SyncConstants.OBJECT_ROLE -> "角色";
            case SyncConstants.OBJECT_PERMISSION -> "权限点";
            case SyncConstants.OBJECT_ROLE_PERMISSION -> "角色权限关系";
            default -> objectType;
        };
    }

    /**
     * 一条出站对象在同步明细里的展示名。
     *
     * <p>关系类对象没有单个「名字」，展示成「两端各取一个最能认出来的键」；其余三类按
     * 编码 → 名称 → 外部 ID → 自增 ID 的顺序取第一个非空值。刻意不返回 {@code null}：
     * 明细表里一行没有名字的记录等于让管理员去猜是哪一条数据推失败了。</p>
     */
    public static String displayName(OutboundObject object) {
        if (object == null) {
            return "(未知对象)";
        }
        return switch (object.objectType()) {
            case SyncConstants.OBJECT_USER_ORG -> relation(object,
                    List.of("username", "userUuid", "userExternalId"),
                    List.of("orgCode", "orgName", "orgExternalId"));
            case SyncConstants.OBJECT_ROLE_PERMISSION -> relation(object,
                    List.of("roleCode", "roleExternalId"),
                    List.of("permissionCode", "permissionExternalId"));
            default -> firstText(object, "code", "name", "externalId", "id");
        };
    }

    private static String relation(OutboundObject object, List<String> fromFields, List<String> toFields) {
        String from = firstText(object, fromFields.toArray(new String[0]));
        String to = firstText(object, toFields.toArray(new String[0]));
        return from + " → " + to;
    }

    private static String firstText(OutboundObject object, String... fields) {
        for (String field : fields) {
            Object value = object.value(field);
            if (value != null && !String.valueOf(value).isBlank()) {
                return String.valueOf(value);
            }
        }
        return "(空)";
    }
}

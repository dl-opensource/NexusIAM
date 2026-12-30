package com.nexusiam.sync.outbound;

import com.nexusiam.meta.IamFieldOption;
import com.nexusiam.meta.IamFieldProvider;
import com.nexusiam.sync.SyncConstants;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * 五类非用户对象（组织 / 用户组织关系 / 角色 / 权限点 / 角色权限关系）的字段词表 provider。
 *
 * <p>每一类对应 {@code GET /api/v1/meta/iam-fields?usage=} 的一个取值，控制台在
 * 「数据同步 → 对象配置 → 列映射」里用它渲染 IAM 侧的下拉框。词表直接取
 * {@link OutboundFields#of(String)}——那一份同时是保存期校验
 * （{@code ObjectSyncConfig.vocabularyOf}）的依据，两侧读同一份常量，
 * 才不会出现「界面上选得到、保存时被拒」或反过来的情况。</p>
 *
 * <p>五个类放在一个文件里是因为它们的实现完全一样，只有 {@code objectType} 与 {@code usage}
 * 两个字符串不同；拆成五个文件即把同一段逻辑重复五遍。{@link IamFieldProvider#usage()}
 * 全局唯一，所以仍然必须是五个 bean，{@code IamFieldCatalog} 会在启动时校验这一点。</p>
 *
 * <p>刻意不做租户过滤：这五类的字段是 IAM 自己的表结构，与租户无关
 * （用户那一类才有 {@code attributes.*} 这种按租户定义的扩展字段，
 * 见 {@link SyncPushFieldProvider}）。</p>
 *
 * <p>映射只配一次、两个方向共用，所以<b>只被一个方向识别的字段必须在选项里说明方向</b>：
 * {@link OutboundFields#outboundOnlyOf(String)} 列出的那几个由 {@code hintOf} 挂上
 * {@link OutboundFields#OUTBOUND_ONLY_PREFIX}。否则管理员照着下拉选了它，出站写对了、
 * 入站读不到，而界面从头到尾没有任何提示。</p>
 */
public final class SyncPushObjectFieldProviders {

    /** usage 取值，与 {@code console/src/api/meta.ts} 的 {@code IamFieldUsage} 一一对应。 */
    public static final String USAGE_ORG = "syncPushOrg";
    public static final String USAGE_USER_ORG = "syncPushUserOrg";
    public static final String USAGE_ROLE = "syncPushRole";
    public static final String USAGE_PERMISSION = "syncPushPermission";
    public static final String USAGE_ROLE_PERMISSION = "syncPushRolePermission";

    /** 值在 IAM 侧是整数列的字段，控制台的类型提示用。 */
    private static final Set<String> NUMBER_FIELDS = Set.of(
            "id", "level", "sortNo", "maxMembers", "reviewIntervalDays", "primaryFlag");

    /** 值在 IAM 侧是一个封闭词表的字段。 */
    private static final Set<String> ENUM_FIELDS = Set.of(
            "status", "type", "riskLevel", "effect", "action", "category", "resourceType");

    private SyncPushObjectFieldProviders() {
    }

    private static List<IamFieldOption> optionsOf(String objectType) {
        List<OutboundFields.Field> fields = OutboundFields.of(objectType);
        if (fields.isEmpty()) {
            // OutboundFields.BY_OBJECT_TYPE 少了一类。下拉框报错优于返回空清单：
            // 空清单表现为「这一类没有可映射的字段」，而实际原因是词表缺项
            throw new IllegalStateException("对象类型缺少字段词表: " + objectType);
        }
        String group = OutboundFields.labelOf(objectType) + "字段";
        Set<String> outboundOnly = OutboundFields.outboundOnlyOf(objectType);
        List<IamFieldOption> options = new ArrayList<>(fields.size());
        for (OutboundFields.Field field : fields) {
            options.add(new IamFieldOption(field.name(), field.label(), group,
                    typeOf(field.name()), hintOf(field, outboundOnly.contains(field.name())), false));
        }
        return options;
    }

    /**
     * 出站专用字段的 hint 前面挂方向标记；原本 hint 为 null 的字段只留标记，不拼出一个字面量 null。
     *
     * <p>这几个字段留在词表里是必要的（客户方确实要把 IAM 的层级、风险等级、成员上限推过去），
     * 但不标方向就等于让下拉框提供一个入站那一半被静默忽略的取值：管理员映射了它，
     * 出站写对了，同步回来那一列的值却读不到，而界面从头到尾没有任何提示。</p>
     */
    private static String hintOf(OutboundFields.Field field, boolean outboundOnly) {
        if (!outboundOnly) {
            return field.hint();
        }
        return field.hint() == null
                ? OutboundFields.OUTBOUND_ONLY_PREFIX
                : OutboundFields.OUTBOUND_ONLY_PREFIX + field.hint();
    }

    private static String typeOf(String name) {
        if (NUMBER_FIELDS.contains(name)) {
            return "number";
        }
        if (ENUM_FIELDS.contains(name)) {
            return "select";
        }
        return "email".equals(name) ? "email" : "text";
    }

    /** 五个 bean 共用的实现：把 {@code objectType} 与 {@code usage} 钉成常量，其余一律走 {@link #optionsOf}。 */
    private abstract static class Base implements IamFieldProvider {

        private final String objectType;
        private final String usage;

        Base(String objectType, String usage) {
            this.objectType = objectType;
            this.usage = usage;
        }

        @Override
        public String usage() {
            return usage;
        }

        @Override
        public List<IamFieldOption> options(Long tenantId) {
            return optionsOf(objectType);
        }
    }

    @Component
    public static class Org extends Base {
        public Org() {
            super(SyncConstants.OBJECT_ORG, USAGE_ORG);
        }
    }

    @Component
    public static class UserOrg extends Base {
        public UserOrg() {
            super(SyncConstants.OBJECT_USER_ORG, USAGE_USER_ORG);
        }
    }

    @Component
    public static class Role extends Base {
        public Role() {
            super(SyncConstants.OBJECT_ROLE, USAGE_ROLE);
        }
    }

    @Component
    public static class Permission extends Base {
        public Permission() {
            super(SyncConstants.OBJECT_PERMISSION, USAGE_PERMISSION);
        }
    }

    @Component
    public static class RolePermission extends Base {
        public RolePermission() {
            super(SyncConstants.OBJECT_ROLE_PERMISSION, USAGE_ROLE_PERMISSION);
        }
    }
}

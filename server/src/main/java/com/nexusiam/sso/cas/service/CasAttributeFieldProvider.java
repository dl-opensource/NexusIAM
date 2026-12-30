package com.nexusiam.sso.cas.service;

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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * CAS 服务「属性释放」白名单里可选的源属性词表。
 *
 * <p>名字一律取自 {@link CasProtocolService#RELEASABLE_FIELDS}，也就是
 * {@code CasProtocolService.principalAttributes} 真正会放进可释放属性表的那些键；
 * 再加上本租户已定义的扩展字段（它们被并进同一张表，键名就是字段键，不带任何前缀）。
 * 中文名与分组沿用 {@link BaseUserFields}，这里只补它没有的七项。</p>
 *
 * <p>白名单的<b>键</b>是下发给 CAS 客户端的属性名（会成为 XML 元素名），由对端说了算，
 * 不在这份词表里；这里管的是<b>值</b>那一侧，也就是「从主体的哪个属性取值」。
 * 取不到值时 {@code releaseAttributes} 直接跳过，既不报错也不记日志，
 * 所以 {@code CasServiceRegistry.serializeAttributeRelease} 在保存时按这份词表拦一道。</p>
 *
 * <p>还有第三类合法源名：协议桥接（{@code ProtocolBridgeService}）会把上游 claim 改名成任意目标名，
 * 改名后的名字同样能被释放。{@code CasServiceRegistry.requireReleasableSources} 认的是本租户
 * 全部启用中的桥接规则产出的名字，所以这里也照同一份清单列出来，单独归一组 ——
 * 下拉框比校验严就等于「界面上选不到、手填又存得进」，管理员只能去猜。
 * 「一份 CAS 服务配置对应哪个应用是运行时按服务地址定的」这个前提没有变，
 * 因此选到无关名字的后果写在每条候选的 hint 里，而不是靠不列出来回避。</p>
 */
@Component
@RequiredArgsConstructor
public class CasAttributeFieldProvider implements IamFieldProvider {

    public static final String USAGE = "casAttribute";

    /** 这些属性不是 {@code nxi_user} 的单列，{@link BaseUserFields} 里没有，只能在消费方这边描述。 */
    private static final Map<String, IamFieldOption> NON_COLUMN_FIELDS = nonColumnFields();

    /** 释放逻辑对这些属性做了不显而易见的取舍，不写出来管理员一定会踩。 */
    private static final Map<String, String> HINT_OVERRIDES = hintOverrides();

    private static final String GROUP_BRIDGED = "协议桥接改名";

    /**
     * 桥接目标名的取舍说清楚：能不能取到值取决于命中的是哪条桥接规则，
     * 而这是运行时按服务地址定的，配置期看不出来。
     */
    private static final String BRIDGED_HINT = "协议桥接把上游 claim 改名后的目标名，只有命中该桥接规则的应用才取得到值；"
            + "这里列的是本租户全部启用中的桥接规则，而一份 CAS 服务配置对应哪个应用是运行时按服务地址定的，"
            + "选到一个与当前客户端无关的名字，这条属性会因为取不到值被静默跳过（不报错、不记日志）";

    private final UserAttributeService attributeService;

    private final ProtocolBridgeService bridgeService;

    @Override
    public String usage() {
        return USAGE;
    }

    @Override
    public List<IamFieldOption> options(Long tenantId) {
        List<IamFieldOption> options = new ArrayList<>();
        for (String field : CasProtocolService.RELEASABLE_FIELDS) {
            options.add(describe(field));
        }
        options.addAll(attributeFields(tenantId));
        options.addAll(bridgedFields(tenantId, options));
        return options;
    }

    private IamFieldOption describe(String field) {
        IamFieldOption option = NON_COLUMN_FIELDS.containsKey(field)
                ? NON_COLUMN_FIELDS.get(field)
                : BaseUserFields.find(field);
        if (option == null) {
            // 走到这里说明 principalAttributes 新放了一个既不是 nxi_user 列、也没在这里登记的属性。
            // 下拉框报错优于缺项：缺项会使保存期校验连带拒绝这个新属性，
            // 表现为「下拉框里没有、手填也存不进去」。
            throw new IllegalStateException("CAS 可释放属性缺少描述: " + field);
        }
        String hint = HINT_OVERRIDES.get(field);
        return hint == null ? option : option.withHint(hint);
    }

    /**
     * 本租户已定义的扩展属性，源属性名就是字段键本身（没有前缀）。
     *
     * <p>{@code principalAttributes} 把主体携带的扩展属性全部并入，键名原样保留，
     * 因此这里也用不带前缀的字段键；同名时会<b>覆盖</b>基础属性，所以扩展字段定义里出现
     * {@code email} 这种键时，释放的是扩展属性里的值而不是用户表里的邮箱。</p>
     */
    private List<IamFieldOption> attributeFields(Long tenantId) {
        if (tenantId == null) {
            return List.of();
        }
        List<IamFieldOption> options = new ArrayList<>();
        for (UserAttrSchemaEntity schema : attributeService.activeSchemas(tenantId)) {
            options.add(UserAttributeService.fieldOption(schema, schema.getFieldKey(),
                    "源属性名就是扩展字段键，不带前缀；主体上该键没有值时这条属性被跳过。"
                            + "与基础属性同名时覆盖基础属性"));
        }
        return options;
    }

    /**
     * 本租户启用中的桥接规则产出的目标名，与 {@code requireReleasableSources} 认的是同一份清单。
     *
     * <p>已作为基础属性或扩展字段列出的名字不重复列出：校验用的是去重后的集合，
     * 重复列出只会使下拉框出现两条完全相同的候选。</p>
     */
    private List<IamFieldOption> bridgedFields(Long tenantId, List<IamFieldOption> alreadyListed) {
        if (tenantId == null) {
            return List.of();
        }
        Set<String> listed = new LinkedHashSet<>();
        for (IamFieldOption option : alreadyListed) {
            listed.add(option.name());
        }
        List<IamFieldOption> options = new ArrayList<>();
        for (String name : bridgeService.bridgedClaimNames(tenantId)) {
            if (listed.add(name)) {
                // 中文名就是它自己：桥接目标名是管理员在桥接规则里手填的，没有第二份叫法可查
                options.add(IamFieldOption.of(name, name, GROUP_BRIDGED, "text", BRIDGED_HINT));
            }
        }
        return options;
    }

    private static Map<String, IamFieldOption> nonColumnFields() {
        Map<String, IamFieldOption> map = new LinkedHashMap<>();
        map.put("tenantCode", IamFieldOption.of("tenantCode", "租户编码",
                BaseUserFields.GROUP_ACCOUNT, "text",
                "主体所属租户的编码，比租户主键稳定；多租户共用一个 CAS 客户端时靠它区分身份来自哪个租户"));
        map.put("principalType", IamFieldOption.of("principalType", "主体类型",
                BaseUserFields.GROUP_STATE, "select",
                "USER / SERVICE_ACCOUNT / AGENT；客户端靠它把人和机器账号分开，"
                        + "服务账号与智能体没有邮箱、手机号这类联系信息"));
        map.put("primaryOrgName", IamFieldOption.of("primaryOrgName", "主组织名称",
                BaseUserFields.GROUP_ORG, "text",
                "主组织的名称，不是组织 ID 也不是组织编码；用户没有主组织时这条属性不会被释放"));
        map.put("orgIds", IamFieldOption.of("orgIds", "所属组织 ID 列表",
                BaseUserFields.GROUP_ORG, "list",
                "主体所属全部组织的主键 ID，多值属性；要组织名请用 primaryOrgName"));
        map.put("groupCodes", IamFieldOption.of("groupCodes", "用户组编码列表",
                BaseUserFields.GROUP_ORG, "list",
                "主体所属用户组的编码，多值属性；是编码不是组名"));
        map.put("roleCodes", IamFieldOption.of("roleCodes", "角色编码列表",
                BaseUserFields.GROUP_ORG, "list",
                "主体持有的角色编码，多值属性；是编码不是角色名"));
        map.put("scopes", IamFieldOption.of("scopes", "授权范围",
                BaseUserFields.GROUP_STATE, "list",
                "只有服务账号与智能体主体带 scopes；普通用户会话上的 scopes 恒为空集合，"
                        + "而空集合在释放时会被跳过，给人类用户配这一项永远不会有值"));
        return Collections.unmodifiableMap(map);
    }

    private static Map<String, String> hintOverrides() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("username", "登录名，可改可复用；客户端拿它当持久标识时，用户改名就等于换了个人");
        map.put("mobile", "手机号，不含国家码；值为空或空白时这条属性不会被释放，客户端不要按「一定存在」处理");
        map.put("primaryOrgId", "主组织的数字主键，不是组织编码；组织重建后 ID 会变，跨系统关联更稳妥的是编码或名称");
        return Collections.unmodifiableMap(map);
    }
}

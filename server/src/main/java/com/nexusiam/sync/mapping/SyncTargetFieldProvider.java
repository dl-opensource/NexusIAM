package com.nexusiam.sync.mapping;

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
 * 身份源「字段映射」的目标字段词表。
 *
 * <p>基础目标一律取自 {@link FieldMapper#SUPPORTED_TARGETS}，也就是 {@code FieldMapper.map}
 * 里那个 switch 识别的名字；中文名与分组则来自 {@link BaseUserFields}，只写一次。
 * 这里只补两类内容：{@code BaseUserFields.find()} 返回 null 因而必须自行描述的目标，
 * 以及与直觉不符、必须写进 hint 的行为（大写化、日期解析、外部标识不是名字）。</p>
 */
@Component
@RequiredArgsConstructor
public class SyncTargetFieldProvider implements IamFieldProvider {

    public static final String USAGE = "syncTarget";

    /**
     * {@code BaseUserFields.find()} 查不到、只能在消费方这边描述的目标。
     *
     * <p>两种原因都会落在这里：{@code orgExternalIds} / {@code groupExternalIds} / {@code attributes}
     * 不是 {@code nxi_user} 的列；{@code uuid} 是列，但被刻意归进
     * {@code BaseUserFields.exclusions()}——它不是可填写的资料，也不该由外部系统随意指定，
     * 唯一的合法写入路径就是这里的同步映射（且仅创建时）。两者的共同点是 {@code BASE} 里没有，
     * 不在本表登记，{@link #describe} 就会抛。</p>
     */
    private static final Map<String, IamFieldOption> NON_COLUMN_TARGETS = nonColumnTargets();

    /** 映射器对这些目标做了不显而易见的加工，不写出来管理员一定会踩。 */
    private static final Map<String, String> HINT_OVERRIDES = hintOverrides();

    private final UserAttributeService attributeService;

    @Override
    public String usage() {
        return USAGE;
    }

    @Override
    public List<IamFieldOption> options(Long tenantId) {
        List<IamFieldOption> options = new ArrayList<>();
        for (String target : FieldMapper.SUPPORTED_TARGETS) {
            options.add(describe(target));
        }
        options.addAll(attributeTargets(tenantId));
        return options;
    }

    private IamFieldOption describe(String target) {
        IamFieldOption option = NON_COLUMN_TARGETS.containsKey(target)
                ? NON_COLUMN_TARGETS.get(target)
                : BaseUserFields.find(target);
        if (option == null) {
            // 走到这里说明 map 的 switch 加了一个既不是 nxi_user 列、也没在这里登记的目标。
            // 下拉框报错优于缺项：缺项会使保存期校验连带拒绝这个新目标，
            // 新功能上线即不可用，且表现为「下拉框里没有、手填也存不进去」。
            throw new IllegalStateException("同步映射目标缺少字段描述: " + target);
        }
        String hint = HINT_OVERRIDES.get(target);
        return hint == null ? option : option.withHint(hint);
    }

    /**
     * 本租户已定义的扩展属性，目标是 {@code attributes.<字段键>} 这种带前缀的写法。
     *
     * <p>只列启用中的：映射到一个没定义的键，同步那一行用户时必然以「未定义的扩展字段」失败；
     * 映射到一个已停用的键，则会以「扩展字段已停用」失败（停用是「不再接受写入」，不是「当作不存在」）。
     * 两种都让它在下拉框里出现等于递刀子。</p>
     */
    private List<IamFieldOption> attributeTargets(Long tenantId) {
        if (tenantId == null) {
            return List.of();
        }
        List<IamFieldOption> options = new ArrayList<>();
        for (UserAttrSchemaEntity schema : attributeService.activeSchemas(tenantId)) {
            options.add(UserAttributeService.fieldOption(schema,
                    FieldMapper.ATTRIBUTES_PREFIX + schema.getFieldKey(),
                    "写进 nxi_user.attributes 的单个扩展属性；目标名必须带 "
                            + FieldMapper.ATTRIBUTES_PREFIX + " 前缀，只写字段键会被当成一个新键另存一份"));
        }
        return options;
    }

    private static Map<String, IamFieldOption> nonColumnTargets() {
        Map<String, IamFieldOption> map = new LinkedHashMap<>();
        map.put("uuid", IamFieldOption.of("uuid", "用户 UUID",
                BaseUserFields.GROUP_ACCOUNT, "text",
                "系统生成的对外主体标识（32 位十六进制），也是 OIDC 令牌 sub 可选的取值来源之一。"
                        + "仅在创建用户时写入，已存在的用户不会被改写——它是跨系统关联的锚点，"
                        + "被同步覆盖等于把这个人的历史数据整体搬到另一个人身上；"
                        + "留空则由本系统自行生成。数据库主键 id 不可由同步写入。"));
        map.put("orgExternalIds", IamFieldOption.of("orgExternalIds", "组织外部标识列表",
                BaseUserFields.GROUP_ORG, "list",
                "值是一组「组织在源系统里的外部标识」，既不是组织名也不是 IAM 的组织编码；"
                        + "同步器拿它去解析落地组织，填名字会一个都解析不到"));
        map.put("groupExternalIds", IamFieldOption.of("groupExternalIds", "用户组外部标识列表",
                BaseUserFields.GROUP_ORG, "list",
                "与 orgExternalIds 同理，填的是用户组在源系统里的外部标识，追加到已有绑定之上而不是覆盖"));
        map.put("attributes", IamFieldOption.of("attributes", "扩展属性整体",
                BaseUserFields.GROUP_CUSTOM, "textarea",
                "源值必须是一个对象（键为扩展字段键），整个并入 nxi_user.attributes；"
                        + "源值不是对象时这条规则一声不响地不生效，只想写一个属性请用 attributes.<字段键>"));
        return Collections.unmodifiableMap(map);
    }

    private static Map<String, String> hintOverrides() {
        // uuid 刻意不在这里：withHint 是整体替换，而它「仅创建时写入」那段警告已经写在
        // nonColumnTargets 的选项上，这里再补一条只会静默覆盖那段说明。
        Map<String, String> map = new LinkedHashMap<>();
        map.put("status", "映射器会把值整体转成大写，源系统给 active 也能落库；"
                + "取值必须是 IAM 的账号状态枚举，非 ACTIVE 的账号登不进来");
        map.put("userType", "与 status 一样会被整体转成大写，默认 EMPLOYEE");
        map.put("hireDate", "按日期解析：接受 yyyy-MM-dd、yyyy/MM/dd、yyyyMMdd、带时间的写法与毫秒时间戳；"
                + "解析不出来就是 null，该字段保持原值不动，不会报错");
        map.put("externalId", "身份源里的唯一标识，也是匹配键 externalId 用来认人的值；"
                + "改动它等于换了一个人，下一轮同步会另建一个账号");
        return Collections.unmodifiableMap(map);
    }
}

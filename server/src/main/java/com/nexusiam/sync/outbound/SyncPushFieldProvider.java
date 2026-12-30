package com.nexusiam.sync.outbound;

import com.nexusiam.identity.entity.UserAttrSchemaEntity;
import com.nexusiam.identity.service.UserAttributeService;
import com.nexusiam.meta.BaseUserFields;
import com.nexusiam.meta.IamFieldOption;
import com.nexusiam.meta.IamFieldProvider;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.DatabasePushPlan;
import com.nexusiam.sync.connector.ObjectSyncConfig;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 用户这一类「IAM 字段 → 目标列」映射里 IAM 那一侧的词表。
 *
 * <p>这份映射<b>入站与出站共用</b>（{@code config.objects.USER}），因此候选取的是
 * {@link ObjectSyncConfig#vocabularyOf}——出站那份 {@link DatabasePushPlan#PUSH_FIELDS}
 * 与入站专用的 {@link ObjectSyncConfig#USER_INBOUND_ONLY} 的并集。少给任何一侧，
 * 下拉框就会禁掉一个后端明明接受的名字。</p>
 *
 * <p>扩展属性用 {@link DatabasePushPlan#ATTRIBUTE_PREFIX} 前缀寻址，只列本租户已定义的。
 * 与消费方共用同一份常量，是 {@link IamFieldProvider} 的硬约定。</p>
 *
 * <p>为什么不复用入站那份 {@code syncTarget}：两者的<b>范围</b>不同。入站的目标是
 * {@code nxi_user} 的列（含 {@code primaryOrgId}、{@code userType} 等），
 * 而这一份是「能在源库的一张表里找到对应列」的字段——{@code orgExternalIds}、{@code id}
 * 只在这里有，{@code primaryOrgId}、{@code attributes}（整体并入）只在入站有，
 * {@code uuid} 两边都有但语义不对称（出站随便推，入站只在创建用户时写一次）。
 * 拿入站的清单给出站用，下拉框里就会出现 {@code DatabasePushPlan.requirePushField}
 * 必定拒绝的名字：管理员从一份看似权威的清单里选了它，保存时才报错，比不给下拉框更糟。</p>
 */
@Component
@RequiredArgsConstructor
public class SyncPushFieldProvider implements IamFieldProvider {

    public static final String USAGE = "syncPushSource";

    /**
     * 入站专用字段的提示前缀。这两个字段出站时会被 {@code outboundColumnByField} 丢掉。
     *
     * <p>反方向的标记是 {@link OutboundFields#OUTBOUND_ONLY_PREFIX}，本类给 {@code id}
     * 与 {@code attributes.*} 挂的就是它 —— 同一份 columnMapping 两个方向共用，
     * 只被一个方向认的字段必须自己说清是哪一边。</p>
     */
    private static final String INBOUND_ONLY_PREFIX = "【只用于入站】";

    /**
     * {@code BaseUserFields.find()} 查不到、只能在这里描述的字段。
     *
     * <p>{@code orgExternalIds} 不是 {@code nxi_user} 的列；{@code id} 与 {@code uuid} 是列，
     * 但被刻意归进 {@code BaseUserFields.exclusions()}（都不是可由外部系统填写的资料）；
     * {@code lastModified} 是源库那一列的语义名字，IAM 侧对应的是 {@code nxi_user.updated_at}，
     * 不作为可映射的资料字段。因此这一处不登记，{@link #describe} 就会抛，整个下拉框直接报错。</p>
     */
    private static final Map<String, IamFieldOption> NON_COLUMN_FIELDS = nonColumnFields();

    /** 这几个字段写出去的值与 IAM 里存的不是一回事，不写进 hint 管理员一定会踩。 */
    private static final Map<String, String> HINT_OVERRIDES = hintOverrides();

    private final UserAttributeService attributeService;

    @Override
    public String usage() {
        return USAGE;
    }

    @Override
    public List<IamFieldOption> options(Long tenantId) {
        List<IamFieldOption> options = new ArrayList<>();
        for (String field : ObjectSyncConfig.vocabularyOf(SyncConstants.OBJECT_USER)) {
            options.add(describe(field));
        }
        options.addAll(attributeFields(tenantId));
        return options;
    }

    private IamFieldOption describe(String field) {
        IamFieldOption option = NON_COLUMN_FIELDS.containsKey(field)
                ? NON_COLUMN_FIELDS.get(field)
                : BaseUserFields.find(field);
        if (option == null) {
            // 走到这里说明 PUSH_FIELDS 加了一个既不是 nxi_user 列、也没在这里登记的字段。
            // 下拉框报错优于缺项：缺项即意味着这个新字段永远无法配置。
            throw new IllegalStateException("反向推送字段缺少描述: " + field);
        }
        String hint = HINT_OVERRIDES.get(field);
        return hint == null ? option : option.withHint(hint);
    }

    /**
     * 本租户已定义的扩展属性，写法是 {@code attributes.<字段键>}。
     *
     * <p>只列已定义的：推一个没定义的键过去，取到的值恒为 null，
     * 目标列会被一路写成空——界面上看着映射生效了，客户方的表里那一列却永远是 NULL。</p>
     */
    private List<IamFieldOption> attributeFields(Long tenantId) {
        if (tenantId == null) {
            return List.of();
        }
        List<IamFieldOption> options = new ArrayList<>();
        for (UserAttrSchemaEntity schema : attributeService.activeSchemas(tenantId)) {
            options.add(UserAttributeService.fieldOption(schema,
                    DatabasePushPlan.ATTRIBUTE_PREFIX + schema.getFieldKey(),
                    OutboundFields.OUTBOUND_ONLY_PREFIX
                            + "把 nxi_user.attributes 里的这一个扩展属性写回目标列；"
                            + "名字必须带 " + DatabasePushPlan.ATTRIBUTE_PREFIX + " 前缀，"
                            + "属性没值时写入 NULL。入站不从这一列读回扩展属性 —— "
                            + "要把源列落成 IAM 的扩展属性，用的是「字段映射 fieldMapping」那一层"
                            + "（它对全部连接器都生效），不是这里的列映射"));
        }
        return options;
    }

    private static Map<String, IamFieldOption> nonColumnFields() {
        Map<String, IamFieldOption> map = new LinkedHashMap<>();
        // 这两个刻意不进 hintOverrides：那张表记的是「写出去的值与 IAM 里存的不是一回事」，
        // 而 id / uuid 写出去的正是原值，提示语属于字段本身。
        map.put("id", IamFieldOption.of("id", "用户 ID（数据库主键）",
                BaseUserFields.GROUP_ACCOUNT, "number",
                OutboundFields.OUTBOUND_ONLY_PREFIX
                        + "NexusIAM 的自增主键。推送后供目标系统保存一个指向本平台的稳定引用；"
                        + "入站的写入目标与匹配键均不含 id，"
                        + "源系统该列存放的是其自身命名空间内的整数，与本平台主键必然冲突"));
        map.put("uuid", IamFieldOption.of("uuid", "用户 UUID",
                BaseUserFields.GROUP_ACCOUNT, "text",
                "系统生成的对外主体标识（32 位十六进制），不随改名变化、跨租户不重复，"
                        + "比 id 更适合当对方那边的关联键；映射到对方主键列之前先确认那一列宽度不小于 32。"
                        + "入站把它映射回来时只在创建用户时生效，已存在的用户不会被改写"));
        map.put("orgExternalIds", IamFieldOption.of("orgExternalIds", "组织外部标识列表",
                BaseUserFields.GROUP_ORG, "list",
                "用户所属组织在源系统里的外部标识，多个值用逗号连接后写进一列；"
                        + "一个组织都没有时写入 NULL，不是空串"));
        map.put("lastModified", IamFieldOption.of("lastModified", "源侧最后修改时间",
                BaseUserFields.GROUP_STATE, "date", INBOUND_ONLY_PREFIX
                        + "读源库那一列的水位时间，用于判断增量同步要拉哪些行；IAM 侧不会存下它"));
        return Collections.unmodifiableMap(map);
    }

    private static Map<String, String> hintOverrides() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("externalId", "该用户在源系统里的标识，通常就是映射到主键列的那一个；"
                + "它为空的用户会被整条跳过并记一条失败明细——不会回落到 username，"
                + "因为主键为空时 UPSERT 会退化成每轮插一条新行");
        map.put("status", "写出去的不是 IAM 的状态枚举原值，而是 statusValueActive / statusValueDisabled "
                + "两个配置项映射后的值；停用、离职、锁定一律按「停用」写，不会删行");
        map.put("username", "IAM 的登录名。它可能与客户方 HR 表里的登录名不是同一套命名，"
                + "映射到主键列之前先确认两边对得上");
        map.put("hireDate", INBOUND_ONLY_PREFIX + "从源库读进 IAM 的 nxi_user.hire_date；"
                + "出站不写这一列——IAM 里的入职日期不是客户方 HR 表的权威值，写回去会覆盖对方的数据");
        map.put("lastModified", INBOUND_ONLY_PREFIX + "读源库那一列的水位时间，"
                + "用于判断增量同步要拉哪些行；出站不写这一列");
        return Collections.unmodifiableMap(map);
    }
}

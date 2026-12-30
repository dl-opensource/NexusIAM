package com.nexusiam.sync.vo;

import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.ObjectSyncConfig;
import com.nexusiam.sync.outbound.OutboundFields;
import com.nexusiam.sync.service.SourceConfigValidator;
import io.swagger.v3.oas.annotations.media.Schema;

import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * 身份源类型元数据：控制台据此渲染「新增身份源」表单。
 *
 * <p>数据全部来自 {@link SourceConfigValidator} 的契约与真实连接器的能力声明，
 * 不存在第二份手写的类型清单——否则新增连接器时界面必然漏掉它。</p>
 *
 * @param type          类型标识，写入 {@code nxi_id_source.type}
 * @param available     连接器是否已在当前进程注册；false 表示 DDL 允许但运行期不可用
 * @param capabilities  能力声明，未注册时为 {@code null}
 * @param required      必填键分组，每组内任填一个即可
 * @param knownKeys     该类型支持的全部配置键（含引擎通用键）
 * @param sensitiveKeys 其中会被加密存储、且永不明文返回的凭据键
 * @param pushKeys      该类型在 {@code reverse_push_config} 里专有的键；所有类型共有的
 *                      {@code scope / batchSize / maxUsers / maxObjects} 见
 *                      {@link SourceConfigValidator#PUSH_COMMON_KEYS}
 * @param objectTypes   六类对象在 {@code config.objects} 下的同步契约；
 *                      不支持统一对象配置的类型为空列表
 * @param dataTypes     六类数据分类在本类型下的可选性（label/说明/supported/reason），
 *                      供控制台渲染分类多选并禁选本类型同步不了的那几项
 */
@Schema(description = "身份源类型元数据")
public record SourceTypeVO(
        @Schema(description = "类型标识，写入 nxi_id_source.type", example = "LDAP") String type,
        @Schema(description = "连接器是否已在当前进程注册；false 表示 DDL 允许但运行期不可用") boolean available,
        @Schema(description = "能力声明") ConnectorCapabilityVO capabilities,
        @Schema(description = "必填键分组，每组内任填一个即可") List<RequiredGroupVO> required,
        @Schema(description = "该类型支持的全部配置键（含引擎通用键）") Set<String> knownKeys,
        @Schema(description = "其中会被加密存储、且永不明文返回的凭据键") Set<String> sensitiveKeys,
        @Schema(description = "该类型在 reverse_push_config 里专有的键；通用推送键另见 PUSH_COMMON_KEYS")
        Set<String> pushKeys,
        @Schema(description = "六类对象在 config.objects 下的同步契约；不支持的类型为空")
        List<ObjectSyncTypeVO> objectTypes,
        @Schema(description = "六类数据分类在本类型下的可选性；供控制台渲染多选与禁选")
        List<DataTypeVO> dataTypes) {

    /**
     * 一组「至少填一个」的必填键。
     *
     * @param label 中文标签，直接用于表单红星提示
     * @param anyOf 可选键名，任填一个
     */
    @Schema(description = "必填键分组")
    public record RequiredGroupVO(
            @Schema(description = "中文标签", example = "LDAP 服务地址") String label,
            @Schema(description = "可选键名，任填一个") List<String> anyOf) {
    }

    /**
     * 一类对象在 {@code config.objects.<objectType>} 下的同步契约。
     *
     * <p>四个字段没有一个是界面自行定义的：{@code relation} 与 {@code inboundKeys} 直接取自
     * {@link ObjectSyncConfig}（后者就是保存期闸门 {@code requireInboundKeys} 读的那份），
     * {@code inboundOnlyFields} 取自 {@link ObjectSyncConfig#USER_INBOUND_ONLY}
     * （出站那一侧会剔除它们）。前端重复维护一份时，管理员照界面提示填完仍可能被拒。</p>
     *
     * @param objectType        块键，写进配置时的原样拼法（大写）
     * @param label             中文标签
     * @param relation          关系类：主键列要填两个（两端各一个），其余类只填一个
     * @param inboundKeys       入站定位字段，外层「都要满足」、内层「满足其一」
     * @param inboundOnlyFields 词表里只对入站有意义的字段，出站不会写回它们
     */
    @Schema(description = "一类对象在 config.objects 下的同步契约")
    public record ObjectSyncTypeVO(
            @Schema(description = "块键", example = "USER_ORG") String objectType,
            @Schema(description = "中文标签", example = "用户组织关系") String label,
            @Schema(description = "关系类的主键列要填两个（两端各一个）") boolean relation,
            @Schema(description = "入站定位字段分组，外层都要满足、内层满足其一") List<List<String>> inboundKeys,
            @Schema(description = "只对入站有意义的字段，出站会剔除") List<String> inboundOnlyFields) {
    }

    /**
     * 一类数据在 {@code nxi_id_source.data_types} 里的可选性与说明。
     *
     * <p>{@code supported} 来自连接器的<b>类型层</b>答案（不看具体配置），所以它表示
     * 「该类型能否同步这一类」。保存期另有一次按配置收窄的硬拒；两者不同步是刻意设计：</p>
     * <ul>
     *   <li>禁选只看类型层，否则表单里的配置尚未填完时所有选项都会变灰，无法开始填写；</li>
     *   <li>给 LDAP 勾 {@code ROLE} 这种类型层即不支持的，靠 {@code supported=false} 禁选 + 保存期硬拒；
     *       给 DATABASE 勾 {@code ROLE} 但未配 {@code roleQuery}，类型层支持、实例层不支持，
     *       只能靠保存期拦。</li>
     * </ul>
     *
     * @param type        分类取值，写进 {@code data_types} 的原样拼法（大写）
     * @param label       中文标签
     * @param description 勾选后该分类要做什么、靠哪块配置驱动，供控制台按勾选展示
     * @param supported   本类型能否同步这一类
     * @param reason      不支持时的原因（支持时为 {@code null}）
     */
    @Schema(description = "一类数据在 data_types 里的可选性与说明")
    public record DataTypeVO(
            @Schema(description = "分类取值", example = "USER_ORG") String type,
            @Schema(description = "中文标签", example = "用户组织关系") String label,
            @Schema(description = "勾选后的配置信息与说明") String description,
            @Schema(description = "本类型能不能同步这一类") boolean supported,
            @Schema(description = "不支持时的原因；支持时为空") String reason) {
    }

    /**
     * 六类分类的固定文案（type → label + description）。
     *
     * <p>label 直接复用 {@link OutboundFields#labelOf}（与 {@link #OBJECT_TYPE_CONTRACTS} 同源），
     * 不重复一份中文表；description 只补“这一类干什么、靠哪块配置驱动”。</p>
     */
    private static String descriptionOf(String objectType) {
        return switch (objectType) {
            case SyncConstants.OBJECT_USER -> "同步用户账号本身（建号、改资料、停用与删除）";
            case SyncConstants.OBJECT_ORG -> "同步组织结构（部门的增改与层级）";
            case SyncConstants.OBJECT_USER_ORG -> "同步用户与组织的归属关系（可单独勾选，只改归属、不动用户其余列）";
            case SyncConstants.OBJECT_ROLE -> "同步角色主数据（落地到 targetAppId 指定应用，空为平台档）";
            case SyncConstants.OBJECT_PERMISSION -> "同步权限点主数据（同上）";
            case SyncConstants.OBJECT_ROLE_PERMISSION -> "同步角色与权限点的关系";
            default -> "";
        };
    }

    public static SourceTypeVO from(SourceConfigValidator.TypeContract contract) {
        if (contract == null) {
            return null;
        }
        List<RequiredGroupVO> required = contract.required().stream()
                .map(group -> new RequiredGroupVO(group.label(), List.copyOf(group.anyOf())))
                .toList();
        return new SourceTypeVO(contract.type(),
                contract.capabilities() != null,
                ConnectorCapabilityVO.from(contract.capabilities()),
                required,
                new TreeSet<>(contract.knownKeys()),
                new TreeSet<>(contract.sensitiveKeys()),
                new TreeSet<>(contract.pushKeys()),
                // 判据是契约里认不认 objects 这个容器键，不是「类型名等于 DATABASE」：
                // 后一种写法在下一个支持统一对象配置的连接器上线时必然漏掉它
                contract.knownKeys().contains(ObjectSyncConfig.KEY_OBJECTS) ? OBJECT_TYPE_CONTRACTS : List.of(),
                dataTypeOptions(contract.dataTypes(), contract.capabilities()));
    }

    /**
     * 六类分类的可选列表，顺序即 {@link ObjectSyncConfig#OBJECT_TYPES}。
     *
     * <p>不支持的原因按能力位拼（{@code full}/{@code org}/{@code authorization}），而不是
     * 把七条文案写死在表里——下一个连接器的能力位一变，硬写的理由就与实际不符。</p>
     */
    private static List<DataTypeVO> dataTypeOptions(Set<String> supported,
                                                    com.nexusiam.sync.connector.ConnectorCapabilities caps) {
        Set<String> supportedSet = supported == null ? Set.of() : supported;
        List<DataTypeVO> options = new java.util.ArrayList<>();
        for (String type : ObjectSyncConfig.OBJECT_TYPES) {
            boolean ok = supportedSet.contains(type);
            options.add(new DataTypeVO(type, OutboundFields.labelOf(type), descriptionOf(type), ok,
                    ok ? null : unsupportedReason(type, caps)));
        }
        return options;
    }

    private static String unsupportedReason(String type,
                                            com.nexusiam.sync.connector.ConnectorCapabilities caps) {
        if (caps == null) {
            return "连接器未在当前进程注册，无法同步";
        }
        boolean userCat = SyncConstants.OBJECT_USER.equals(type);
        boolean orgCat = SyncConstants.OBJECT_ORG.equals(type)
                || SyncConstants.OBJECT_USER_ORG.equals(type);
        boolean authzCat = SyncConstants.OBJECT_ROLE.equals(type)
                || SyncConstants.OBJECT_PERMISSION.equals(type)
                || SyncConstants.OBJECT_ROLE_PERMISSION.equals(type);
        if (userCat) {
            return "该类型不支持用户同步";
        }
        if (orgCat) {
            return "该类型不支持组织与用户组织关系同步";
        }
        if (authzCat) {
            return "该类型不支持角色 / 权限点同步（协议源无授权主数据模型）";
        }
        return "该类型不支持同步" + OutboundFields.labelOf(type);
    }

    /**
     * 六类对象的契约，顺序即 {@link ObjectSyncConfig#OBJECT_TYPES}（同步执行顺序）。
     *
     * <p>六份对任何支持统一对象配置的类型都一样，也不随 {@code tenantId} 变化，所以算一次就够：
     * 字段词表本身（{@code attributes.*} 那一档要按租户取）走
     * {@code GET /api/v1/meta/iam-fields?usage=}，这里只下发「这一类有哪些定位字段、是不是关系类」。</p>
     *
     * <p>刻意不叫 {@code objectTypes()}：那正是本记录第 8 个分量的访问器名，
     * 同名的私有静态方法会被 javac 判成「accessor method must be public」。</p>
     */
    private static final List<ObjectSyncTypeVO> OBJECT_TYPE_CONTRACTS = ObjectSyncConfig.OBJECT_TYPES.stream()
            .map(objectType -> new ObjectSyncTypeVO(objectType,
                    OutboundFields.labelOf(objectType),
                    ObjectSyncConfig.RELATION_TYPES.contains(objectType),
                    ObjectSyncConfig.inboundKeyGroupsOf(objectType),
                    SyncConstants.OBJECT_USER.equals(objectType)
                            ? ObjectSyncConfig.USER_INBOUND_ONLY
                            : List.of()))
            .toList();

    /** 类型名在 DDL 里合法、但当前进程没有对应连接器时的降级视图。 */
    public static SourceTypeVO unavailable(String type) {
        return new SourceTypeVO(type, false, null, List.of(), Set.of(), Set.of(), Set.of(), List.of(),
                dataTypeOptions(Set.of(), null));
    }
}

package com.nexusiam.sync.engine;

import com.nexusiam.sync.SyncConstants;
import lombok.Builder;
import lombok.Data;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 一次同步运行的上下文。把「身份源配置 + 任务标识 + 计数器 + 本轮已见记录」聚在一起，
 * 使 {@code SyncEngine#applyUser} 可以被单测直接驱动，而不需要 Spring 容器或数据库。
 */
@Data
@Builder
public class SyncRunContext {

    private Long tenantId;
    private Long sourceId;
    private Long jobId;
    /** 身份源类型，同时作为 nxi_user_link.provider_type */
    private String sourceType;
    /**
     * 本身份源勾选的数据分类（{@code nxi_id_source.data_types}）。
     *
     * <p>{@code null} / 空 = <b>不按分类过滤</b>，沿用连接器能力全跑；
     * 非空时入站的四个阶段、删除检测、试跑计数与出站阶段一律走 {@link #syncs} 判定。</p>
     *
     * <p>与 {@link ConnectorCapabilities} 分开：能力位是「这个类型理论上能不能」，
     * 本集合是「管理员这一份源要不要」，两者求交才是本轮真正做的事。</p>
     */
    private Set<String> dataTypes;
    /** SOURCE_WINS / IAM_WINS / FIELD_MERGE */
    private String conflictStrategy;
    private List<String> mergeFields;
    private List<String> matchKeys;
    /** 源字段 -> IAM 字段映射，原样交给 FieldMapper */
    private Map<String, Object> fieldMapping;
    private boolean autoCreateUser;
    private boolean autoDisableUser;
    private boolean autoDeleteUser;
    /** 同步落地的根组织；源用户没有可解析的部门时挂在这里 */
    private Long targetOrgId;
    /**
     * 租户根组织（{@code nxi_org.parent_id = 0} 的那一条）的 ID，没有则为 {@code null}。
     *
     * <p>只作为「源侧没有上级」时的兜底父级，排在有明确配置的 {@link #targetOrgId} 之后。
     * 没有它，源系统根部门下的第一层部门会以 {@code parent_id = 0} 落库，
     * 形成与根组织（{@code code = ROOT}）平级的第二棵组织树。</p>
     */
    private Long rootOrgId;
    /** 角色与权限点的落地应用；空表示 IAM 平台自身（app_id = 0） */
    private Long targetAppId;
    private String operator;
    /** 试跑：只解析与匹配，不落库 */
    private boolean dryRun;
    /** 是否允许做删除检测（仅全量同步且未取消时为 true） */
    private boolean deletionDetection;
    /**
     * 本轮是否为增量同步。
     *
     * <p>刻意不复用 {@code !deletionDetection}：取值虽相反但语义不同，用取反推断会让
     * 「本轮没 SELECT 到该用户的部门」与「该用户没有部门」在读取处无法区分。</p>
     */
    private boolean incremental;
    /**
     * 是否把 CREATE / UPDATE 也写进 nxi_sync_log。默认 false：一次全量同步可能几十万条，
     * 明细表只保留 FAIL / SKIP / DISABLE / DELETE 这些需要人工介入的记录。
     */
    private boolean logAllActions;

    /** 本轮已创建 / 命中的组织：externalId -> nxi_org.id */
    @Builder.Default
    private Map<String, Long> orgIdByExternalId = new ConcurrentHashMap<>();

    /**
     * 本轮已创建 / 命中的角色：externalId -> nxi_role.id，供角色权限关系解析两端。
     *
     * <p>只查本轮的内存映射、不回数据库兜底，依赖一条不变量：<b>三个授权查询从不按增量水位过滤</b>
     * （{@code DatabaseConnector.pull} 里的水位只作用于 userQuery），因此每轮都读到源库的
     * 全量角色 / 权限点 / 关系，映射对本身份源是完备的。</p>
     *
     * <p>若给 roleQuery 加上水位过滤，关系解析会静默漏绑——「本轮没 SELECT 到」与「本来就没有」
     * 不可区分，且漏绑的权限没有任何报错。</p>
     */
    @Builder.Default
    private Map<String, Long> roleIdByExternalId = new ConcurrentHashMap<>();

    /** 本轮已创建 / 命中的权限点：externalId -> nxi_permission.id，完备性依据同 {@link #roleIdByExternalId} */
    @Builder.Default
    private Map<String, Long> permissionIdByExternalId = new ConcurrentHashMap<>();

    /** 本轮在源系统里出现过的用户 externalId，用于全量同步后的删除检测 */
    @Builder.Default
    private Set<String> seenExternalIds = ConcurrentHashMap.newKeySet();

    /**
     * 本轮在源系统里出现过的组织 externalId，用于全量同步收尾的「源侧已消失」检测。
     *
     * <p>与 {@link #orgIdByExternalId} 不同：那张表只收<b>落库成功</b>的组织，
     * 这里在 {@code upsertFromSource} 之前打点。写库失败的组织必须算「本轮见过」，
     * 否则临时写库失败会被当成上游删除，下一轮全量同步把它停用。</p>
     */
    @Builder.Default
    private Set<String> seenOrgExternalIds = ConcurrentHashMap.newKeySet();

    /** 组织 externalId -> 组织名，仅用于明细日志展示 */
    @Builder.Default
    private Map<String, String> orgNameByExternalId = new ConcurrentHashMap<>();

    /**
     * 本轮已创建 / 命中的组织：code -> externalId。
     *
     * <p>只为「用户组织关系表用组织<b>编码</b>而不是组织 ID 关联」这一种表结构存在：
     * {@code SourceUser.orgExternalIds} 与 {@code SyncRunContext.orgIdOf} 认的都是 externalId，
     * 关系行给的是编码时需要一步翻译。组织编码在同一租户内唯一，映射因此良定义；
     * 源里出现重复编码时按先到先得，与 {@code orgIdByExternalId} 一致。</p>
     */
    @Builder.Default
    private Map<String, String> orgExternalIdByCode = new ConcurrentHashMap<>();

    @Builder.Default
    private SyncCounters counters = new SyncCounters();

    public String strategyOrDefault() {
        return conflictStrategy == null || conflictStrategy.isBlank()
                ? SyncConstants.CONFLICT_SOURCE_WINS
                : conflictStrategy.trim().toUpperCase();
    }

    public boolean iamWins() {
        return SyncConstants.CONFLICT_IAM_WINS.equals(strategyOrDefault());
    }

    public boolean fieldMerge() {
        return SyncConstants.CONFLICT_FIELD_MERGE.equals(strategyOrDefault());
    }

    /**
     * 本轮要不要处理这一类数据（{@code SyncConstants.OBJECT_*}）。
     *
     * <p>空分类集 = 不过滤（全跑）；非空时仅处理勾选的类。这是入站四阶段、删除检测、
     * 试跑计数与出站阶段共用的唯一判定，不可各阶段自行判断：某一阶段漏判会造成
     * 「只同步组织却停用全员」这类静默数据破坏。</p>
     */
    public boolean syncs(String objectType) {
        return dataTypes == null || dataTypes.isEmpty() || dataTypes.contains(objectType);
    }

    public Map<String, Object> safeFieldMapping() {
        return fieldMapping == null ? new LinkedHashMap<>() : fieldMapping;
    }

    public List<String> safeMergeFields() {
        return mergeFields == null ? List.of() : mergeFields;
    }

    public List<String> safeMatchKeys() {
        return matchKeys == null || matchKeys.isEmpty() ? SyncConstants.DEFAULT_MATCH_KEYS : matchKeys;
    }

    /** 记录一条本轮出现过的源用户外部标识。 */
    public void markSeen(String externalId) {
        if (externalId != null && !externalId.isBlank()) {
            seenExternalIds.add(externalId.trim());
        }
    }

    public boolean seen(String externalId) {
        return externalId != null && seenExternalIds.contains(externalId.trim());
    }

    /** 记录一条本轮出现过的源组织外部标识。 */
    public void markOrgSeen(String externalId) {
        if (externalId != null && !externalId.isBlank()) {
            seenOrgExternalIds.add(externalId.trim());
        }
    }

    public Long orgIdOf(String externalId) {
        return externalId == null ? null : orgIdByExternalId.get(externalId);
    }

    /** 组织编码 -> 本轮该组织的 externalId；没落地过这个编码则为 null。 */
    public String orgExternalIdOfCode(String code) {
        return code == null ? null : orgExternalIdByCode.get(code);
    }

    public Long roleIdOf(String externalId) {
        return externalId == null ? null : roleIdByExternalId.get(externalId);
    }

    public Long permissionIdOf(String externalId) {
        return externalId == null ? null : permissionIdByExternalId.get(externalId);
    }
}

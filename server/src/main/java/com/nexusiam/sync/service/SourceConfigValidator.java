package com.nexusiam.sync.service;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.ConnectorCapabilities;
import com.nexusiam.sync.connector.ConnectorRegistry;
import com.nexusiam.sync.connector.DatabaseConnector;
import com.nexusiam.sync.connector.DatabaseObjectPushPlan;
import com.nexusiam.sync.connector.DatabasePushPlan;
import com.nexusiam.sync.connector.IdentitySourceConnector;
import com.nexusiam.sync.connector.JdbcSourceGuard;
import com.nexusiam.sync.connector.ObjectSyncConfig;
import com.nexusiam.sync.connector.SourceConfig;
import com.nexusiam.sync.connector.SyncEndpointGuard;
import com.nexusiam.sync.engine.SyncEngine;
import com.nexusiam.sync.mapping.MatchKeyResolver;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * 身份源 {@code config} JSON 的按类型校验器。
 *
 * <p>{@code nxi_id_source.config} 是一个形状随 {@code type} 变化的 JSON 文档，DDL 只能约束它是合法 JSON。
 * 不校验就落库时，错误要等到第一次同步才在连接器内部报错（例如钉钉少了 appSecret、
 * SCIM 少了 baseUrl）。这里按每种连接器<b>实际读取的键</b>建立契约：
 * 必填键缺失、出现连接器根本不认识的键、以及值形态明显错误（URL 协议不对、增量列名可疑、
 * 匹配键不在 {@code MatchKeyResolver} 支持的集合内）都在保存时就用精确的中文消息拒绝。</p>
 *
 * <p>契约同时对外暴露（{@link #contract(String)}），控制台据此渲染表单与提示，
 * 避免出现「文档写一套、代码读另一套」。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SourceConfigValidator {

    /** 一组「至少填一个」的必填键，label 用于报错文案。 */
    public record RequiredGroup(String label, List<String> anyOf) {
    }

    /**
     * 某种身份源类型的完整配置契约。
     *
     * @param pushKeys  该类型在 {@code reverse_push_config}（独立列，不是 {@code config}）里
     *                  专有的键；所有类型共有的推送键见 {@link #PUSH_COMMON_KEYS}
     * @param dataTypes 该类型能处理的数据分类（{@code nxi_id_source.data_types} 的合法取值）；
     *                  由连接器在「不看配置」的口径下给出，所以它是<b>类型层</b>答案 ——
     *                  控制台的禁选判定读这一份，保存期另有一次按配置收窄的判定
     *                  （{@link #validateDataTypes}），两者故意不同步：表单里的配置还没填完时，
     *                  实例层答案必然是「什么都还不支持」
     */
    public record TypeContract(String type,
                               List<RequiredGroup> required,
                               Set<String> knownKeys,
                               Set<String> sensitiveKeys,
                               Set<String> pushKeys,
                               ConnectorCapabilities capabilities,
                               Set<String> dataTypes) {
    }

    /**
     * 所有类型共有的推送键，由引擎与范围选择器读取，与连接器无关。
     *
     * <ul>
     *   <li>{@code scope}：{@code LINKED / ORG / TENANT}，见 {@code OutboundUserSelector}；</li>
     *   <li>{@code batchSize}：每批装配并下发的用户数；</li>
     *   <li>{@code maxUsers}：单次推送作业的用户数上限；</li>
     *   <li>{@code maxObjects}：单次推送作业里<b>每一类</b>非用户对象的行数上限，
     *       见 {@code OutboundObjectAssembler}。与 {@code maxUsers} 分开是因为两者量级差异大：
     *       用户组织关系与角色权限关系的行数可以是用户数的数倍。</li>
     * </ul>
     */
    public static final Set<String> PUSH_COMMON_KEYS = Set.of(
            "scope", "batchSize", "maxUsers", "maxObjects");

    /** 引擎自身读取、与连接器无关的键，所有类型通用。 */
    private static final Set<String> COMMON_KEYS = Set.of(
            SyncConstants.CONFIG_WATERMARK,
            SyncConstants.CONFIG_WATERMARK_AT,
            SyncConstants.CONFIG_MATCH_KEYS,
            "logAllActions",
            "dryRunPages",
            "pageSize",
            "maxRecords",
            "connectTimeoutMs",
            "readTimeoutMs");

    /**
     * {@code MatchKeyResolver.resolve} 的 switch 只认这五个键，写别的会被静默忽略。
     *
     * <p>取自 {@link MatchKeyResolver} 自己的常量。顺序<b>只是控制台下拉框的顺序</b>：
     * 真正的匹配优先级来自身份源自己的 {@code config.matchKeys}，缺省时才是
     * {@code SyncConstants.DEFAULT_MATCH_KEYS}。uuid 在这份词表里、却刻意不在那份默认值里 ——
     * 改默认值会让所有既有身份源的匹配行为在一次升级中静默变化，要用 uuid 认人必须显式配置。</p>
     *
     * <p>{@code id} 刻意不在这里：源系统那一列装的是<b>它自己命名空间里</b>的小整数（1、2、3…），
     * 与本站自增主键必然重号且指向错误的用户，会把 A 的同步数据写进 B。
     * {@code uuid} 没有这个问题：全局唯一的随机值，命名空间不对就是匹配不上，不会误配。</p>
     */
    public static final Set<String> SUPPORTED_MATCH_KEYS = Collections.unmodifiableSet(new LinkedHashSet<>(List.of(
            MatchKeyResolver.KEY_EXTERNAL_ID,
            MatchKeyResolver.KEY_UUID,
            MatchKeyResolver.KEY_USERNAME,
            MatchKeyResolver.KEY_EMAIL,
            MatchKeyResolver.KEY_MOBILE)));

    private static final Set<String> LDAP_KEYS = Set.of(
            "url", "urls", "baseDn", "baseDN", "bindDn", "principal", "bindPassword", "password",
            "referral", "disableTlsHostnameVerification", "binaryAttributes", "pagedControlOid",
            "userFilter", "orgFilter", "userAttributes", "orgAttributes", "usernameAttributes",
            "displayNameAttributes", "emailAttributes", "mobileAttributes", "idAttribute",
            "statusAttribute", "disabledValue", "userOrgAttribute", "groupAttribute", "orgType",
            // 登录期口令校验开关，与同步无关但同属连接配置；不登记就会被 rejectUnknownKeys 整单拒绝
            SyncConstants.CONFIG_ALLOW_DIRECTORY_BIND);

    private static final List<RequiredGroup> LDAP_REQUIRED = List.of(
            new RequiredGroup("LDAP 服务地址", List.of("url", "urls")));

    private static final Set<String> HTTP_BASE_KEYS = Set.of("baseUrl", "apiUrl");

    /** 增量列名会被拼进 SQL，只允许 列名 或 表名.列名。 */
    private static final Pattern SAFE_IDENTIFIER =
            Pattern.compile("^[A-Za-z_][A-Za-z0-9_$]*(\\.[A-Za-z_][A-Za-z0-9_$]*)?$");

    private static final Map<String, TypeContract> CONTRACTS = new LinkedHashMap<>();

    static {
        register(SyncConstants.TYPE_LDAP, LDAP_REQUIRED, LDAP_KEYS);
        register(SyncConstants.TYPE_AD, LDAP_REQUIRED, union(LDAP_KEYS,
                Set.of("accountControlAttribute", "treatLockoutAsSuspended")));
        register(SyncConstants.TYPE_DINGTALK,
                List.of(new RequiredGroup("钉钉应用 AppKey", List.of("appKey", "corpId")),
                        new RequiredGroup("钉钉应用 AppSecret", List.of("appSecret", "corpSecret"))),
                union(HTTP_BASE_KEYS, Set.of("appKey", "corpId", "appSecret", "corpSecret", "language",
                        "containAccessLimit", "maxRecordsPerDept", "rootDeptName")));
        register(SyncConstants.TYPE_FEISHU,
                List.of(new RequiredGroup("飞书应用 App ID", List.of("appId", "app_id")),
                        new RequiredGroup("飞书应用 App Secret", List.of("appSecret", "secret"))),
                union(HTTP_BASE_KEYS, Set.of("appId", "app_id", "appSecret", "secret",
                        "departmentIdType", "userIdType", "maxRecordsPerDept")));
        register(SyncConstants.TYPE_WECOM,
                List.of(new RequiredGroup("企业微信 CorpId", List.of("corpId")),
                        new RequiredGroup("通讯录同步 Secret", List.of("corpSecret", "secret"))),
                union(HTTP_BASE_KEYS, Set.of("corpId", "corpSecret", "secret", "rootDeptId",
                        "rootDeptName", "fetchChild", "useListIdApi")));
        register(SyncConstants.TYPE_SCIM,
                List.of(new RequiredGroup("SCIM 服务地址", List.of("baseUrl", "endpoint", "apiUrl")),
                        new RequiredGroup("SCIM 凭据（bearerToken 或 username + password）",
                                List.of("bearerToken", "accessToken", "token", "password", "bindPassword"))),
                Set.of("baseUrl", "endpoint", "apiUrl", "usersPath", "userPath", "groupsPath", "groupPath",
                        "groupPageSize", "count", "attributes", "supportsFilter", "syncGroups",
                        "groupsAsOrgs", "rootGroupExternalId", "idAttribute", "emailType", "phoneType",
                        "pushMethod", "outboundNickNameAttribute",
                        "bearerToken", "accessToken", "token", "username", "user", "password", "bindPassword"));
        register(SyncConstants.TYPE_CSV,
                List.of(new RequiredGroup("CSV 数据来源（csvContent / filePath / fileUrl 三选一）",
                        List.of("csvContent", "content", "filePath", "path", "file", "fileName",
                                "fileUrl", "url", "downloadUrl"))),
                Set.of("csvContent", "content", "filePath", "path", "file", "fileName", "fileUrl", "url",
                        "downloadUrl", "columns", "charset", "encoding", "delimiter", "separator", "quote",
                        "quoteChar", "escape", "escapeChar", "comment", "commentChar", "trim", "hasHeader",
                        "maxFileBytes", "bearerToken", "token", "defaultStatus", "statusMapping",
                        "orgColumn", "orgColumns", "orgSeparator", "orgPathSeparator", "orgParentExternalId",
                        "deptColumn", "departmentColumn", "departmentSeparator", "departmentPathSeparator",
                        "lastModifiedPattern"));
        // DATABASE 没有专有的推送键：六类对象的推送目标全在 config.objects 里，
        // reverse_push_config 只剩四个通用键。早先那五个平铺的用户推送键
        // （table / primaryKeyColumn / columnMapping / statusValueActive / statusValueDisabled）
        // 已删除 —— 它们与 objects.USER 描述同一个目标，而 statusValue* 两个键在 objects.USER
        // 给了表名之后会被静默忽略（DatabasePushPlan.from 只读块里的值），是「改了不生效的那一份」。
        register(DatabaseConnector.TYPE_DATABASE,
                // 用户的读取来源有两种给法，必填组把 objects 一起列进去，
                // 否则一份只写了 objects.USER（表名 + 列映射，由连接器生成 SELECT）的配置
                // 会在必填检查上被拒 —— 那正是统一配置想让人省掉的那条 SQL。
                // 「objects 存在但里头没有 USER 块」这种漏配由 requireUserReadSource 精确拦下。
                List.of(new RequiredGroup("JDBC 连接串", List.of("url", "jdbcUrl")),
                        new RequiredGroup("用户读取来源（userQuery 语句，或 objects.USER 的表名 + 列映射）",
                                List.of("userQuery", "userSql", ObjectSyncConfig.KEY_OBJECTS))),
                Set.of("url", "jdbcUrl", "driver", "driverClassName", "username", "user", "password",
                        "userQuery", "userSql", "orgQuery", "orgSql", "incrementalColumn", "columnMapping",
                        "orgColumnMapping", "connectionProperties", "queryTimeoutSeconds", "fetchSize",
                        "loginTimeoutSeconds",
                        // 用户与组织的关系表。既有的做法是把关系折进用户行的某一列
                        // （columnMapping.orgExternalIds，逗号拼接），只能表达一种表结构；
                        // 这两个键让「用户表 + 组织表 + 关系表」三张表的库也能同步关系。
                        "userOrgQuery", "userOrgSql", "userOrgColumnMapping",
                        // 六类对象统一配置的容器，入站与出站共用同一份表名 + 主键 + 列映射。
                        // 块内的键由 ObjectSyncConfig 自己校验，这里只登记容器名。
                        ObjectSyncConfig.KEY_OBJECTS,
                        // 授权主数据三件套，各自可选、各自独立：只配 roleQuery 就只同步角色。
                        // 别名与 userQuery/userSql、orgQuery/orgSql 保持同一套写法。
                        "roleQuery", "roleSql", "permissionQuery", "permissionSql",
                        "rolePermissionQuery", "rolePermissionSql",
                        "roleColumnMapping", "permissionColumnMapping", "rolePermissionColumnMapping"));
    }

    private final ConnectorRegistry connectorRegistry;

    /**
     * 保存期的出站地址闸是否与运行期同一口径。
     *
     * <p>默认 true 与 {@code HttpConnectorSupport} 一致；两边读同一个配置键，
     * 否则会出现「保存时报不报、同步时取决定」的全然不一致体验。字段初始值是为了
     * 单测里直接 {@code new} 校验器的场景（Spring 不注入时 {@code boolean} 的语言默认值是
     * {@code false}，即最严那一档）。</p>
     */
    @Value("${nexusiam.identity-source.allow-private-endpoints:true}")
    private boolean allowPrivateEndpoints = true;

    private static void register(String type, List<RequiredGroup> required, Set<String> keys) {
        register(type, required, keys, Set.of());
    }

    private static void register(String type, List<RequiredGroup> required, Set<String> keys,
                                 Set<String> pushKeys) {
        // dataTypes 在这里留空：静态契约表不持有连接器实例，真实取值由 contract(type) 现问连接器
        CONTRACTS.put(type, new TypeContract(type, required, union(keys, COMMON_KEYS),
                sensitiveOf(union(keys, COMMON_KEYS)), Set.copyOf(pushKeys), null, Set.of()));
    }

    private static Set<String> union(Set<String> a, Set<String> b) {
        Set<String> all = new LinkedHashSet<>(a);
        all.addAll(b);
        return Set.copyOf(all);
    }

    private static Set<String> sensitiveOf(Set<String> keys) {
        Set<String> sensitive = new LinkedHashSet<>();
        for (String key : keys) {
            if (SourceConfigSecrets.isSensitiveKey(key)) {
                sensitive.add(key);
            }
        }
        return Set.copyOf(sensitive);
    }

    // ============================== 校验 ==============================

    /**
     * 校验类型与 config 文档。
     *
     * @param type   {@code nxi_id_source.type}
     * @param config 反序列化后的 config（凭据可以是明文，也可以是已加密的密文）
     * @throws BizException 类型不支持、必填键缺失、存在未知键或值形态非法
     */
    public void validate(String type, Map<String, Object> config) {
        validate(type, config, null);
    }

    /**
     * @param dataTypes 本次保存勾选的数据分类；{@code null} 或空 = <b>不按分类过滤</b>，
     *                  即沿用连接器能力全部同步（与本列新增之前完全一致）。
     *                  它在这里唯一影响的规则是「DATABASE 必须有用户的读取来源」：
     *                  一个明确只同步组织的身份源不该被要求给出 {@code userQuery}。
     *                  <b>反过来，分类为空时该检查必须仍生效</b>：它是「一份源静默停止
     *                  读用户」的唯一防线，而那会让全量删除检测变成全员停用。
     */
    public void validate(String type, Map<String, Object> config, Set<String> dataTypes) {
        String normalizedType = normalizeType(type);
        if (!connectorRegistry.supports(normalizedType)) {
            throw new BizException(ErrorCode.UNSUPPORTED, "不支持的身份源类型: " + type
                    + "，当前可用类型: " + String.join("/", supportedTypes()));
        }
        TypeContract contract = CONTRACTS.get(normalizedType);
        if (contract == null) {
            // 连接器已注册但没有配置契约（例如后续新增的连接器），只做类型校验，不猜键名
            log.warn("身份源类型 {} 已注册连接器但缺少配置契约，跳过 config 键校验", normalizedType);
            return;
        }
        Map<String, Object> document = config == null ? Map.of() : config;
        requireKeys(normalizedType, contract, document, dataTypes);
        rejectUnknownKeys(normalizedType, contract, document);
        validateDataTypes(normalizedType, document, dataTypes);
        validateValues(normalizedType, document, dataTypes);
        validateCommon(document);
    }

    /**
     * 保存期硬拒「勾了本类型 / 本配置同步不了的数据分类」。
     *
     * <p>控制台的禁选只是第一道：Open API、直接改库、或表单配置填到一半就提交，都会绕过界面。
     * 因此这里以连接器 {@code supportedDataTypes(cfg)} 的<b>实例层</b>答案为准再判一次，把
     * 「给 LDAP 勾了 ROLE」这类必然空跑的组合在保存时就拦下，而不是让它跑成一轮计数全 0 的 SUCCESS。</p>
     *
     * <p>{@code dataTypes} 为空直接放过：那等于「不按分类过滤、沿用连接器能力全跑」，是本列新增前
     * 的既有语义，没有任何新约束。</p>
     */
    private void validateDataTypes(String type, Map<String, Object> document, Set<String> dataTypes) {
        if (dataTypes == null || dataTypes.isEmpty()) {
            return;
        }
        for (String dataType : dataTypes) {
            if (!ObjectSyncConfig.OBJECT_TYPES.contains(dataType)) {
                throw new BizException(ErrorCode.BAD_REQUEST, "未知的数据分类: " + dataType
                        + "，仅支持 " + String.join(" / ", ObjectSyncConfig.OBJECT_TYPES));
            }
        }
        SourceConfig cfg = SourceConfig.builder().type(type).config(document).build();
        Set<String> supported = connectorRegistry.find(type)
                .map(connector -> connector.supportedDataTypes(cfg))
                .orElse(Set.of());
        List<String> unsupported = dataTypes.stream()
                .filter(dataType -> !supported.contains(dataType))
                .sorted()
                .toList();
        if (!unsupported.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, type + " 身份源在当前配置下无法同步这些数据类型: "
                    + String.join(", ", unsupported)
                    + "；可同步的类型为: " + String.join(", ", new TreeSet<>(supported))
                    + "（DATABASE 需为该类型配出读取来源，如 roleQuery 或 objects.ROLE，或出站可写目标 objects.ROLE）");
        }
    }

    private void requireKeys(String type, TypeContract contract, Map<String, Object> document,
                             Set<String> dataTypes) {
        // 一个明确只同步组织（或只同步角色）的 DATABASE 源，不该被强制给出用户的读取来源：
        // “用户读取来源”这一组只在“全跑”或勾选了 USER 时才是硬要求。
        boolean userScoped = dataTypes == null || dataTypes.isEmpty()
                || dataTypes.contains(SyncConstants.OBJECT_USER);
        for (RequiredGroup group : contract.required()) {
            if (!userScoped && isUserReadSourceGroup(group)) {
                continue;
            }
            // 与 firstText / requirePositive / requireObject 同一套大小写口径：
            // 手写的 JSON 里出现 Url、Objects 这种大小写时，值校验会认，必填校验不认，
            // 现象是一句「缺少 url 配置」配着一份明明写了 url 的配置
            boolean present = group.anyOf().stream()
                    .anyMatch(key -> !isBlankValue(lookupIgnoreCase(document, key)));
            if (present) {
                continue;
            }
            if (SyncConstants.TYPE_SCIM.equals(type) && isScimBasicAuth(document)) {
                // SCIM 允许用 HTTP Basic 代替 Bearer，此时 password 已满足凭据组
                continue;
            }
            throw new BizException(ErrorCode.BAD_REQUEST,
                    type + " 身份源配置缺少" + group.label() + "，可选键: " + String.join(" / ", group.anyOf()));
        }
        if (SyncConstants.TYPE_SCIM.equals(type) && !isScimBasicAuth(document)
                && hasAny(document, "password", "bindPassword") && !hasAny(document, "username", "user")) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "SCIM 身份源使用 HTTP Basic 认证时必须同时提供 username 与 password");
        }
    }

    /** 是不是“用户读取来源”那一组——靠键名识别，而不是靠文案，以免改 label 就把判断改坏。 */
    private static boolean isUserReadSourceGroup(RequiredGroup group) {
        return group.anyOf().contains("userQuery") || group.anyOf().contains("userSql");
    }

    private boolean isScimBasicAuth(Map<String, Object> document) {
        return hasAny(document, "password", "bindPassword") && hasAny(document, "username", "user");
    }

    private void rejectUnknownKeys(String type, TypeContract contract, Map<String, Object> document) {
        Set<String> unknown = new TreeSet<>();
        for (String key : document.keySet()) {
            if (key == null || key.isBlank()) {
                throw new BizException(ErrorCode.BAD_REQUEST, type + " 身份源配置存在空键名");
            }
            if (!containsIgnoreCase(contract.knownKeys(), key)) {
                unknown.add(key);
            }
        }
        if (!unknown.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, type + " 身份源配置存在无法识别的键: "
                    + String.join(", ", unknown) + "；该类型支持的键为: "
                    + String.join(", ", new TreeSet<>(contract.knownKeys())));
        }
    }

    /** 各类型的值形态校验：协议前缀、语句形态、可疑标识符——都在保存时拦下。 */
    private void validateValues(String type, Map<String, Object> document, Set<String> dataTypes) {
        switch (type) {
            case SyncConstants.TYPE_LDAP, SyncConstants.TYPE_AD -> {
                String url = text(document, "url");
                if (url == null) {
                    List<String> urls = stringList(document.get("urls"));
                    url = urls.isEmpty() ? null : urls.get(0);
                }
                requireLdapUrl(type, url);
                requireDn(type, text(document, "baseDn"), "baseDn");
                requireDn(type, text(document, "baseDN"), "baseDN");
                requireDn(type, text(document, "bindDn"), "bindDn");
                requirePositive(type, document, "pageSize");
            }
            case SyncConstants.TYPE_DINGTALK, SyncConstants.TYPE_FEISHU, SyncConstants.TYPE_WECOM -> {
                String baseUrl = firstText(document, "baseUrl", "apiUrl");
                if (baseUrl != null) {
                    requireHttpUrl(type, baseUrl, "baseUrl");
                }
                requirePositive(type, document, "pageSize");
                requirePositive(type, document, "maxRecordsPerDept");
            }
            case SyncConstants.TYPE_SCIM -> {
                String baseUrl = firstText(document, "baseUrl", "endpoint", "apiUrl");
                requireHttpUrl(type, baseUrl, "baseUrl");
                requirePositive(type, document, "pageSize");
                requirePositive(type, document, "count");
                requirePositive(type, document, "groupPageSize");
            }
            case SyncConstants.TYPE_CSV -> {
                String fileUrl = firstText(document, "fileUrl", "downloadUrl");
                if (fileUrl == null && firstText(document, "csvContent", "content",
                        "filePath", "path", "file", "fileName") == null) {
                    // 只给了 url：CsvConnector 会把它当下载地址用
                    fileUrl = text(document, "url");
                }
                if (fileUrl != null) {
                    requireHttpUrl(type, fileUrl, "fileUrl");
                }
                requirePositive(type, document, "maxFileBytes");
                requirePositive(type, document, "pageSize");
            }
            case DatabaseConnector.TYPE_DATABASE -> {
                String url = firstText(document, "url", "jdbcUrl");
                if (url == null || !url.toLowerCase(Locale.ROOT).startsWith("jdbc:")) {
                    throw new BizException(ErrorCode.BAD_REQUEST,
                            "DATABASE 身份源的 url 必须是以 jdbc: 开头的连接串，例如 jdbc:mysql://host:3306/hr");
                }
                // 驱动参数与连接器同一份规则：保存期拦下比同步期报错好，因为这一句里带的是别人的库地址
                String urlViolation = JdbcSourceGuard.urlViolation(url);
                if (urlViolation != null) {
                    throw new BizException(ErrorCode.BAD_REQUEST, urlViolation);
                }
                // userQuery 也降级成「配了就校验形态」：用户的读取来源还可以是 objects.USER 的
                // 表名 + 列映射（连接器据此生成 SELECT）。「两个都没给」由下面的
                // requireUserReadSource 报一句同时指明两种给法的话，比这里那句
                // 「缺少 userQuery 配置」准确 —— 后者会让只配了 objects.USER 的管理员以为存在缺项。
                requireOptionalSelect(type, document, "userQuery", "userSql");
                // 五个可选查询各自独立，所以逐个判空而不是并入 RequiredGroup。
                // 它们刻意不参与下面那道「增量模式只允许一个 ? 占位符」的检查：那条规则的前提是
                // 连接器会往语句里绑一个水位时间，而 DatabaseConnector.readRows 对这五类查询
                // 一律用 Statement 原样执行、不绑任何参数（水位只作用于 userQuery）。
                // 写了 ? 的查询因此会在读取时报出明确的 SQL 错误，不是静默漏读。
                requireOptionalSelect(type, document, "orgQuery", "orgSql");
                requireOptionalSelect(type, document, "userOrgQuery", "userOrgSql");
                requireOptionalSelect(type, document, "roleQuery", "roleSql");
                requireOptionalSelect(type, document, "permissionQuery", "permissionSql");
                requireOptionalSelect(type, document, "rolePermissionQuery", "rolePermissionSql");
                Map<String, ObjectSyncConfig> blocks = validateObjectBlocks(type, document);
                // 用户的读取来源只在“会同步用户”时才是硬要求：空集表示全部执行（仍强制），
                // 非空但不含 USER = 一个只同步组织/角色的源，不该被要求给出 userQuery。
                boolean userScoped = dataTypes == null || dataTypes.isEmpty()
                        || dataTypes.contains(SyncConstants.OBJECT_USER);
                if (userScoped) {
                    requireUserReadSource(type, document, blocks);
                }
                String incrementalColumn = text(document, "incrementalColumn");
                if (incrementalColumn != null && !SAFE_IDENTIFIER.matcher(incrementalColumn).matches()) {
                    throw new BizException(ErrorCode.BAD_REQUEST,
                            "DATABASE 身份源的 incrementalColumn 只能是列名或 表名.列名 形式（当前值: "
                                    + incrementalColumn + "）");
                }
                requirePositive(type, document, "queryTimeoutSeconds");
                requirePositive(type, document, "fetchSize");
                requirePositive(type, document, "loginTimeoutSeconds");
                requirePositive(type, document, "maxRecords");
                requireObject(type, document, "columnMapping");
                requireObject(type, document, "orgColumnMapping");
                requireObject(type, document, "userOrgColumnMapping");
                requireObject(type, document, "roleColumnMapping");
                requireObject(type, document, "permissionColumnMapping");
                requireObject(type, document, "rolePermissionColumnMapping");
                requireObject(type, document, "connectionProperties");
                // 占位符个数要按连接器真正会执行的那一句来数：objects.USER 给出读取来源时它优先于
                // userQuery（见 DatabaseConnector.resolveQuery），只检查 userQuery 的话，
                // 一句带两个 ? 的 sourceQuery 会保存成功、然后在每轮增量同步里失败。
                ObjectSyncConfig userBlock = blocks.get(SyncConstants.OBJECT_USER);
                String effectiveUserQuery = userBlock == null ? null : userBlock.readQuery();
                if (effectiveUserQuery == null) {
                    effectiveUserQuery = firstText(document, "userQuery", "userSql");
                }
                if (effectiveUserQuery != null && incrementalColumn == null
                        && countPlaceholders(effectiveUserQuery) > 1) {
                    throw new BizException(ErrorCode.BAD_REQUEST,
                            "DATABASE 身份源的用户读取语句含 " + countPlaceholders(effectiveUserQuery)
                                    + " 个 ? 占位符，增量模式下只允许恰好一个（用于绑定水位时间）");
                }
            }
            default -> log.debug("身份源类型 {} 无额外的值形态校验", type);
        }
    }

    /** 所有类型共有的引擎级键校验。 */
    private void validateCommon(Map<String, Object> document) {
        requirePositive("config", document, "pageSize");
        requirePositive("config", document, "maxRecords");
        requirePositive("config", document, "connectTimeoutMs");
        requirePositive("config", document, "readTimeoutMs");
        requirePositive("config", document, "dryRunPages");
        Object matchKeys = document.get(SyncConstants.CONFIG_MATCH_KEYS);
        if (matchKeys == null) {
            return;
        }
        List<String> keys = stringList(matchKeys);
        if (keys.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "config.matchKeys 必须是非空的字符串数组或逗号分隔字符串");
        }
        List<String> unsupported = keys.stream()
                .filter(key -> !SUPPORTED_MATCH_KEYS.contains(key))
                .toList();
        if (!unsupported.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "config.matchKeys 含不支持的匹配键: "
                    + String.join(", ", unsupported) + "；仅支持 "
                    + String.join(", ", new TreeSet<>(SUPPORTED_MATCH_KEYS)));
        }
    }

    // ============================== 六类对象统一配置 ==============================

    /**
     * 校验 {@code config.objects} 下六个块，返回解析结果供后续规则复用。
     *
     * <p>表名、主键列、列映射与字段词表的规则<b>全部在 {@link ObjectSyncConfig} 里</b>——那是入站与
     * 出站共用的唯一解析入口，这里不重复实现。本方法只补两件它不该管的事：把
     * {@code IllegalArgumentException} 翻成本项目的 400，以及用与 {@code userQuery} /
     * {@code orgQuery} 完全相同的口径校验 {@code sourceQuery}。</p>
     *
     * <p>{@code sourceQuery} 会被原样发到<b>客户方的</b>数据库上执行，所以这道「只允许单条只读查询」
     * 是与其他读侧语句同一级别的安全边界，不是格式偏好。漏掉它，管理员在块里写一句
     * {@code DELETE FROM …} 就会在外部权威库上执行，而 DATABASE 连接器的 {@code remoteDelete}
     * 恒为假这件事拦不住这种写法——那个能力位说的是 IAM 不主动删客户的行。</p>
     */
    private Map<String, ObjectSyncConfig> validateObjectBlocks(String type, Map<String, Object> document) {
        Map<String, ObjectSyncConfig> blocks;
        try {
            blocks = ObjectSyncConfig.parseAll(document);
        } catch (IllegalArgumentException e) {
            throw new BizException(ErrorCode.BAD_REQUEST, e.getMessage());
        }
        blocks.forEach((objectType, block) -> {
            if (block.sourceQuery() != null) {
                requireSelectStatement(type, block.sourceQuery(), ObjectSyncConfig.KEY_OBJECTS + "."
                        + objectType + "." + ObjectSyncConfig.KEY_SOURCE_QUERY);
            }
        });
        return blocks;
    }

    /**
     * 用户的读取来源必须存在：{@code userQuery} 语句，或 {@code objects.USER} 里的表名 + 列映射
     * （连接器据此生成 SELECT）。
     *
     * <p>不能只靠上面那个 {@link RequiredGroup}：那一组把 {@code objects} 整个当成一个可选键，
     * 于是「配了 objects 但里头没有 USER 块」能过必填检查，现象是保存成功、每轮同步在连接器里
     * 报「缺少 userQuery 配置」，而管理员已配了 objects。</p>
     *
     * <p>解析出来的块必然可读：{@link ObjectSyncConfig#parse} 在既没有表名也没有读取语句时
     * 返回 null，不会进这个 map。</p>
     */
    private void requireUserReadSource(String type, Map<String, Object> document,
                                       Map<String, ObjectSyncConfig> blocks) {
        if (firstText(document, "userQuery", "userSql") != null
                || blocks.containsKey(SyncConstants.OBJECT_USER)) {
            return;
        }
        throw new BizException(ErrorCode.BAD_REQUEST, type + " 身份源缺少用户的读取来源：要么给 "
                + "userQuery（SELECT 语句），要么在 " + ObjectSyncConfig.KEY_OBJECTS + "."
                + SyncConstants.OBJECT_USER + " 里给 " + ObjectSyncConfig.KEY_TABLE + " + "
                + ObjectSyncConfig.KEY_COLUMN_MAPPING + "（由系统生成 SELECT）");
    }

    // ============================== 反向推送校验 ==============================

    /** 推送范围的合法取值，顺序即报错文案里的顺序。 */
    private static final List<String> PUSH_SCOPES = List.of(
            SyncConstants.PUSH_SCOPE_LINKED, SyncConstants.PUSH_SCOPE_ORG, SyncConstants.PUSH_SCOPE_TENANT);

    /** maxUsers / maxObjects 的天花板；缺省值见 {@code OutboundUserSelector} 与 {@code OutboundObjectAssembler}。 */
    private static final int MAX_PUSH_USERS_CEILING = 1_000_000;

    /**
     * 校验 {@code reverse_push_config}（反向推送目标）。
     *
     * <p>与 {@link #validate(String, Map)} 分开是因为两者校验的是<b>不同的列</b>：
     * {@code config} 描述「怎么从源系统读」，{@code reverse_push_config} 描述
     * 「往源系统写什么、写到哪」。键词表、必填项、错误文案都不一样，
     * 并入同一个入口会让 {@link #rejectUnknownKeys} 把推送键当成拼写错误拒绝。</p>
     *
     * <p>只在 {@code reversePushEnabled} 为真时调用：没开推送却填了一份不合法的推送配置，
     * 不该拦住管理员保存其他字段。</p>
     *
     * @param type         {@code nxi_id_source.type}
     * @param config       已合并的连接配置；DATABASE 要从 {@code url} 判断方言
     * @param pushConfig   已合并的 {@code reverse_push_config}
     * @param targetOrgId  身份源的落地组织；{@code scope=ORG} 时必须有值
     * @throws BizException 连接器不支持推送、存在未知键、范围非法或推送目标不合法
     */
    public void validatePushConfig(String type, Map<String, Object> config,
                                   Map<String, Object> pushConfig, Long targetOrgId) {
        String normalizedType = normalizeType(type);
        ConnectorCapabilities capabilities = connectorRegistry.find(normalizedType)
                .map(IdentitySourceConnector::capabilities)
                .orElse(null);
        if (capabilities == null) {
            throw new BizException(ErrorCode.UNSUPPORTED, "不支持的身份源类型: " + type
                    + "，当前可用类型: " + String.join("/", supportedTypes()));
        }
        if (!capabilities.push()) {
            throw new BizException(ErrorCode.BAD_REQUEST, normalizedType
                    + " 连接器不支持反向推送，无法开启「反向推送」；请关闭该开关，或改用支持推送的身份源类型");
        }
        Map<String, Object> document = pushConfig == null ? Map.of() : pushConfig;
        TypeContract contract = CONTRACTS.get(normalizedType);
        Set<String> known = contract == null ? PUSH_COMMON_KEYS : union(PUSH_COMMON_KEYS, contract.pushKeys());
        rejectUnknownPushKeys(normalizedType, known, document);
        validatePushScope(normalizedType, document, targetOrgId);
        requirePushIntInRange(document, "batchSize", 1, SyncEngine.MAX_PUSH_BATCH_SIZE);
        requirePushIntInRange(document, "maxUsers", 1, MAX_PUSH_USERS_CEILING);
        requirePushIntInRange(document, "maxObjects", 1, MAX_PUSH_USERS_CEILING);
        if (DatabaseConnector.TYPE_DATABASE.equals(normalizedType)) {
            validateDatabasePush(config == null ? Map.of() : config);
        }
    }

    private void rejectUnknownPushKeys(String type, Set<String> knownKeys, Map<String, Object> document) {
        Set<String> unknown = new TreeSet<>();
        for (String key : document.keySet()) {
            if (key == null || key.isBlank()) {
                throw new BizException(ErrorCode.BAD_REQUEST, type + " 身份源的反向推送配置存在空键名");
            }
            if (!containsIgnoreCase(knownKeys, key)) {
                unknown.add(key);
            }
        }
        if (!unknown.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, type + " 身份源的反向推送配置存在无法识别的键: "
                    + String.join(", ", unknown) + "；该类型支持的键为: "
                    + String.join(", ", new TreeSet<>(knownKeys)));
        }
    }

    private void validatePushScope(String type, Map<String, Object> pushConfig, Long targetOrgId) {
        String scope = text(pushConfig, "scope");
        if (scope == null) {
            // 缺省按 LINKED 处理，由 OutboundUserSelector 兜底
            return;
        }
        String normalized = scope.toUpperCase(Locale.ROOT);
        if (!PUSH_SCOPES.contains(normalized)) {
            throw new BizException(ErrorCode.BAD_REQUEST, type + " 身份源的反向推送范围 scope 只允许 "
                    + String.join(" / ", PUSH_SCOPES) + "（当前值: " + scope + "）；"
                    + "LINKED 只推本源有绑定的用户，ORG 推落地组织子树，TENANT 推全租户");
        }
        if (SyncConstants.PUSH_SCOPE_ORG.equals(normalized) && targetOrgId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, type
                    + " 身份源的反向推送范围是 ORG，但没有设置落地组织，无法确定要推送哪些用户；"
                    + "请设置落地组织，或把范围改成 LINKED / TENANT");
        }
    }

    /**
     * 推送侧的整数键校验。带上限是因为运行时会在
     * {@code SyncEngine.runOutbound} 里被夹到合法区间——界面上可填写、
     * 引擎静默改小，管理员无法得知自己配的值未生效。
     */
    private void requirePushIntInRange(Map<String, Object> document, String key, int min, int max) {
        Object value = lookupIgnoreCase(document, key);
        if (value == null || isBlankValue(value)) {
            return;
        }
        long parsed;
        if (value instanceof Number number) {
            parsed = number.longValue();
        } else {
            try {
                parsed = Long.parseLong(String.valueOf(value).trim());
            } catch (NumberFormatException e) {
                throw new BizException(ErrorCode.BAD_REQUEST,
                        "反向推送配置的 " + key + " 必须是整数（当前值: " + value + "）");
            }
        }
        if (parsed < min || parsed > max) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "反向推送配置的 " + key + " 必须在 " + min + " 到 " + max + " 之间（当前值: " + parsed + "）");
        }
    }

    /**
     * DATABASE 的推送目标：先按 JDBC 连接串定方言，再让推送计划走一遍它在运行时完全相同的校验
     * （标识符白名单、主键列必须出现在映射里、除了主键列至少还有一个可更新列）。
     *
     * <p>方言只支持 MySQL / MariaDB / PostgreSQL，其他数据库在<b>保存时</b>就拒绝，
     * 而不是等到第一次推送才发现生成的 UPSERT 语法不通。</p>
     *
     * <p>六个对象块各自独立：配了几块就校验几块，一块没配不算错。但开了反向推送却<b>一块可写的都没有</b>
     * 是错——那种配置跑起来是一轮「成功推送 0 行」的空作业，日志全绿，管理员以为在同步。</p>
     *
     * <p>用户这一块交给 {@link DatabasePushPlan#from} 而不是通用的 {@link DatabaseObjectPushPlan#from}：
     * 运行时长出计划的就是前者，而两者的规则并不重合——通用计划接受两列组合主键（关系表要用），
     * 用户表的冲突目标只能是一列。用通用计划校验，一个两列主键的 USER 块会保存成功、
     * 然后在第一次推送时才失败。</p>
     */
    private void validateDatabasePush(Map<String, Object> config) {
        String url = firstText(config, "url", "jdbcUrl");
        DatabasePushPlan.Dialect dialect;
        Map<String, ObjectSyncConfig> blocks;
        try {
            dialect = DatabasePushPlan.Dialect.ofJdbcUrl(url);
            blocks = ObjectSyncConfig.parseAll(config);
        } catch (IllegalArgumentException e) {
            throw new BizException(ErrorCode.BAD_REQUEST, e.getMessage());
        }
        List<String> writable = new ArrayList<>();
        for (Map.Entry<String, ObjectSyncConfig> entry : blocks.entrySet()) {
            ObjectSyncConfig block = entry.getValue();
            if (!block.canWrite()) {
                // 只配了 sourceQuery 的块是入站专用的，不参与推送校验
                continue;
            }
            try {
                if (SyncConstants.OBJECT_USER.equals(entry.getKey())) {
                    DatabasePushPlan.from(block, dialect);
                } else {
                    DatabaseObjectPushPlan.from(block, dialect);
                }
            } catch (IllegalArgumentException e) {
                throw new BizException(ErrorCode.BAD_REQUEST, e.getMessage());
            }
            writable.add(entry.getKey());
        }
        if (writable.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "已开启反向推送，但没有任何可写的对象配置："
                    + "请在 " + ObjectSyncConfig.KEY_OBJECTS + " 里为要推送的对象类型给出 "
                    + ObjectSyncConfig.KEY_TABLE + " + " + ObjectSyncConfig.KEY_PRIMARY_KEY_COLUMN
                    + " + " + ObjectSyncConfig.KEY_COLUMN_MAPPING + "（只配 "
                    + ObjectSyncConfig.KEY_SOURCE_QUERY + " 的块只能入站读取、不能出站推送）");
        }
    }

    // ============================== 契约查询 ==============================

    /** 当前进程已注册连接器的全部身份源类型（含 DATABASE）。 */
    public List<String> supportedTypes() {
        return new ArrayList<>(connectorRegistry.supportedTypes());
    }

    /**
     * 某类型的配置契约，供控制台渲染表单。capabilities 从真实连接器读取，
     * 保证「界面说支持增量」与「引擎真的会走增量」一致。
     */
    public TypeContract contract(String type) {
        String normalizedType = normalizeType(type);
        TypeContract contract = CONTRACTS.get(normalizedType);
        ConnectorCapabilities capabilities = connectorRegistry.find(normalizedType)
                .map(connector -> connector.capabilities())
                .orElse(null);
        // 类型层的数据分类：不看具体配置，只问连接器“这个类型能不能同步这一类”。
        // 控制台的禁选就读这一份（表单里配置往往还没填完，实例层答案必然是“全不支持”）；
        // 保存期另有一次按配置收窄的 validateDataTypes。
        Set<String> dataTypes = connectorRegistry.find(normalizedType)
                .map(connector -> connector.supportedDataTypes(null))
                .orElse(Set.of());
        if (contract == null) {
            return new TypeContract(normalizedType, List.of(),
                    Set.copyOf(new TreeSet<>(COMMON_KEYS)), Set.of(), Set.of(), capabilities, dataTypes);
        }
        return new TypeContract(contract.type(), contract.required(), contract.knownKeys(),
                contract.sensitiveKeys(), contract.pushKeys(), capabilities, dataTypes);
    }

    /** 全部已注册类型的契约，按类型名排序。 */
    public List<TypeContract> contracts() {
        List<TypeContract> all = new ArrayList<>();
        for (String type : new TreeSet<>(connectorRegistry.supportedTypes())) {
            all.add(contract(type));
        }
        return all;
    }

    /** 某类型的必填键分组文案，用于前端标注红星。 */
    public Collection<RequiredGroup> requiredGroups(String type) {
        return contract(type).required();
    }

    // ============================== 工具 ==============================

    public String normalizeType(String type) {
        if (type == null || type.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "身份源类型不能为空");
        }
        return type.trim().toUpperCase(Locale.ROOT);
    }

    private void requireLdapUrl(String type, String url) {
        if (url == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, type + " 身份源缺少 url（或 urls）配置");
        }
        String lower = url.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("ldap://") && !lower.startsWith("ldaps://")) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    type + " 身份源的 url 必须以 ldap:// 或 ldaps:// 开头（当前值: " + url + "）");
        }
    }

    private void requireHttpUrl(String type, String url, String key) {
        if (url == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, type + " 身份源缺少 " + key + " 配置");
        }
        String lower = url.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    type + " 身份源的 " + key + " 必须以 http:// 或 https:// 开头（当前值: " + url + "）");
        }
        // 协议前缀仅能判断是否为 URL 形式，无法判断目标是否为 127.0.0.1 或元数据地址。
        // 运行期由连接器自己再过一次（HttpConnectorSupport.restClient），两处共用 SyncEndpointGuard
        String violation = SyncEndpointGuard.violation(url, allowPrivateEndpoints, key);
        if (violation != null) {
            throw new BizException(ErrorCode.BAD_REQUEST, type + " 身份源：" + violation);
        }
    }

    /** DN 允许为空串（表示搜索根 DSE），但一旦给了就必须含 {@code =}，否则搜索必然失败。 */
    private void requireDn(String type, String dn, String key) {
        if (dn == null || dn.isBlank() || dn.contains("=")) {
            return;
        }
        throw new BizException(ErrorCode.BAD_REQUEST,
                type + " 身份源的 " + key + " 不是合法的 DN（应形如 ou=people,dc=example,dc=com，当前值: " + dn + "）");
    }

    /**
     * 保存期的读语句闸门，规则本体在 {@link JdbcSourceGuard#queryViolation}。
     *
     * <p>与连接器的 {@code DatabaseConnector.requireReadOnly} 共用一份规则是重点：
     * 保存期宽、运行期严，管理员会得出一份「改了不生效」的配置；反过来更糟，
     * 因为那等于向客户方的库发送一句本应用从未校验过的语句。</p>
     */
    private void requireSelectStatement(String type, String sql, String key) {
        if (sql == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, type + " 身份源缺少 " + key + " 配置");
        }
        String violation = JdbcSourceGuard.queryViolation(sql);
        if (violation != null) {
            throw new BizException(ErrorCode.BAD_REQUEST, type + " 身份源的 " + key + " " + violation);
        }
    }

    /**
     * 可选查询键的形态校验：没配就放过，配了就必须是单条只读查询。
     *
     * <p>与 {@link #requireSelectStatement} 分成两个方法而不是加一个 boolean 形参，
     * 是因为两者对「键不存在」的处置方向相反：必填键缺失要报「缺少 X 配置」，
     * 可选键缺失是合法状态，不该产生消息。共用一个方法就得在调用点写
     * {@code if (x != null)}，而该判断正是这里要收口的逻辑。</p>
     *
     * <p>报错只提第一个键名：几个键互为别名，把 {@code roleQuery / roleSql} 一起写进消息
     * 会让运维以为要配两个。</p>
     */
    private void requireOptionalSelect(String type, Map<String, Object> document, String... keys) {
        String sql = firstText(document, keys);
        if (sql == null) {
            return;
        }
        requireSelectStatement(type, sql, keys[0]);
    }

    private void requirePositive(String type, Map<String, Object> document, String key) {
        Object value = lookupIgnoreCase(document, key);
        if (value == null || isBlankValue(value)) {
            return;
        }
        long parsed;
        if (value instanceof Number number) {
            parsed = number.longValue();
        } else {
            try {
                parsed = Long.parseLong(String.valueOf(value).trim());
            } catch (NumberFormatException e) {
                throw new BizException(ErrorCode.BAD_REQUEST,
                        type + " 身份源的 " + key + " 必须是整数（当前值: " + value + "）");
            }
        }
        if (parsed <= 0) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    type + " 身份源的 " + key + " 必须是正整数（当前值: " + parsed + "）");
        }
    }

    private void requireObject(String type, Map<String, Object> document, String key) {
        Object value = lookupIgnoreCase(document, key);
        if (value == null) {
            return;
        }
        if (!(value instanceof Map<?, ?>)) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    type + " 身份源的 " + key + " 必须是 JSON 对象（当前类型: "
                            + value.getClass().getSimpleName() + "）");
        }
    }

    private int countPlaceholders(String sql) {
        int count = 0;
        boolean inSingleQuote = false;
        boolean inLineComment = false;
        boolean inBlockComment = false;
        for (int i = 0; i < sql.length(); i++) {
            char c = sql.charAt(i);
            char next = i + 1 < sql.length() ? sql.charAt(i + 1) : '\0';
            if (inLineComment) {
                if (c == '\n') {
                    inLineComment = false;
                }
                continue;
            }
            if (inBlockComment) {
                if (c == '*' && next == '/') {
                    inBlockComment = false;
                    i++;
                }
                continue;
            }
            if (c == '-' && next == '-') {
                inLineComment = true;
                i++;
                continue;
            }
            if (c == '/' && next == '*') {
                inBlockComment = true;
                i++;
                continue;
            }
            if (c == '\'') {
                inSingleQuote = !inSingleQuote;
                continue;
            }
            if (!inSingleQuote && c == '?') {
                count++;
            }
        }
        return count;
    }

    private boolean hasAny(Map<String, Object> document, String... keys) {
        for (String key : keys) {
            if (!isBlankValue(lookupIgnoreCase(document, key))) {
                return true;
            }
        }
        return false;
    }

    private String firstText(Map<String, Object> document, String... keys) {
        for (String key : keys) {
            String value = text(document, key);
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    private String text(Map<String, Object> document, String key) {
        Object value = lookupIgnoreCase(document, key);
        return isBlankValue(value) ? null : String.valueOf(value).trim();
    }

    private Object lookupIgnoreCase(Map<String, Object> document, String key) {
        if (document == null || key == null) {
            return null;
        }
        if (document.containsKey(key)) {
            return document.get(key);
        }
        for (Map.Entry<String, Object> entry : document.entrySet()) {
            if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(key)) {
                return entry.getValue();
            }
        }
        return null;
    }

    private boolean containsIgnoreCase(Set<String> keys, String key) {
        if (keys.contains(key)) {
            return true;
        }
        for (String candidate : keys) {
            if (candidate.equalsIgnoreCase(key)) {
                return true;
            }
        }
        return false;
    }

    /** 支持 JSON 数组与逗号分隔字符串两种写法，与 {@code SourceConfig.list} 保持一致。 */
    private List<String> stringList(Object value) {
        List<String> result = new ArrayList<>();
        if (value instanceof List<?> list) {
            for (Object item : list) {
                if (item != null && !String.valueOf(item).isBlank()) {
                    result.add(String.valueOf(item).trim());
                }
            }
            return result;
        }
        if (isBlankValue(value)) {
            return result;
        }
        for (String part : String.valueOf(value).split(",")) {
            if (!part.isBlank()) {
                result.add(part.trim());
            }
        }
        return result;
    }

    private boolean isBlankValue(Object value) {
        return value == null || String.valueOf(value).isBlank();
    }
}

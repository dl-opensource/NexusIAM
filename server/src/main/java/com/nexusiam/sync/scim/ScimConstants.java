package com.nexusiam.sync.scim;

import java.util.Set;

/**
 * SCIM 2.0 (RFC 7643 / RFC 7644) 常量。
 *
 * <p>NexusIAM 在这里扮演的是 <b>SCIM 服务端（Provider）</b>：对外暴露 {@code /scim/v2/**}，
 * 供第三方 IdP 与自建系统把身份数据供给进来。与 {@code sync/connector/ScimConnector}
 * （SCIM 客户端，把 IAM 数据推给下游）方向相反，两者互不复用报文构造代码，只共享本文件的 URN 常量。</p>
 */
public final class ScimConstants {

    private ScimConstants() {
    }

    /** 基础路径，与 {@code SecurityConfig.MACHINE_PATHS} 中的 {@code /scim/v2/**} 对齐。 */
    public static final String BASE_PATH = "/scim/v2";

    // ============================== 资源 Schema ==============================
    public static final String SCHEMA_CORE_USER = "urn:ietf:params:scim:schemas:core:2.0:User";
    public static final String SCHEMA_CORE_GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group";
    public static final String SCHEMA_ENTERPRISE_USER =
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
    /** NexusIAM 自有扩展：落地组织、入职日期与备注，避免把 IAM 概念强行并入核心 Schema。 */
    public static final String SCHEMA_NEXUSIAM_USER =
            "urn:nexusiam:params:scim:schemas:extension:2.0:User";

    // ============================== 报文 Schema ==============================
    public static final String MSG_LIST_RESPONSE = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
    public static final String MSG_ERROR = "urn:ietf:params:scim:api:messages:2.0:Error";
    public static final String MSG_PATCH_OP = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
    public static final String MSG_BULK_REQUEST = "urn:ietf:params:scim:api:messages:2.0:BulkRequest";
    public static final String MSG_BULK_RESPONSE = "urn:ietf:params:scim:api:messages:2.0:BulkResponse";
    public static final String MSG_SEARCH_REQUEST = "urn:ietf:params:scim:api:messages:2.0:SearchRequest";

    public static final String RESOURCE_TYPE_USER = "User";
    public static final String RESOURCE_TYPE_GROUP = "Group";

    // ============================== scimType（RFC 7644 §3.12）==============================
    public static final String TYPE_INVALID_FILTER = "invalidFilter";
    public static final String TYPE_TOO_MANY = "tooMany";
    public static final String TYPE_UNIQUENESS = "uniqueness";
    public static final String TYPE_MUTABILITY = "mutability";
    public static final String TYPE_INVALID_SYNTAX = "invalidSyntax";
    public static final String TYPE_INVALID_PATH = "invalidPath";
    public static final String TYPE_NO_TARGET = "noTarget";
    public static final String TYPE_INVALID_VALUE = "invalidValue";
    public static final String TYPE_INVALID_VERS = "invalidVers";
    public static final String TYPE_SENSITIVE = "sensitive";

    // ============================== 媒体类型 ==============================
    public static final String CONTENT_TYPE_SCIM = "application/scim+json";

    // ============================== PATCH 操作 ==============================
    public static final String OP_ADD = "add";
    public static final String OP_REMOVE = "remove";
    public static final String OP_REPLACE = "replace";

    // ============================== 分页与批量上限 ==============================
    public static final int DEFAULT_PAGE_SIZE = 100;
    public static final int MAX_PAGE_SIZE = 200;
    /**
     * {@code POST /Bulk} 单批允许的操作数上限。<b>必须与 {@link ScimDiscovery} 对外广告
     * {@code bulk.maxOperations} 同源</b>：广告值大于实现阈值，客户端会下发被整批拒绝的报文；
     * 广告值小于实现阈值则浪费已实现的能力。
     *
     * <p>取 100 而不是更大：每条子操作都是独立的库内事务（含审计与身份事件），1000 条会把一次
     * HTTP 请求变成上千次写入。超限一律整批 413 拒绝，绝不静默截断。</p>
     */
    public static final int MAX_BULK_OPERATIONS = 100;
    /** {@code POST /Bulk} 请求体字节上限，同样由 {@code bulk.maxPayloadSize} 原样广告。 */
    public static final int MAX_BULK_PAYLOAD_BYTES = 1_048_576;
    /** 单条 PATCH（{@code PatchOp}）允许的操作数上限，与批量端点无关，不要混用。 */
    public static final int MAX_PATCH_OPERATIONS = 1000;
    public static final int MAX_FILTER_LENGTH = 4096;

    /** {@code nxi_user} 上以字符串列存储、可用空串清除的字段，PATCH remove / PUT null 时下发哨兵值。 */
    public static final String CLEAR = "";

    /** {@code nxi_user.extra} 中承载 SCIM 扩展报文的顶层键。 */
    public static final String EXTRA_SCIM_KEY = "scim";

    /** 核心 User Schema 中 always-returned 的属性，attributes/excludedAttributes 都不能改变它们。 */
    public static final Set<String> ALWAYS_RETURNED = Set.of("schemas", "id", "meta");

    /** 写操作复用的内置权限点，全部已存在于 {@code BuiltInCatalog.MODULES}，无需新增。 */
    public static final String PERM_USER_READ = "user:read";
    public static final String PERM_USER_WRITE = "user:write";
    public static final String PERM_USER_DELETE = "user:delete";
    public static final String PERM_GROUP_READ = "group:read";
    public static final String PERM_GROUP_WRITE = "group:write";
    public static final String PERM_GROUP_DELETE = "group:delete";
}

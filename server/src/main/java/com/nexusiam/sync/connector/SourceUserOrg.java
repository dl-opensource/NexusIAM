package com.nexusiam.sync.connector;

import lombok.Builder;
import lombok.Data;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 归一化的源「用户-组织」关系行。两端都用源系统自己的标识，由 SyncEngine 换成本轮落库后的内部 ID。
 *
 * <p>为什么关系要独立成一类，而不是继续折进用户行的某一列（{@code SourceUser.orgExternalIds}）：
 * 外部库里常见的是「用户表 + 组织表 + 用户组织关系表」三张，关系表还常常带主组织标记与职务。
 * 折进用户列只能表达「用户表上有一个逗号拼接的部门列」这一种表结构，而且没地方放 primary 与 jobTitle。</p>
 *
 * <p>两种来源可以并存：用户行里的部门列仍读取，关系表的行按用户归并进来。
 * 归并规则见 {@code SyncEngine.mergeUserOrgRelations}——某个用户在关系表里有行，就以关系表为准，
 * 因为三张表的库不会同时在用户表上再维护一份部门列，两处都有的时候关系表才是权威。</p>
 */
@Data
@Builder
public class SourceUserOrg {

    /** 关系表里的用户标识，对应用户块 {@code externalId} 映射的那一列 */
    private String userExternalId;
    /** 用户标识的第二种给法：关系表直接存用户名的库 */
    private String username;
    /** 关系表里的组织标识，对应组织块 {@code externalId} 映射的那一列 */
    private String orgExternalId;
    /** 组织标识的第二种给法：关系表直接存组织编码的库 */
    private String orgCode;
    /** 是否主组织；一个用户有多行时取第一个为真的作为主组织 */
    private boolean primary;
    /** 在该组织的职务，落到 nxi_user_org 上而不是用户主表 */
    private String jobTitle;
    private Integer sortNo;
    private Map<String, Object> rawAttributes;

    public Map<String, Object> safeRawAttributes() {
        return rawAttributes == null ? new LinkedHashMap<>() : rawAttributes;
    }

    /**
     * 用来把关系行归并到用户上的键：优先外部标识，其次用户名。
     *
     * <p>与 {@code SourceUser} 的匹配口径一致——连接器只有源行可比，
     * IAM 的 uuid 不在其中（{@code SourceUser} 没有 uuid 字段，uuid 要等字段映射之后才出现）。
     * 因此关系表的用户列必须与用户表被映射成 {@code externalId}（或 {@code username}）的那一列同值。</p>
     *
     * @return null 表示这一行两端都认不出用户，由调用方计数并 WARN
     */
    public String userKey() {
        return notBlank(userExternalId) ? userExternalId.trim()
                : (notBlank(username) ? username.trim() : null);
    }

    /** 用来解析组织的键：优先外部标识，其次组织编码。 */
    public String orgKey() {
        return notBlank(orgExternalId) ? orgExternalId.trim()
                : (notBlank(orgCode) ? orgCode.trim() : null);
    }

    public String label() {
        return (userKey() == null ? "?" : userKey()) + " -> " + (orgKey() == null ? "?" : orgKey());
    }

    private static boolean notBlank(String value) {
        return value != null && !value.isBlank();
    }
}

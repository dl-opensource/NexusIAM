package com.nexusiam.authz.support;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 授权主体类型与逗号分隔字段的解析工具。
 */
public final class SubjectTypes {

    public static final String USER = "USER";
    public static final String GROUP = "GROUP";
    public static final String ORG = "ORG";
    public static final String SERVICE_ACCOUNT = "SERVICE_ACCOUNT";
    public static final String AGENT = "AGENT";
    /** 仅用于 nxi_app_grant：把应用授权挂到角色上 */
    public static final String ROLE = "ROLE";

    /** nxi_subject_role 允许的主体类型 */
    public static final Set<String> SUBJECT_ROLE_TYPES =
            Set.of(USER, GROUP, ORG, SERVICE_ACCOUNT, AGENT);

    /** nxi_app_grant 允许的主体类型 */
    public static final Set<String> APP_GRANT_TYPES = Set.of(USER, GROUP, ROLE, ORG);

    private SubjectTypes() {
    }

    public static String normalize(String subjectType) {
        if (subjectType == null || subjectType.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "主体类型不能为空");
        }
        return subjectType.trim().toUpperCase();
    }

    public static String requireSubjectRoleType(String subjectType) {
        String type = normalize(subjectType);
        if (!SUBJECT_ROLE_TYPES.contains(type)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "不支持的主体类型: " + type
                    + "，允许值 " + SUBJECT_ROLE_TYPES);
        }
        return type;
    }

    public static String requireAppGrantType(String subjectType) {
        String type = normalize(subjectType);
        if (!APP_GRANT_TYPES.contains(type)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "不支持的授权主体类型: " + type
                    + "，允许值 " + APP_GRANT_TYPES);
        }
        return type;
    }

    /** 用户/服务账号/Agent 都是目录中的账号，可继承组与组织的授权。 */
    public static boolean isDirectoryBacked(String subjectType) {
        return USER.equals(subjectType) || SERVICE_ACCOUNT.equals(subjectType) || AGENT.equals(subjectType);
    }

    /**
     * 解析逗号（或空白）分隔的 ID / 编码混合列表，如 nxi_role.inherit_role_ids、mutually_exclusive。
     */
    public static Set<String> splitTokens(String csv) {
        Set<String> tokens = new LinkedHashSet<>();
        if (csv == null || csv.isBlank()) {
            return tokens;
        }
        for (String part : csv.split("[,;\\s]+")) {
            String token = part.trim();
            if (!token.isEmpty()) {
                tokens.add(token);
            }
        }
        return tokens;
    }

    /** 从混合列表中挑出纯数字的角色 ID。 */
    public static Set<Long> splitIds(String csv) {
        Set<Long> ids = new LinkedHashSet<>();
        for (String token : splitTokens(csv)) {
            Long id = parseId(token);
            if (id != null) {
                ids.add(id);
            }
        }
        return ids;
    }

    /** 从混合列表中挑出非数字的角色编码。 */
    public static List<String> splitCodes(String csv) {
        List<String> codes = new ArrayList<>();
        for (String token : splitTokens(csv)) {
            if (parseId(token) == null) {
                codes.add(token);
            }
        }
        return codes;
    }

    public static Long parseId(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        try {
            return Long.parseLong(token.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** ID 列表序列化为逗号分隔字符串，空集合返回 null 以便清空列值。 */
    public static String joinIds(java.util.Collection<Long> ids) {
        if (ids == null || ids.isEmpty()) {
            return null;
        }
        Set<Long> distinct = new LinkedHashSet<>(ids);
        distinct.remove(null);
        if (distinct.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (Long id : distinct) {
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(id);
        }
        return sb.toString();
    }

    public static String joinCodes(java.util.Collection<String> codes) {
        if (codes == null || codes.isEmpty()) {
            return null;
        }
        Set<String> distinct = new LinkedHashSet<>();
        codes.forEach(code -> {
            if (code != null && !code.isBlank()) {
                distinct.add(code.trim());
            }
        });
        return distinct.isEmpty() ? null : String.join(",", distinct);
    }
}

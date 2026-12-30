package com.nexusiam.sync.scim;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * SCIM 报文外壳构造：{@code ListResponse}（RFC 7644 §3.4.2）与 {@code Error}（RFC 7644 §3.12）。
 *
 * <p>单独成类是为了让用户端点、用户组端点与异常处理器产出完全一致的外壳，避免各处手搓键名/顺序
 * 出现分歧。SCIM 响应不是项目的 {@code R<T>} 信封，这里产出的 Map 会被控制器原样序列化成
 * {@code application/scim+json}。</p>
 */
final class ScimResponses {

    private ScimResponses() {
    }

    /** 列表响应外壳。{@code Resources} 大写，是 RFC 7644 的固定键名。 */
    static Map<String, Object> listResponse(long totalResults, int startIndex, int itemsPerPage,
                                            List<Map<String, Object>> resources) {
        Map<String, Object> list = new LinkedHashMap<>();
        list.put("schemas", List.of(ScimConstants.MSG_LIST_RESPONSE));
        list.put("totalResults", totalResults);
        list.put("startIndex", startIndex);
        list.put("itemsPerPage", itemsPerPage);
        list.put("Resources", resources == null ? List.of() : resources);
        return list;
    }

    /** 错误响应外壳。{@code status} 必须是字符串形态；{@code scimType} 仅在协议定义了具体类型时出现。 */
    static Map<String, Object> error(int status, String scimType, String detail) {
        Map<String, Object> error = new LinkedHashMap<>();
        error.put("schemas", List.of(ScimConstants.MSG_ERROR));
        if (scimType != null && !scimType.isBlank()) {
            error.put("scimType", scimType);
        }
        error.put("detail", detail == null ? "" : detail);
        error.put("status", String.valueOf(status));
        return error;
    }
}

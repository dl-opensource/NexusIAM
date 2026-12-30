package com.nexusiam.app.vo;

import com.nexusiam.common.util.JsonUtils;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * JWKS 视图。keys 中的每一项都是按 RFC 7517 手工构造的公有 JWK，
 * 国密 SM2 以 {"kty":"EC","crv":"SM2",...} 形式与标准 RSA/EC 条目并列输出。
 */
@Data
@Schema(description = "公钥集合（JWKS）")
public class JwkSetVO {

    @Schema(description = "归属租户，0 表示平台级")
    private Long tenantId;

    @Schema(description = "密钥数量")
    private Integer count;

    @Schema(description = "生成时间")
    private LocalDateTime generatedAt;

    @Schema(description = "公有 JWK 列表")
    private List<Map<String, Object>> keys = new ArrayList<>();

    /** RFC 7517 标准 JWKS 文档，只含 keys 成员。 */
    public Map<String, Object> toJsonObject() {
        Map<String, Object> json = new LinkedHashMap<>();
        json.put("keys", keys == null ? List.of() : keys);
        return json;
    }

    public String toJson() {
        return JsonUtils.toJson(toJsonObject());
    }
}

package com.nexusiam.sso.federation.provider;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 各家上游响应归一化后的用户身份。
 *
 * <p>{@code externalId} 是关联的稳定主键；存在 {@code unionId} 时（微信/企业微信开放平台体系）
 * 必须优先用 unionId 做关联键——同一主体在不同应用下的 openid 是不同的，用 openid 关联会导致
 * 同一个人被建成多个账号。</p>
 *
 * <p>{@code emailVerified} 只有在上游明确声明该邮箱已验证时才为 true。
 * 未验证的邮箱不得用于自动关联，否则任何人都能在任意上游注册别人的邮箱从而接管账号。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class ProviderUserInfo {

    /** 上游主体标识（微信 openid / 钉钉 unionId / GitHub id / OIDC sub）。 */
    private String externalId;

    /** 跨应用稳定标识，仅部分厂商提供。 */
    private String unionId;

    private String username;
    private String email;
    private boolean emailVerified;
    private String phone;
    private String displayName;
    private String avatar;

    /** 上游原始响应，供 attribute_mapping 取值与审计留痕。 */
    @Builder.Default
    private Map<String, Object> rawClaims = new LinkedHashMap<>();

    /** 关联主键：unionId 优先，其次 externalId。 */
    public String linkKey() {
        return unionId != null && !unionId.isBlank() ? unionId : externalId;
    }
}

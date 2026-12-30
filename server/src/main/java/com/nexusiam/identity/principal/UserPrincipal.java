package com.nexusiam.identity.principal;

import com.nexusiam.authz.support.PermissionCodeMatcher;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.io.Serializable;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 统一认证主体。同时服务于 Spring Security（表单登录）、
 * Spring Authorization Server（OIDC 主体）与管理 API 鉴权。
 *
 * <p>主体可以是自然人（USER）、服务账号（SERVICE_ACCOUNT）或 AI Agent（AGENT），
 * 这是 NexusIAM 把非人类身份当作一等公民的核心载体。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class UserPrincipal implements UserDetails, Serializable {

    public static final String TYPE_USER = "USER";
    public static final String TYPE_SERVICE_ACCOUNT = "SERVICE_ACCOUNT";
    public static final String TYPE_AGENT = "AGENT";

    private Long id;
    /**
     * 对外主体标识（{@code nxi_user.uuid}）。
     *
     * <p>为 null 的两种情形都是正常的：非人类主体与正向代理模拟出的主体都没有
     * {@code nxi_user} 行，而本特性变更前签发的授权记录里存的是 Jackson 序列化的主体快照，
     * 那一代快照没有这个字段。因此下游读它时必须能容忍 null ——
     * {@code OidcSubjectResolver} 靠这一点做回落，缺字段时惰性补查一次。</p>
     */
    private String uuid;
    private Long tenantId;
    private String tenantCode;
    private String username;
    private String password;
    private String displayName;
    private String email;
    private String mobile;
    private String avatar;
    private String locale;

    /** USER / SERVICE_ACCOUNT / AGENT */
    private String principalType;
    private String status;
    private Long primaryOrgId;
    private String primaryOrgName;
    private List<Long> orgIds;
    private List<String> groupCodes;
    private List<String> roleCodes;
    private List<String> permissionCodes;
    private List<String> scopes;
    private Map<String, Object> attributes;

    private Boolean platformAdmin;
    private Boolean tenantAdmin;
    private Boolean mfaEnabled;
    private Boolean mfaCompleted;
    private String mfaFactors;
    private Boolean mustChangePassword;
    private Boolean passwordExpired;
    private Integer riskScore;
    private String sessionId;
    private String deviceFingerprint;
    private String loginIp;
    private LocalDateTime lastLoginAt;
    /** 该主体代表哪位用户行动（Agent 委派场景） */
    private Long onBehalfOfUserId;
    private String delegationId;

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        Set<GrantedAuthority> authorities = new LinkedHashSet<>();
        if (Boolean.TRUE.equals(platformAdmin)) {
            authorities.add(new SimpleGrantedAuthority("ROLE_PLATFORM_ADMIN"));
        }
        if (Boolean.TRUE.equals(tenantAdmin)) {
            authorities.add(new SimpleGrantedAuthority("ROLE_TENANT_ADMIN"));
        }
        if (roleCodes != null) {
            roleCodes.stream()
                    .filter(code -> code != null && !code.isBlank())
                    .map(code -> new SimpleGrantedAuthority(code.startsWith("ROLE_") ? code : "ROLE_" + code))
                    .forEach(authorities::add);
        }
        if (permissionCodes != null) {
            permissionCodes.stream()
                    .filter(code -> code != null && !code.isBlank())
                    .map(SimpleGrantedAuthority::new)
                    .forEach(authorities::add);
        }
        if (authorities.isEmpty()) {
            authorities.add(new SimpleGrantedAuthority("ROLE_USER"));
        }
        return authorities;
    }

    @Override
    public boolean isAccountNonExpired() {
        return !"OFFBOARDED".equals(status);
    }

    @Override
    public boolean isAccountNonLocked() {
        return !"LOCKED".equals(status);
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return !Boolean.TRUE.equals(passwordExpired);
    }

    @Override
    public boolean isEnabled() {
        return "ACTIVE".equals(status);
    }

    public boolean isHuman() {
        return TYPE_USER.equals(principalType);
    }

    public boolean isNonHuman() {
        return TYPE_SERVICE_ACCOUNT.equals(principalType) || TYPE_AGENT.equals(principalType);
    }

    public List<Long> safeOrgIds() {
        return orgIds == null ? Collections.emptyList() : orgIds;
    }

    public List<String> safeRoleCodes() {
        return roleCodes == null ? Collections.emptyList() : roleCodes;
    }

    public List<String> safePermissionCodes() {
        return permissionCodes == null ? Collections.emptyList() : permissionCodes;
    }

    public List<String> safeGroupCodes() {
        return groupCodes == null ? Collections.emptyList() : groupCodes;
    }

    public Map<String, Object> safeAttributes() {
        return attributes == null ? Map.of() : attributes;
    }

    public boolean hasRole(String roleCode) {
        return safeRoleCodes().contains(roleCode);
    }

    public boolean hasPermission(String permissionCode) {
        if (Boolean.TRUE.equals(platformAdmin)) {
            return true;
        }
        return PermissionCodeMatcher.matches(safePermissionCodes(), permissionCode);
    }

    /** 导出为 OIDC / SAML / CAS 断言可用的标准声明集合。 */
    public Map<String, Object> toClaims() {
        Map<String, Object> claims = new java.util.LinkedHashMap<>();
        // sub 恒为数字主键：本方法拿不到「哪个应用」，而 OIDC 的 sub 来源是按应用配置的。
        // 有应用上下文的两个消费方（tokenCustomizer、mapUserInfo）会覆盖它；
        // 没有应用上下文的消费方（SAML / CAS 断言）保持既有行为。
        claims.put("sub", String.valueOf(id));
        if (uuid != null) {
            claims.put("uuid", uuid);
        }
        claims.put("preferred_username", username);
        claims.put("name", displayName == null ? username : displayName);
        if (email != null) {
            claims.put("email", email);
        }
        if (mobile != null) {
            claims.put("phone_number", mobile);
        }
        if (avatar != null) {
            claims.put("picture", avatar);
        }
        if (locale != null) {
            claims.put("locale", locale);
        }
        claims.put("tenant_id", tenantId);
        if (tenantCode != null) {
            claims.put("tenant_code", tenantCode);
        }
        claims.put("principal_type", principalType);
        claims.put("roles", new ArrayList<>(safeRoleCodes()));
        claims.put("groups", new ArrayList<>(safeGroupCodes()));
        claims.put("org_ids", new ArrayList<>(safeOrgIds()));
        if (onBehalfOfUserId != null) {
            claims.put("act", Map.of("sub", String.valueOf(onBehalfOfUserId), "type", "agent"));
            if (delegationId != null) {
                claims.put("delegation_id", delegationId);
            }
        }
        return claims;
    }
}

package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.toolkit.support.SFunction;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.entity.CredentialEntity;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserOrgEntity;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserDirectoryPort;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * UserDirectoryPort 实现。授权端口未装配时降级为空权限集，保证身份模块可独立启动。
 */
@Service
@RequiredArgsConstructor
public class UserDirectoryPortImpl implements UserDirectoryPort {

    private static final String SUBJECT_TYPE_USER = "USER";
    private static final String ROLE_TENANT_ADMIN = "TENANT_ADMIN";

    private final UserMapper userMapper;
    private final UserOrgMapper userOrgMapper;
    private final OrgMapper orgMapper;
    private final TenantMapper tenantMapper;
    private final OrgService orgService;
    private final PasswordService passwordService;
    private final UserGroupService userGroupService;
    private final ObjectProvider<AuthorizationQueryPort> authorizationQueryPort;

    /** 授权模块可选：未装配时返回空，权限集合降级为空列表。延迟解析避免与授权模块形成构造循环。 */
    private Optional<AuthorizationQueryPort> authz() {
        return Optional.ofNullable(authorizationQueryPort.getIfAvailable());
    }

    @Override
    public Optional<UserPrincipal> findById(Long tenantId, Long userId) {
        return Optional.ofNullable(selectUser(tenantId, userId)).map(this::toBasePrincipal);
    }

    /**
     * {@code uk_user_uuid} 是全局唯一索引（uuid 里不含租户维度），这里仍然带上 {@code tenant_id}：
     * 一轮同步绝不能把源记录认到另一个租户的用户身上，而 sub 回落的补查也只在当前租户内有意义。
     */
    @Override
    public Optional<UserPrincipal> findByUuid(Long tenantId, String uuid) {
        return Optional.ofNullable(selectOne(UserEntity::getUuid, tenantId, uuid))
                .map(this::toBasePrincipal);
    }

    @Override
    public Optional<UserPrincipal> findByLoginId(Long tenantId, String loginId) {
        if (loginId == null || loginId.isBlank()) {
            return Optional.empty();
        }
        String value = loginId.trim();
        UserEntity user = selectOne(UserEntity::getUsername, tenantId, value);
        if (user == null) {
            user = selectOne(UserEntity::getEmail, tenantId, value);
        }
        if (user == null) {
            user = selectOne(UserEntity::getMobile, tenantId, value);
        }
        return Optional.ofNullable(user).map(this::toBasePrincipal);
    }

    @Override
    public Optional<UserPrincipal> findByUsername(Long tenantId, String username) {
        return Optional.ofNullable(selectOne(UserEntity::getUsername, tenantId, username))
                .map(this::toBasePrincipal);
    }

    @Override
    public Optional<UserPrincipal> findByEmail(Long tenantId, String email) {
        return Optional.ofNullable(selectOne(UserEntity::getEmail, tenantId, email))
                .map(this::toBasePrincipal);
    }

    @Override
    public Optional<UserPrincipal> findByMobile(Long tenantId, String mobile) {
        return Optional.ofNullable(selectOne(UserEntity::getMobile, tenantId, mobile))
                .map(this::toBasePrincipal);
    }

    @Override
    public Optional<PasswordCredential> findPasswordCredential(Long tenantId, Long userId) {
        CredentialEntity credential = passwordService.findActiveCredential(tenantId, userId);
        if (credential == null || credential.getSecret() == null) {
            return Optional.empty();
        }
        return Optional.of(new PasswordCredential(credential.getSecret(),
                credential.getAlgorithm(), credential.getSalt()));
    }

    @Override
    public UserPrincipal loadFullPrincipal(Long tenantId, Long userId) {
        UserEntity user = selectUser(tenantId, userId);
        if (user == null) {
            throw new BizException(ErrorCode.USER_NOT_FOUND, "用户不存在: " + userId);
        }
        UserPrincipal principal = toBasePrincipal(user);
        principal.setOrgIds(mutable(listOrgIdsOfUser(userId)));
        principal.setPrimaryOrgName(orgName(tenantId, user.getPrimaryOrgId()));
        principal.setRoleCodes(mutable(listRoleCodes(tenantId, userId)));
        principal.setPermissionCodes(mutable(listPermissionCodes(tenantId, userId)));
        principal.setGroupCodes(mutable(listGroupCodes(tenantId, userId)));
        principal.setTenantAdmin(Boolean.TRUE.equals(principal.getPlatformAdmin())
                || principal.getRoleCodes().contains(ROLE_TENANT_ADMIN));
        return principal;
    }

    /**
     * 主体会随 SecurityContext 存进 Redis 会话，而 Spring Security 的 Jackson 白名单只放行
     * ArrayList 这类可反序列化的具体类型：{@code List.of()} 会被写成
     * {@code java.util.ImmutableCollections$ListN}，既不在白名单里也没有公开构造器，
     * 下次读取会话时直接抛异常。这里统一复制成 ArrayList。
     */
    private static <T> List<T> mutable(List<T> source) {
        return source == null ? new ArrayList<>() : new ArrayList<>(source);
    }

    @Override
    public List<Long> listOrgIdsOfUser(Long userId) {
        Set<Long> orgIds = new LinkedHashSet<>();
        userOrgMapper.selectList(new LambdaQueryWrapper<UserOrgEntity>()
                        .eq(UserOrgEntity::getUserId, userId)
                        .select(UserOrgEntity::getOrgId))
                .forEach(relation -> {
                    if (relation.getOrgId() != null) {
                        orgIds.add(relation.getOrgId());
                    }
                });
        UserEntity user = userId == null ? null : userMapper.selectById(userId);
        if (user != null && user.getPrimaryOrgId() != null) {
            orgIds.add(user.getPrimaryOrgId());
        }
        return new ArrayList<>(orgIds);
    }

    @Override
    public List<String> listRoleCodes(Long tenantId, Long userId) {
        return authz()
                .map(port -> sorted(port.roleCodesOf(tenantId, SUBJECT_TYPE_USER, userId)))
                .orElseGet(List::of);
    }

    @Override
    public List<String> listPermissionCodes(Long tenantId, Long userId) {
        return authz()
                .map(port -> sorted(port.permissionCodesOf(tenantId, SUBJECT_TYPE_USER, userId)))
                .orElseGet(List::of);
    }

    @Override
    public List<String> listGroupCodes(Long tenantId, Long userId) {
        // 不能走 AuthorizationQueryPort：授权侧的 groupCodesOf 会回调本方法形成无限递归。
        // 用户组归属本就是身份域的数据，直接读本模块。
        return userGroupService.groupCodesOfUser(tenantId, userId);
    }

    @Override
    public List<Long> listOrgAncestors(Long orgId) {
        return orgService.ancestors(TenantContext.effectiveTenantId(), orgId);
    }

    @Override
    public Optional<Long> findOrgLeader(Long orgId) {
        return orgService.findLeader(orgId);
    }

    // ============================== 内部方法 ==============================

    private UserPrincipal toBasePrincipal(UserEntity user) {
        return UserPrincipal.builder()
                .id(user.getId())
                .uuid(user.getUuid())
                .tenantId(user.getTenantId())
                .tenantCode(tenantCode(user.getTenantId()))
                .username(user.getUsername())
                .password(findPasswordHash(user.getTenantId(), user.getId()).orElse(null))
                .displayName(resolveDisplayName(user))
                .email(user.getEmail())
                .mobile(user.getMobile())
                .avatar(user.getAvatar())
                .locale(user.getLocale())
                .principalType(resolvePrincipalType(user.getUserType()))
                .status(user.getStatus())
                .primaryOrgId(user.getPrimaryOrgId())
                .primaryOrgName(orgName(user.getTenantId(), user.getPrimaryOrgId()))
                .orgIds(new ArrayList<>())
                .groupCodes(new ArrayList<>())
                .roleCodes(new ArrayList<>())
                .permissionCodes(new ArrayList<>())
                .scopes(new ArrayList<>())
                .attributes(JsonUtils.toMap(user.getAttributes()))
                .platformAdmin(user.getIsPlatformAdmin() != null && user.getIsPlatformAdmin() == 1)
                /*
                 * 基础主体不声明租户管理员：这一层还没加载角色，无从判断 TENANT_ADMIN，唯一权威是
                 * loadFullPrincipal（平台管理员 或 角色码含 TENANT_ADMIN）。此处不得沿用上一行的
                 * isPlatformAdmin，否则租户管理员在 findById / findByLoginId 上拿到 false、
                 * 平台管理员拿到 true。当前做判定的消费方都走 loadFullPrincipal 或只读身份字段，
                 * 但共享构造方法里一个方向反了的标记会被后续消费方误用。缺省 false（失败关闭），
                 * 不给未核实的 true。
                 */
                .tenantAdmin(false)
                .mfaEnabled(user.getMfaEnabled() != null && user.getMfaEnabled() == 1)
                .mfaCompleted(false)
                .mfaFactors(user.getMfaEnrolledFactors())
                .mustChangePassword(user.getMustChangePassword() != null && user.getMustChangePassword() == 1)
                .passwordExpired(user.getPasswordExpiredAt() != null
                        && user.getPasswordExpiredAt().isBefore(LocalDateTime.now()))
                .riskScore(0)
                .lastLoginAt(user.getLastLoginAt())
                .build();
    }

    private String resolveDisplayName(UserEntity user) {
        if (user.getDisplayName() != null && !user.getDisplayName().isBlank()) {
            return user.getDisplayName();
        }
        if (user.getRealName() != null && !user.getRealName().isBlank()) {
            return user.getRealName();
        }
        if (user.getNickname() != null && !user.getNickname().isBlank()) {
            return user.getNickname();
        }
        return user.getUsername();
    }

    private String resolvePrincipalType(String userType) {
        if ("SERVICE".equalsIgnoreCase(userType)) {
            return UserPrincipal.TYPE_SERVICE_ACCOUNT;
        }
        if ("AGENT".equalsIgnoreCase(userType)) {
            return UserPrincipal.TYPE_AGENT;
        }
        return UserPrincipal.TYPE_USER;
    }

    private String tenantCode(Long tenantId) {
        if (tenantId == null) {
            return null;
        }
        TenantEntity tenant = tenantMapper.selectById(tenantId);
        return tenant == null ? null : tenant.getCode();
    }

    private String orgName(Long tenantId, Long orgId) {
        if (orgId == null) {
            return null;
        }
        OrgEntity org = orgMapper.selectOne(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getId, orgId)
                .eq(OrgEntity::getTenantId, tenantId)
                .select(OrgEntity::getName)
                .last("LIMIT 1"));
        return org == null ? null : org.getName();
    }

    private UserEntity selectUser(Long tenantId, Long userId) {
        return userId == null ? null : userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getId, userId)
                .eq(UserEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
    }

    private UserEntity selectOne(SFunction<UserEntity, ?> column, Long tenantId, String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getTenantId, tenantId)
                .eq(column, value.trim())
                .last("LIMIT 1"));
    }

    private List<String> sorted(Set<String> codes) {
        if (codes == null || codes.isEmpty()) {
            return List.of();
        }
        List<String> list = new ArrayList<>(codes);
        list.sort(String::compareTo);
        return list;
    }
}

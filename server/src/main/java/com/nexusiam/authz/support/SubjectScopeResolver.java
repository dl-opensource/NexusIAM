package com.nexusiam.authz.support;

import com.nexusiam.authz.mapper.GroupLookupMapper;
import com.nexusiam.identity.spi.UserDirectoryPort;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 主体授权范围解析器：把"用户"展开为它所属的组与组织（含组织祖先链），
 * 供 nxi_subject_role / nxi_app_grant 的继承查询使用。
 *
 * <p>优先走 {@link UserDirectoryPort}，端口未装配或调用失败时回落到只读的
 * {@link GroupLookupMapper}，保证授权模块可独立运行。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SubjectScopeResolver {

    private static final int MAX_ORG_DEPTH = 10;

    private final ObjectProvider<UserDirectoryPort> userDirectoryPort;
    private final GroupLookupMapper groupLookupMapper;

    @Data
    @Builder
    public static class Scope {
        @Builder.Default
        private Set<String> groupCodes = new LinkedHashSet<>();
        @Builder.Default
        private Set<Long> groupIds = new LinkedHashSet<>();
        @Builder.Default
        private Set<Long> orgIds = new LinkedHashSet<>();
    }

    /**
     * 解析主体的继承范围。GROUP 主体返回自身组 ID，ORG 主体返回自身及祖先组织，
     * 目录账号（USER/SERVICE_ACCOUNT/AGENT）返回其所属组与组织链。
     */
    public Scope resolve(Long tenantId, String subjectType, Long subjectId) {
        Set<String> groupCodes = new LinkedHashSet<>();
        Set<Long> groupIds = new LinkedHashSet<>();
        Set<Long> orgIds = new LinkedHashSet<>();
        if (subjectId != null && subjectType != null) {
            String type = SubjectTypes.normalize(subjectType);
            if (SubjectTypes.GROUP.equals(type)) {
                groupIds.add(subjectId);
                groupCodes.addAll(groupCodesByIds(List.of(subjectId)));
            } else if (SubjectTypes.ORG.equals(type)) {
                orgIds.addAll(orgWithAncestors(subjectId));
            } else if (SubjectTypes.isDirectoryBacked(type)) {
                groupCodes.addAll(groupCodesOf(tenantId, subjectId));
                groupIds.addAll(groupIdsOfUser(tenantId, subjectId, groupCodes));
                orgIdsOfUser(subjectId).forEach(orgId -> orgIds.addAll(orgWithAncestors(orgId)));
            }
        }
        return Scope.builder().groupCodes(groupCodes).groupIds(groupIds).orgIds(orgIds).build();
    }

    /** 用户所属的启用用户组编码。 */
    public Set<String> groupCodesOf(Long tenantId, Long userId) {
        Set<String> codes = new LinkedHashSet<>();
        if (userId == null) {
            return codes;
        }
        UserDirectoryPort port = directoryPort();
        if (port != null) {
            try {
                List<String> fromPort = port.listGroupCodes(tenantId, userId);
                if (fromPort != null) {
                    fromPort.stream().filter(code -> code != null && !code.isBlank()).forEach(codes::add);
                }
            } catch (Exception e) {
                log.debug("listGroupCodes via UserDirectoryPort failed, fallback to db: {}", e.getMessage());
            }
        }
        if (codes.isEmpty()) {
            try {
                codes.addAll(groupLookupMapper.selectGroupCodesOfUser(tenantId, userId));
            } catch (Exception e) {
                log.warn("load group codes of user {} failed: {}", userId, e.getMessage());
            }
        }
        return codes;
    }

    /** 用户所属组织的完整生效范围（含祖先链）。 */
    public Set<Long> orgScopeOfUser(Long tenantId, Long userId) {
        Set<Long> orgIds = new LinkedHashSet<>();
        orgIdsOfUser(userId).forEach(orgId -> orgIds.addAll(orgWithAncestors(orgId)));
        return orgIds;
    }

    private Set<Long> groupIdsOfUser(Long tenantId, Long userId, Set<String> groupCodes) {
        Set<Long> ids = new LinkedHashSet<>();
        try {
            List<Long> direct = groupLookupMapper.selectGroupIdsOfUser(tenantId, userId);
            if (direct != null) {
                ids.addAll(direct);
            }
        } catch (Exception e) {
            log.debug("load group ids of user {} failed: {}", userId, e.getMessage());
        }
        if (groupCodes != null && !groupCodes.isEmpty()) {
            try {
                List<Long> byCodes = groupLookupMapper.selectGroupIdsByCodes(tenantId, groupCodes);
                if (byCodes != null) {
                    ids.addAll(byCodes);
                }
            } catch (Exception e) {
                log.debug("resolve group ids by codes failed: {}", e.getMessage());
            }
        }
        return ids;
    }

    private Set<String> groupCodesByIds(List<Long> groupIds) {
        Set<String> codes = new LinkedHashSet<>();
        if (groupIds == null || groupIds.isEmpty()) {
            return codes;
        }
        try {
            List<String> loaded = groupLookupMapper.selectGroupCodesByIds(groupIds);
            if (loaded != null) {
                codes.addAll(loaded);
            }
        } catch (Exception e) {
            log.debug("resolve group codes by ids failed: {}", e.getMessage());
        }
        return codes;
    }

    private List<Long> orgIdsOfUser(Long userId) {
        UserDirectoryPort port = directoryPort();
        if (port == null) {
            return List.of();
        }
        try {
            List<Long> orgIds = port.listOrgIdsOfUser(userId);
            return orgIds == null ? List.of() : new ArrayList<>(orgIds);
        } catch (Exception e) {
            log.debug("listOrgIdsOfUser failed for user {}: {}", userId, e.getMessage());
            return List.of();
        }
    }

    private Set<Long> orgWithAncestors(Long orgId) {
        Set<Long> chain = new LinkedHashSet<>();
        if (orgId == null) {
            return chain;
        }
        chain.add(orgId);
        UserDirectoryPort port = directoryPort();
        if (port == null) {
            return chain;
        }
        try {
            List<Long> ancestors = port.listOrgAncestors(orgId);
            if (ancestors != null) {
                ancestors.stream().limit(MAX_ORG_DEPTH).filter(java.util.Objects::nonNull).forEach(chain::add);
            }
        } catch (Exception e) {
            log.debug("listOrgAncestors failed for org {}: {}", orgId, e.getMessage());
        }
        return chain;
    }

    private UserDirectoryPort directoryPort() {
        try {
            return userDirectoryPort.getIfAvailable();
        } catch (Exception e) {
            log.debug("UserDirectoryPort unavailable: {}", e.getMessage());
            return null;
        }
    }
}

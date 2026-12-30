package com.nexusiam.authz.support;

import com.nexusiam.common.util.JsonUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 有效权限集缓存。
 *
 * <p>键：{@code nxi:authz:perm:{tenantId}:{subjectType}:{subjectId}}，TTL 60 秒；
 * 值为权限编码的 JSON 数组（空数组表示"确认无权限"，同样缓存以避免穿透）。</p>
 *
 * <p>Redis 不可用时所有方法静默降级为"未命中"，调用方回落到数据库直读，绝不抛出异常。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AuthzCache {

    public static final String PERM_KEY_PREFIX = "nxi:authz:perm:";
    public static final Duration PERM_TTL = Duration.ofSeconds(60);
    private static final int EVICT_PATTERN_LIMIT = 2000;

    private final StringRedisTemplate redisTemplate;

    public static String permissionKey(Long tenantId, String subjectType, Long subjectId) {
        return PERM_KEY_PREFIX + (tenantId == null ? 0L : tenantId)
                + ":" + (subjectType == null ? "UNKNOWN" : subjectType)
                + ":" + subjectId;
    }

    /** 命中返回权限编码集合（可能为空集），未命中或缓存异常返回 null。 */
    public Set<String> getPermissionCodes(Long tenantId, String subjectType, Long subjectId) {
        try {
            String json = redisTemplate.opsForValue().get(permissionKey(tenantId, subjectType, subjectId));
            if (json == null) {
                return null;
            }
            List<String> codes = JsonUtils.toStringList(json);
            return new LinkedHashSet<>(codes);
        } catch (Exception e) {
            log.debug("read authz cache failed, fallback to db: {}", e.getMessage());
            return null;
        }
    }

    public void putPermissionCodes(Long tenantId, String subjectType, Long subjectId, Set<String> codes) {
        try {
            List<String> value = codes == null ? List.of() : List.copyOf(codes);
            redisTemplate.opsForValue().set(permissionKey(tenantId, subjectType, subjectId),
                    JsonUtils.toJson(value), PERM_TTL);
        } catch (Exception e) {
            log.debug("write authz cache failed: {}", e.getMessage());
        }
    }

    public void evictSubject(Long tenantId, String subjectType, Long subjectId) {
        try {
            redisTemplate.delete(permissionKey(tenantId, subjectType, subjectId));
            // 平台级（tenant_id = 0）授权同样影响该主体，一并失效
            if (tenantId != null && tenantId != 0L) {
                redisTemplate.delete(permissionKey(0L, subjectType, subjectId));
            }
        } catch (Exception e) {
            log.debug("evict authz cache failed: {}", e.getMessage());
        }
    }

    public void evictSubjects(Collection<SubjectRef> refs) {
        if (refs == null || refs.isEmpty()) {
            return;
        }
        for (SubjectRef ref : refs) {
            evictSubject(ref.tenantId(), ref.subjectType(), ref.subjectId());
        }
    }

    /**
     * 租户级失效：角色权限绑定、角色停用等变更会影响该租户下大量主体，
     * TTL 仅 60 秒，这里用受限的模式删除做兜底。
     */
    public void evictTenant(Long tenantId) {
        evictPattern(PERM_KEY_PREFIX + (tenantId == null ? 0L : tenantId) + ":*");
        if (tenantId != null && tenantId != 0L) {
            evictPattern(PERM_KEY_PREFIX + "0:*");
        }
    }

    private void evictPattern(String pattern) {
        try {
            Set<String> keys = redisTemplate.keys(pattern);
            if (keys == null || keys.isEmpty()) {
                return;
            }
            List<String> limited = keys.stream().limit(EVICT_PATTERN_LIMIT).toList();
            redisTemplate.delete(limited);
        } catch (Exception e) {
            log.debug("evict authz cache by pattern {} failed: {}", pattern, e.getMessage());
        }
    }

    /** 缓存失效目标主体。 */
    public record SubjectRef(Long tenantId, String subjectType, Long subjectId) {
    }
}

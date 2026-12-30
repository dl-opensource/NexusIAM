package com.nexusiam.sync.mapping;

import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.entity.UserLinkEntity;
import com.nexusiam.sync.mapper.UserLinkMapper;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserDirectoryPort;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * 匹配键解析器：决定一条源记录是否命中已有用户。
 *
 * <p>默认优先级 externalId（经 nxi_user_link）→ username → email → mobile，
 * 可在身份源 config.matchKeys 中自定义顺序与子集。命中即停止，避免一条记录
 * 同时命中多个用户造成数据串写。</p>
 *
 * <p>可选的第五档 {@link #KEY_UUID} <b>刻意不在默认优先级里</b>：改默认值会让所有既有身份源的
 * 匹配行为在一次升级里静默变化，而 uuid 匹配只有在管理员把 uuid 映射进了源侧、
 * 或者反向推送过去过一轮之后才有意义。要用它必须显式配置。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class MatchKeyResolver {

    public static final String KEY_EXTERNAL_ID = "externalId";
    /**
     * 按 {@code nxi_user.uuid} 精确匹配（走 {@code uk_user_uuid} 唯一索引）。
     *
     * <p>五个匹配键里唯一不会认错人的一档：值是系统生成的随机串，全局唯一且不可复用，
     * 命名空间不对就直接落空。相比之下 email 可改可复用、mobile 会被运营商回收，
     * 而源系统的自增 id 与本站自增主键<b>必然</b>重号，这也是 {@code id} 刻意不作为匹配键的原因。</p>
     */
    public static final String KEY_UUID = "uuid";
    public static final String KEY_USERNAME = "username";
    public static final String KEY_EMAIL = "email";
    public static final String KEY_MOBILE = "mobile";

    private final UserDirectoryPort userDirectoryPort;
    private final UserLinkMapper userLinkMapper;

    @Data
    @Builder
    public static class MatchResult {
        private Long userId;
        private String matchedBy;
        private String matchedValue;

        public boolean matched() {
            return userId != null;
        }
    }

    public MatchResult resolve(Long tenantId, Long sourceId, String providerType,
                               MappedUser candidate, List<String> matchKeys) {
        List<String> keys = normalize(matchKeys);
        for (String key : keys) {
            Optional<MatchResult> hit = switch (key) {
                case KEY_EXTERNAL_ID -> byExternalId(tenantId, sourceId, providerType, candidate.getExternalId());
                case KEY_UUID -> byPrincipal(userDirectoryPort.findByUuid(tenantId, trim(candidate.getUuid())), key, candidate.getUuid());
                case KEY_USERNAME -> byPrincipal(userDirectoryPort.findByUsername(tenantId, trim(candidate.getUsername())), key, candidate.getUsername());
                case KEY_EMAIL -> byPrincipal(userDirectoryPort.findByEmail(tenantId, trim(candidate.getEmail())), key, candidate.getEmail());
                case KEY_MOBILE -> byPrincipal(userDirectoryPort.findByMobile(tenantId, trim(candidate.getMobile())), key, candidate.getMobile());
                default -> {
                    log.debug("忽略未知的匹配键 {}", key);
                    yield Optional.empty();
                }
            };
            if (hit.isPresent()) {
                return hit.get();
            }
        }
        return MatchResult.builder().build();
    }

    private Optional<MatchResult> byExternalId(Long tenantId, Long sourceId, String providerType, String externalId) {
        String openId = trim(externalId);
        if (openId == null || sourceId == null) {
            return Optional.empty();
        }
        UserLinkEntity link = userLinkMapper.selectOne(new LambdaQueryWrapper<UserLinkEntity>()
                .eq(UserLinkEntity::getTenantId, tenantId)
                .eq(UserLinkEntity::getProviderKind, UserLinkEntity.KIND_ID_SOURCE)
                .eq(UserLinkEntity::getProviderId, sourceId)
                .eq(UserLinkEntity::getProviderType, normalizeProvider(providerType))
                .eq(UserLinkEntity::getOpenId, openId)
                .last("LIMIT 1"));
        if (link == null || link.getUserId() == null) {
            return Optional.empty();
        }
        return Optional.of(MatchResult.builder()
                .userId(link.getUserId())
                .matchedBy(KEY_EXTERNAL_ID)
                .matchedValue(openId)
                .build());
    }

    private Optional<MatchResult> byPrincipal(Optional<UserPrincipal> principal,
                                              String matchedBy, String value) {
        return principal
                .filter(p -> p.getId() != null)
                .map(p -> MatchResult.builder()
                        .userId(p.getId())
                        .matchedBy(matchedBy)
                        .matchedValue(trim(value))
                        .build());
    }

    private String trim(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private List<String> normalize(List<String> matchKeys) {
        if (matchKeys == null || matchKeys.isEmpty()) {
            return SyncConstants.DEFAULT_MATCH_KEYS;
        }
        List<String> result = new ArrayList<>();
        for (String key : matchKeys) {
            if (key == null || key.isBlank()) {
                continue;
            }
            String normalized = key.trim();
            if (!result.contains(normalized)) {
                result.add(normalized);
            }
        }
        return result.isEmpty() ? SyncConstants.DEFAULT_MATCH_KEYS : result;
    }

    /** nxi_user_link.provider_type 与身份源 type 对齐；AD 复用 LDAP 的绑定语义。 */
    private String normalizeProvider(String providerType) {
        if (providerType == null || providerType.isBlank()) {
            return SyncConstants.TYPE_LDAP;
        }
        return providerType.trim().toUpperCase();
    }
}

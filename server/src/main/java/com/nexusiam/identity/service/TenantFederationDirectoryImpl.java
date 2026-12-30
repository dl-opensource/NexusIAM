package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.common.tenant.TenantFederationDirectory;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.identity.entity.TenantFederationEntity;
import com.nexusiam.identity.mapper.TenantFederationMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;

/**
 * 跨租户联邦授权目录实现。
 *
 * <p><b>guest 侧的开关每次都复核，不以记录存在为准。</b>{@code createFederation} 在创建时校验过
 * {@code federation_enabled}，此后 guest 租户可以关闭该开关。仅在创建时校验一次会使
 * 已建立的授权在 guest 明确退出联邦后继续放行，退出开关不生效。
 * 此处使用 {@link TenantResolver#resolveById}，其自带 60 秒本地缓存，复核不额外增加数据库压力。</p>
 *
 * <p><b>不做本地缓存。</b>三个消费点（授权端点、JWT 直签、会话注册）都只在
 * 主体租户 ≠ 应用租户时进入本类，同租户登录不查询。为该低频分支增加缓存的代价是
 * 平台管理员撤销授权后仍需等待一个 TTL。</p>
 */
@Service
@RequiredArgsConstructor
public class TenantFederationDirectoryImpl implements TenantFederationDirectory {

    private final TenantFederationMapper federationMapper;
    private final TenantResolver tenantResolver;

    @Override
    public Optional<FederationRef> active(Long homeTenantId, Long guestTenantId) {
        if (homeTenantId == null || guestTenantId == null || homeTenantId.equals(guestTenantId)) {
            return Optional.empty();
        }
        boolean guestOptedIn = tenantResolver.resolveById(guestTenantId)
                .map(TenantResolver.TenantInfo::federationEnabled)
                .orElse(false);
        if (!guestOptedIn) {
            return Optional.empty();
        }
        TenantFederationEntity entity = federationMapper.selectOne(new LambdaQueryWrapper<TenantFederationEntity>()
                .eq(TenantFederationEntity::getHomeTenantId, homeTenantId)
                .eq(TenantFederationEntity::getGuestTenantId, guestTenantId)
                .eq(TenantFederationEntity::getStatus, TenantService.STATUS_ACTIVE)
                .last("LIMIT 1"));
        if (entity == null) {
            return Optional.empty();
        }
        return Optional.of(new FederationRef(longs(entity.getAllowedAppIds()), codes(entity.getAllowedRoleCodes()),
                entity.getSessionTtlSeconds() == null ? 0 : entity.getSessionTtlSeconds()));
    }

    private static Set<Long> longs(String csv) {
        Set<Long> values = new LinkedHashSet<>();
        for (String part : split(csv)) {
            try {
                values.add(Long.valueOf(part));
            } catch (NumberFormatException ignored) {
                // 手填 CSV 里的错字不该让整条授权失效，忽略这一项即可
            }
        }
        return values;
    }

    private static Set<String> codes(String csv) {
        Set<String> values = new LinkedHashSet<>();
        for (String part : split(csv)) {
            values.add(part.toUpperCase());
        }
        return values;
    }

    private static String[] split(String csv) {
        if (csv == null || csv.isBlank()) {
            return new String[0];
        }
        return java.util.Arrays.stream(csv.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toArray(String[]::new);
    }
}
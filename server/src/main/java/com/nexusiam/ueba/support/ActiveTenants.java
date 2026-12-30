package com.nexusiam.ueba.support;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.mapper.TenantMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 需要遍历的租户范围。
 *
 * <p>基线重建与批量异常检测都要对每个租户各执行一次，租户枚举收敛在这里：
 * 分别实现会出现一处排除归档租户、另一处未排除的不一致，表现为某个租户有基线但没有告警。</p>
 *
 * <p>用租户表枚举而非从审计日志反查租户：
 * {@link com.nexusiam.audit.AuditService#countGroupBy(String, java.time.LocalDateTime)}
 * 允许的分组列里没有 {@code tenant_id}，全量扫审计表再按租户分组等于一次全库扫描。</p>
 */
@Component
@RequiredArgsConstructor
public class ActiveTenants {

    /** 租户状态里表示已归档的取值。归档租户不再学习基线，也不再产生告警。 */
    private static final String TENANT_ARCHIVED = "ARCHIVED";

    private final TenantMapper tenantMapper;

    /**
     * 全部未归档租户 + 平台租户。
     *
     * <p>平台租户（{@code tenant_id = 0}）也要算：平台级服务账号与 AI Agent 同样有行为，
     * 同样需要基线与告警。漏掉它会让平台自身的账号成为整个系统里唯一不被监测的一类主体。</p>
     */
    public List<Long> ids() {
        Set<Long> ids = new LinkedHashSet<>();
        ids.add(TenantContext.PLATFORM_TENANT_ID);
        List<TenantEntity> tenants = tenantMapper.selectList(new LambdaQueryWrapper<TenantEntity>()
                .select(TenantEntity::getId)
                .ne(TenantEntity::getStatus, TENANT_ARCHIVED));
        for (TenantEntity tenant : tenants) {
            if (tenant.getId() != null) {
                ids.add(tenant.getId());
            }
        }
        return new ArrayList<>(ids);
    }
}

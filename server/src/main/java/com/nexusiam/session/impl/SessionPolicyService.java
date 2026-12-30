package com.nexusiam.session.impl;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.session.impl.entity.SessionPolicyEntity;
import com.nexusiam.session.impl.mapper.SessionPolicyMapper;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * 会话策略 CRUD 与生效策略解析。
 * 优先级：应用级(APP) &gt; 角色级(ROLE) &gt; 租户默认(TENANT) &gt; 平台默认(tenant_id=0) &gt; 配置文件默认值。
 *
 * <p>后两档的胜出者是<b>被显式标记 {@code is_default = 1}</b> 的那一条，不是「id 最小的启用行」。
 * 按 id 最小值解析时，生效结果取决于插入顺序：种子数据一次写入两条 {@code tenant_id = 0} 的
 * TENANT 作用域 ACTIVE 策略，「高安全会话策略」（REJECT_NEW、2 个并发、15 分钟空闲）不会生效，
 * 而界面上两条均显示「启用」。{@code MfaPolicyService} 采用同一解析口径。</p>
 *
 * <p>ROLE 档按角色编码排序后逐个匹配。{@code AuthorizationQueryPort#roleCodesOf} 的契约是
 * {@code Set<String>}，<b>不承诺任何遍历顺序</b>；当前实现返回按数据库查询顺序装填的
 * {@code LinkedHashSet}，该顺序属于其他模块的实现细节，会随底层查询或角色绑定变化。
 * 排序后胜出者由本服务定义，稳定且可复述。</p>
 *
 * <p>APP/ROLE 两档由 {@code (tenant_id, scope_type, scope_id)} 精确命中，不需要排序决胜；
 * 同一作用域存在两条 ACTIVE 策略时仍会退化为 id 最小值。保存期显式拒绝并指名冲突的那一条，
 * 见 {@link #requireScopeExclusive}。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SessionPolicyService {

    private final SessionPolicyMapper policyMapper;
    private final SessionProperties properties;
    private final IdentityEventPublisher eventPublisher;
    private final Optional<AuthorizationQueryPort> authorizationQueryPort;

    @Data
    @Builder
    public static class EffectivePolicy {
        private Long policyId;
        private String name;
        private String scopeType;
        private int absoluteTimeoutMinutes;
        private int idleTimeoutMinutes;
        private int maxConcurrentSessions;
        private String concurrentStrategy;
        /**
         * 勾选「记住我」时会话的绝对存活天数。三态，不是两态：
         * {@code null} 只在配置档出现，表示沿用 {@code nexusiam.session.remember-me-multiplier}；
         * {@code 0} 表示本作用域不提供记住我，勾选后仍按普通会话时长；{@code >0} 表示固定 N 天。
         *
         * <p>不能把 null 折叠成 0：那会使所有未命中任何策略的部署失去记住我能力，
         * 而配置文件中的倍率在这些部署上一直生效。</p>
         */
        private Integer rememberMeDays;
        private boolean hijackDetection;
        private boolean sloEnabled;
        private String sloMode;
        /** 命中来源，便于排查 */
        private String source;
    }

    public EffectivePolicy resolveEffective(Long tenantId, Long appId, Long userId) {
        long tenant = tenantId == null ? TenantContext.PLATFORM_TENANT_ID : tenantId;
        if (appId != null) {
            SessionPolicyEntity appPolicy = findScoped(tenant, SessionPolicyEntity.SCOPE_APP, appId);
            if (appPolicy != null) {
                return toEffective(appPolicy, "APP:" + appId);
            }
        }
        if (userId != null) {
            for (Long roleId : roleIdsOf(tenant, userId)) {
                SessionPolicyEntity rolePolicy = findScoped(tenant, SessionPolicyEntity.SCOPE_ROLE, roleId);
                if (rolePolicy != null) {
                    return toEffective(rolePolicy, "ROLE:" + roleId);
                }
            }
        }
        SessionPolicyEntity tenantPolicy = applicable(policyMapper.selectDefault(tenant), "租户默认");
        if (tenantPolicy != null) {
            return toEffective(tenantPolicy, "TENANT:" + tenant);
        }
        if (tenant != TenantContext.PLATFORM_TENANT_ID) {
            SessionPolicyEntity platformPolicy =
                    applicable(policyMapper.selectDefault(TenantContext.PLATFORM_TENANT_ID), "平台默认");
            if (platformPolicy != null) {
                return toEffective(platformPolicy, "PLATFORM");
            }
        }
        return fromProperties(tenant);
    }

    /**
     * 会话已经建立之后的策略解析（续期时的劫持检测、处置时的单点登出）。
     *
     * <p>{@code nxi_session} 没有 app 列，会话登录过哪些应用只存在 Redis 的 Set 里。Set 无序，
     * 直接取第一个会使生效策略取决于 Redis 的遍历顺序。这里按 appId 升序取最小的那个，
     * 规则与角色编码排序后逐个匹配一致：胜出者由本服务定义，稳定且可复述。
     * 绝大多数会话只登录过一个应用，取到的就是它本身。</p>
     */
    public EffectivePolicy resolveForSession(Long tenantId, List<Long> appIds, Long userId) {
        Long appId = appIds == null ? null : appIds.stream().min(Long::compare).orElse(null);
        return resolveEffective(tenantId, appId, userId);
    }

    /**
     * 停用的策略一律不执行，但必须记录一条 WARN，不能静默跳过。
     *
     * <p>跳过是正确行为：管理员已停用该策略，继续执行会使停用开关失去作用。
     * 静默是错误行为：{@code is_default} 仍保留在该行上，界面仍显示它是默认策略，
     * 而它已不生效。缺少 WARN 时，日志中没有任何记录可解释策略修改未产生效果。</p>
     *
     * <p>只有默认档需要该处理：APP/ROLE 两档由 {@link #findScoped} 在 SQL 中过滤掉
     * {@code status != 'ACTIVE'} 的行，不会返回停用的策略。</p>
     */
    private SessionPolicyEntity applicable(SessionPolicyEntity policy, String tier) {
        if (policy == null) {
            return null;
        }
        if (!SessionPolicyEntity.STATUS_ACTIVE.equals(policy.getStatus())) {
            log.warn("会话策略 {}(id={}) 状态为 {}，{}档不生效，继续向下解析",
                    policy.getName(), policy.getId(), policy.getStatus(), tier);
            return null;
        }
        return policy;
    }

    private EffectivePolicy fromProperties(long tenant) {
        return EffectivePolicy.builder()
                .name("系统默认")
                .scopeType(SessionPolicyEntity.SCOPE_TENANT)
                .absoluteTimeoutMinutes(properties.getAbsoluteTimeoutMinutes())
                .idleTimeoutMinutes(properties.getIdleTimeoutMinutes())
                .maxConcurrentSessions(properties.getMaxConcurrent())
                .concurrentStrategy(ConcurrencyPolicy.normalize(properties.getConcurrentStrategy()))
                .rememberMeDays(null)
                .hijackDetection(properties.isHijackDetection())
                .sloEnabled(properties.isSloEnabled())
                .sloMode(SingleLogoutService.normalizeMode(properties.getSloMode()))
                .source("CONFIG:" + tenant)
                .build();
    }

    private List<Long> roleIdsOf(long tenantId, Long userId) {
        List<Long> roleIds = new ArrayList<>();
        if (authorizationQueryPort.isEmpty()) {
            return roleIds;
        }
        AuthorizationQueryPort port = authorizationQueryPort.get();
        try {
            Set<String> roleCodes = port.roleCodesOf(tenantId, "USER", userId);
            if (roleCodes == null) {
                return roleIds;
            }
            // 排序后再逐个匹配：roleCodesOf 的契约是 Set，遍历顺序不由本服务决定。
            // 不排序时，一个用户同时命中两条 ROLE 作用域策略，胜出者取决于另一个模块
            // 返回的 Set 实现及其背后的查询顺序，该顺序属于可变的实现细节
            for (String code : roleCodes.stream().filter(Objects::nonNull).sorted().toList()) {
                port.findRoleId(tenantId, code).ifPresent(roleIds::add);
            }
        } catch (Exception e) {
            log.debug("解析用户角色失败，跳过 ROLE 级会话策略: {}", e.getMessage());
        }
        return roleIds;
    }

    private SessionPolicyEntity findScoped(long tenantId, String scopeType, Long scopeId) {
        return scopeId == null ? null : policyMapper.findActiveScoped(tenantId, scopeType, scopeId, null);
    }

    private EffectivePolicy toEffective(SessionPolicyEntity entity, String source) {
        return EffectivePolicy.builder()
                .policyId(entity.getId())
                .name(entity.getName())
                .scopeType(entity.getScopeType())
                .absoluteTimeoutMinutes(orDefault(entity.getAbsoluteTimeoutMinutes(),
                        properties.getAbsoluteTimeoutMinutes()))
                .idleTimeoutMinutes(orDefault(entity.getIdleTimeoutMinutes(), properties.getIdleTimeoutMinutes()))
                .maxConcurrentSessions(orDefault(entity.getMaxConcurrentSessions(), properties.getMaxConcurrent()))
                .concurrentStrategy(ConcurrencyPolicy.normalize(entity.getConcurrentStrategy() == null
                        ? properties.getConcurrentStrategy() : entity.getConcurrentStrategy()))
                .rememberMeDays(entity.getRememberMeDays())
                .hijackDetection(entity.getHijackDetection() == null
                        ? properties.isHijackDetection() : entity.getHijackDetection() != 0)
                .sloEnabled(entity.getSloEnabled() == null
                        ? properties.isSloEnabled() : entity.getSloEnabled() != 0)
                .sloMode(SingleLogoutService.normalizeMode(entity.getSloMode() == null
                        ? properties.getSloMode() : entity.getSloMode()))
                .source(source)
                .build();
    }

    private static int orDefault(Integer value, int fallback) {
        return value == null ? fallback : value;
    }

    // ==================== CRUD ====================

    public PageResult<SessionPolicyEntity> page(long tenantId, String keyword, String scopeType,
                                                long pageNum, long pageSize) {
        LambdaQueryWrapper<SessionPolicyEntity> wrapper = new LambdaQueryWrapper<SessionPolicyEntity>()
                .and(w -> w.eq(SessionPolicyEntity::getTenantId, tenantId)
                        .or().eq(SessionPolicyEntity::getTenantId, TenantContext.PLATFORM_TENANT_ID));
        if (scopeType != null && !scopeType.isBlank()) {
            wrapper.eq(SessionPolicyEntity::getScopeType, scopeType.trim().toUpperCase());
        }
        if (keyword != null && !keyword.isBlank()) {
            wrapper.like(SessionPolicyEntity::getName, "%" + keyword.trim() + "%");
        }
        Page<SessionPolicyEntity> page = policyMapper.selectPage(new Page<>(pageNum, pageSize),
                wrapper.orderByDesc(SessionPolicyEntity::getId));
        return PageResult.of(page.getRecords(), page.getTotal(), pageNum, pageSize);
    }

    /**
     * 本租户可见的全部策略，<b>含平台级</b>——与 {@link #page} 同一口径。
     *
     * <p>两个方法对同一批数据给出不同范围即为缺陷：{@code page} 让租户管理员在列表里看到平台级策略，
     * 本方法必须返回同一范围。</p>
     */
    public List<SessionPolicyEntity> list(long tenantId) {
        return policyMapper.selectVisible(tenantId);
    }

    public SessionPolicyEntity get(long tenantId, Long id) {
        return requireOwned(tenantId, id);
    }

    public SessionPolicyEntity create(long tenantId, SessionPolicyEntity form) {
        validate(form);
        form.setId(null);
        form.setTenantId(tenantId);
        Long exists = policyMapper.selectCount(new LambdaQueryWrapper<SessionPolicyEntity>()
                .eq(SessionPolicyEntity::getTenantId, tenantId)
                .eq(SessionPolicyEntity::getName, form.getName()));
        if (exists != null && exists > 0) {
            throw new BizException(ErrorCode.CONFLICT, "同名的会话策略已存在");
        }
        requireScopeExclusive(tenantId, form, null);
        // 本租户一条默认都没有时，把新建的第一条 TENANT 作用域策略自动置为默认。否则新租户
        // 配完策略后仍无生效策略，且该状态比「生效策略不明确」更难定位。
        // 判定必须用 countDefault 而不是 selectDefault：后者会漏掉「默认那条已停用」，
        // 于是新策略也被置成默认，与停用的那条冲突 uk_session_default，新建以 1062 错误结束。
        // isDefault 一律由这里覆写：请求体中的取值不参与判定，否则一次 POST 即可产生两条默认策略
        boolean becomesDefault = SessionPolicyEntity.SCOPE_TENANT.equals(form.getScopeType())
                && SessionPolicyEntity.STATUS_ACTIVE.equals(form.getStatus())
                && policyMapper.countDefault(tenantId) == 0;
        form.setIsDefault(becomesDefault ? 1 : 0);
        policyMapper.insert(form);
        eventPublisher.publish(IdentityEvent.of("session_policy.created", tenantId)
                .with("policyId", form.getId()).with("name", form.getName())
                .with("scopeType", form.getScopeType()).with("scopeId", form.getScopeId()));
        return form;
    }

    public SessionPolicyEntity update(long tenantId, Long id, SessionPolicyEntity form) {
        SessionPolicyEntity existing = requireOwned(tenantId, id);
        validate(form);
        form.setId(existing.getId());
        form.setTenantId(existing.getTenantId());
        form.setCreatedAt(null);
        requireScopeExclusive(existing.getTenantId(), form, existing.getId());
        // is_default 不是表单字段，必须沿用原值。全局配的是 update-strategy: not_null，
        // updateById 只写非 null 的列，不沿用原值会产生两个后果：
        // 请求体里带 isDefault=1 就能绕过 markDefault 造出第二条默认；
        // 不带（null）时该列被跳过，一旦该列标注 ALWAYS 就会清空默认位
        form.setIsDefault(existing.getIsDefault());
        policyMapper.updateById(form);
        eventPublisher.publish(IdentityEvent.of("session_policy.updated", tenantId)
                .with("policyId", existing.getId()).with("name", form.getName()));
        return policyMapper.selectById(existing.getId());
    }

    public void delete(long tenantId, Long id) {
        SessionPolicyEntity existing = requireOwned(tenantId, id);
        // 与 MfaPolicyService.delete 同一口径：删除默认策略会使整个租户静默回落到
        // 平台默认或 nexusiam.session.* 的配置默认值，后者可能宽松得多
        if (Integer.valueOf(1).equals(existing.getIsDefault())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "默认会话策略不允许删除，请先切换默认策略");
        }
        policyMapper.deleteById(existing.getId());
        eventPublisher.publish(IdentityEvent.of("session_policy.deleted", tenantId)
                .with("policyId", existing.getId()).with("name", existing.getName()));
    }

    /**
     * 把某条 TENANT 作用域策略设为它所属租户的默认策略：同一个事务里先清掉该租户已有的默认位，
     * 再置上这一条。
     *
     * <p>按<b>策略行自己的</b>租户重置，不是按调用方的上下文租户——平台管理员的会话绑定在其归属租户上，
     * 用调用方租户会清空归属租户的默认位，而平台级出现两条默认位并存（随后冲突 {@code uk_session_default}）。</p>
     *
     * <p>APP/ROLE 作用域不允许标默认：那两档按 {@code scopeId} 精确命中，
     * 「默认」对它们没有语义，标注后界面上会出现无法解释的状态。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public SessionPolicyEntity markDefault(long tenantId, Long id) {
        SessionPolicyEntity existing = requireOwned(tenantId, id);
        if (!SessionPolicyEntity.SCOPE_TENANT.equals(existing.getScopeType())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "只有 TENANT 作用域的策略能设为默认，这条是 " + existing.getScopeType()
                            + " 作用域，它按 scopeId 精确命中，不需要默认位");
        }
        if (!SessionPolicyEntity.STATUS_ACTIVE.equals(existing.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "策略「" + existing.getName() + "」当前是 " + existing.getStatus()
                            + "，停用状态下不能设为默认，请先启用它");
        }
        policyMapper.clearDefault(existing.getTenantId());
        if (policyMapper.markDefault(existing.getTenantId(), existing.getId()) == 0) {
            // requireOwned 刚读到过，这里为 0 只可能是并发删除
            throw new BizException(ErrorCode.NOT_FOUND, "会话策略不存在");
        }
        SessionPolicyEntity updated = policyMapper.selectById(existing.getId());
        eventPublisher.publish(IdentityEvent.of("session_policy.marked_default", existing.getTenantId())
                .with("policyId", existing.getId()).with("name", existing.getName()));
        return updated;
    }

    /**
     * APP/ROLE 作用域必须唯一：同一个 (租户, 作用域, 作用域对象) 只能有一条启用的策略，否则生效策略
     * 退化为 {@code ORDER BY id ASC LIMIT 1} 的结果。
     *
     * <p>库层的 {@code idx_session_scope} 是普通索引而非唯一索引：TENANT 档的 {@code scope_id} 为
     * NULL，MySQL 把含 NULL 的键视为互不相同，做成唯一索引会连带放开 TENANT 档，因此排他性在此处校验。
     *
     * <p>显式拒绝并指名冲突的那一条，不静默停用旧策略：静默停用会使管理员看到两条都写着「启用」，
     * 而其中一条已不再被执行。</p>
     */
    private void requireScopeExclusive(long tenantId, SessionPolicyEntity form, Long excludeId) {
        if (SessionPolicyEntity.SCOPE_TENANT.equals(form.getScopeType())
                || !SessionPolicyEntity.STATUS_ACTIVE.equals(form.getStatus())) {
            return;
        }
        SessionPolicyEntity conflict = policyMapper.findActiveScoped(
                tenantId, form.getScopeType(), form.getScopeId(), excludeId);
        if (conflict != null) {
            throw new BizException(ErrorCode.CONFLICT,
                    "作用域 " + form.getScopeType() + ":" + form.getScopeId() + " 上已经有一条启用的会话策略「"
                            + conflict.getName() + "」(id=" + conflict.getId() + ")。"
                            + "同一个作用域只能有一条启用策略，否则「谁生效」会退化成 id 最小的那条。"
                            + "请先停用或删掉它，或者直接改那一条。");
        }
    }

    public SessionPolicyEntity requireOwned(long tenantId, Long id) {
        SessionPolicyEntity entity = policyMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "会话策略不存在");
        }
        SecurityUtils.requireSameTenant(entity.getTenantId());
        // 平台级策略（tenant_id=0）由平台管理员维护。平台管理员的会话仍绑定在其归属租户上，
        // 所以不能只看 tenantId —— 必须与 requireSameTenant / IpReputationService 一致地豁免 platformAdmin，
        // 否则平台管理员在列表里可见这些策略但无法打开。
        if (entity.getTenantId() != null && entity.getTenantId() == TenantContext.PLATFORM_TENANT_ID
                && tenantId != TenantContext.PLATFORM_TENANT_ID && !SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "平台级会话策略只能由平台管理员查看与维护");
        }
        return entity;
    }

    private void validate(SessionPolicyEntity form) {
        if (form.getName() == null || form.getName().isBlank()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "策略名称不能为空");
        }
        // 状态词表必须在此处校验：解析与 APP/ROLE 命中都只认字面量 ACTIVE，
        // "active" 或拼错的值会使该策略静默失效，而界面上仍显示为启用。
        // requireScopeExclusive 读的也是归一之后的值，所以必须排在它前面
        if (form.getStatus() == null || form.getStatus().isBlank()) {
            form.setStatus(SessionPolicyEntity.STATUS_ACTIVE);
        } else {
            String status = form.getStatus().trim().toUpperCase();
            if (!SessionPolicyEntity.STATUS_ACTIVE.equals(status)
                    && !SessionPolicyEntity.STATUS_DISABLED.equals(status)) {
                throw new BizException(ErrorCode.VALIDATION_FAILED, "策略状态仅支持 ACTIVE/DISABLED");
            }
            form.setStatus(status);
        }
        String scopeType = form.getScopeType() == null
                ? SessionPolicyEntity.SCOPE_TENANT : form.getScopeType().trim().toUpperCase();
        if (!List.of(SessionPolicyEntity.SCOPE_TENANT, SessionPolicyEntity.SCOPE_APP,
                SessionPolicyEntity.SCOPE_ROLE).contains(scopeType)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "不支持的作用域类型: " + form.getScopeType());
        }
        form.setScopeType(scopeType);
        if (!SessionPolicyEntity.SCOPE_TENANT.equals(scopeType) && form.getScopeId() == null) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "APP/ROLE 级策略必须指定 scopeId");
        }
        if (SessionPolicyEntity.SCOPE_TENANT.equals(scopeType)) {
            form.setScopeId(null);
        }
        if (form.getIdleTimeoutMinutes() != null && form.getIdleTimeoutMinutes() <= 0) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "空闲超时必须大于 0 分钟");
        }
        if (form.getAbsoluteTimeoutMinutes() != null && form.getAbsoluteTimeoutMinutes() <= 0) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "绝对超时必须大于 0 分钟");
        }
        if (form.getIdleTimeoutMinutes() != null && form.getAbsoluteTimeoutMinutes() != null
                && form.getIdleTimeoutMinutes() > form.getAbsoluteTimeoutMinutes()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "空闲超时不能大于绝对超时");
        }
        if (form.getConcurrentStrategy() != null) {
            form.setConcurrentStrategy(ConcurrencyPolicy.normalize(form.getConcurrentStrategy()));
        }
        if (form.getSloMode() != null) {
            form.setSloMode(SingleLogoutService.normalizeMode(form.getSloMode()));
        }
        // 上限由数值范围决定：register 要把天数换算成分钟存进 absolute_expire_at，
        // 天数超过约 148 万时 days*1440 会 int 溢出成负数，会话立即过期
        if (form.getRememberMeDays() != null && (form.getRememberMeDays() < 0 || form.getRememberMeDays() > 3650)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "记住我天数必须在 0 到 3650 之间");
        }
    }
}

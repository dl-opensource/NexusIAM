package com.nexusiam.mfa.impl;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.mfa.impl.entity.MfaPolicyEntity;
import com.nexusiam.mfa.impl.factor.ImPushSenders;
import com.nexusiam.mfa.impl.factor.InternalPushSender;
import com.nexusiam.mfa.impl.mapper.MfaPolicyMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * MFA 策略 CRUD 与生效策略解析：显式指定 &gt; 应用绑定 &gt; 租户默认 &gt; 平台默认（tenant_id = 0）&gt; 内置兜底。
 *
 * <p>后两档的胜出者是<b>被显式标记 {@code is_default = 1}</b> 的那一条，不是「id 最小的启用行」。
 * 按 id 最小值解析时，生效结果取决于插入顺序：种子数据一次写入三条 {@code tenant_id = 0} 的 ACTIVE 策略，
 * 「自适应 MFA」恒定胜出，启用「强制 MFA」不产生效果，而界面上三条均显示「启用」，
 * 无法分辨哪一条生效。</p>
 *
 * <p>同一口径也消除应用级策略对平台登录的影响：绑定关系只记在 {@code nxi_app.mfa_policy_id}
 * 这个反向指针上，策略行自身无法表达已被某个应用绑定，扫描全部 ACTIVE 行时无法将其
 * 从「租户默认」档排除，一条绑定在应用 X 上且 id 最小的策略会成为控制台登录
 * （{@code appId = null}）的默认策略。只有被显式标为默认的策略才进入该档，
 * 而「标为默认」是管理员在界面上执行的显式动作。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class MfaPolicyService {

    public static final String MODE_ALWAYS = "ALWAYS";
    public static final String MODE_ADAPTIVE = "ADAPTIVE";
    public static final String MODE_NEVER = "NEVER";
    public static final String MODE_CONDITIONAL = "CONDITIONAL";
    private static final String STATUS_ACTIVE = "ACTIVE";
    private static final String STATUS_DISABLED = "DISABLED";
    /** enabled_factors 是非空列，调用方不给因子时用这一份兜底，与 builtinDefault 保持一致。 */
    public static final String DEFAULT_FACTORS = "PASSKEY,WEBAUTHN,TOTP,PUSH,EMAIL_OTP,SMS_OTP";

    private final MfaPolicyMapper policyMapper;
    private final AppMetaReader appMetaReader;
    private final AuditService auditService;

    public MfaPolicyEntity resolveEffective(long tenantId, Long appId, Long explicitPolicyId) {
        if (explicitPolicyId != null) {
            MfaPolicyEntity policy = applicable(findById(explicitPolicyId), "显式指定的");
            if (policy != null) {
                return policy;
            }
        }
        if (appId != null) {
            Long appPolicyId = appMetaReader.mfaPolicyIdOf(tenantId, appId);
            if (appPolicyId != null) {
                MfaPolicyEntity policy = applicable(findById(appPolicyId), "应用绑定的");
                if (policy != null) {
                    return policy;
                }
            }
        }
        MfaPolicyEntity tenantDefault = applicable(policyMapper.selectDefault(tenantId), "租户默认的");
        if (tenantDefault != null) {
            return tenantDefault;
        }
        if (tenantId != TenantContext.PLATFORM_TENANT_ID) {
            MfaPolicyEntity platformDefault =
                    applicable(policyMapper.selectDefault(TenantContext.PLATFORM_TENANT_ID), "平台默认的");
            if (platformDefault != null) {
                return platformDefault;
            }
        }
        return builtinDefault(tenantId);
    }

    /**
     * 停用的策略一律不执行，但必须记录一条 WARN，不能静默跳过。
     *
     * <p>跳过是正确行为：管理员已停用该策略，继续执行会使停用开关失去作用。
     * 静默是错误行为：绑定关系（应用的 {@code mfa_policy_id}、租户的 {@code is_default}）仍然存在，
     * 界面上仍显示该策略已绑定，而它已不生效。缺少 WARN 时，
     * 日志中没有任何记录可解释策略修改未产生效果。</p>
     */
    private MfaPolicyEntity applicable(MfaPolicyEntity policy, String tier) {
        if (policy == null) {
            return null;
        }
        if (!STATUS_ACTIVE.equals(policy.getStatus())) {
            log.warn("MFA {}策略 {}(id={}) 状态为 {}，本档不生效，继续向下解析",
                    tier, policy.getName(), policy.getId(), policy.getStatus());
            return null;
        }
        return policy;
    }

    /** 没有任何策略时的内置兜底：自适应 + TOTP/邮箱 OTP。 */
    private MfaPolicyEntity builtinDefault(long tenantId) {
        MfaPolicyEntity policy = new MfaPolicyEntity();
        policy.setId(0L);
        policy.setTenantId(tenantId);
        policy.setName("内置默认策略");
        policy.setMode(MODE_ADAPTIVE);
        policy.setEnabledFactors("PASSKEY,WEBAUTHN,TOTP,PUSH,EMAIL_OTP,SMS_OTP");
        policy.setPreferredFactor(MfaFactors.PASSKEY);
        policy.setRiskThreshold(60);
        policy.setRememberDeviceDays(30);
        policy.setAllowRecoveryCode(1);
        policy.setEnforceEnrollment(0);
        policy.setStatus(STATUS_ACTIVE);
        return policy;
    }

    public MfaPolicyEntity findById(Long id) {
        if (id == null || id <= 0) {
            return null;
        }
        MfaPolicyEntity policy = policyMapper.selectOne(new LambdaQueryWrapper<MfaPolicyEntity>()
                .eq(MfaPolicyEntity::getId, id)
                .last("LIMIT 1"));
        // 平台级策略（tenant_id = 0）对本租户同样生效，page() 也会把它一并列出，
        // 因此读取放行；否则租户管理员在列表中可见、打开详情却报跨租户禁止。修改仍由 requireOwned 拦截。
        if (policy != null && policy.getTenantId() != null
                && policy.getTenantId() != TenantContext.PLATFORM_TENANT_ID) {
            SecurityUtils.requireSameTenant(policy.getTenantId());
        }
        return policy;
    }

    public PageResult<MfaPolicyEntity> page(long tenantId, String keyword, String mode, long pageNum, long pageSize) {
        LambdaQueryWrapper<MfaPolicyEntity> wrapper = new LambdaQueryWrapper<MfaPolicyEntity>()
                .and(w -> w.eq(MfaPolicyEntity::getTenantId, tenantId)
                        .or().eq(MfaPolicyEntity::getTenantId, TenantContext.PLATFORM_TENANT_ID));
        if (mode != null && !mode.isBlank()) {
            wrapper.eq(MfaPolicyEntity::getMode, mode.trim().toUpperCase());
        }
        if (keyword != null && !keyword.isBlank()) {
            String like = "%" + keyword.trim() + "%";
            wrapper.and(w -> w.like(MfaPolicyEntity::getName, like).or().like(MfaPolicyEntity::getDescription, like));
        }
        com.baomidou.mybatisplus.extension.plugins.pagination.Page<MfaPolicyEntity> page =
                policyMapper.selectPage(new com.baomidou.mybatisplus.extension.plugins.pagination.Page<>(pageNum, pageSize),
                        wrapper.orderByDesc(MfaPolicyEntity::getId));
        return PageResult.of(page.getRecords(), page.getTotal(), pageNum, pageSize);
    }

    /**
     * 本租户可见的全部策略，<b>含平台级</b>——与 {@link #page} 同一口径。
     *
     * <p>本方法支撑 {@code GET /api/v1/mfa-policies/all}，即「给应用绑定 MFA 策略」的下拉。
     * 排除 {@code tenant_id = 0} 时，种子下发的三条平台策略在该下拉中不可选，
     * 管理员无法为应用绑定平台默认策略。两个方法对同一批数据必须给出相同范围。</p>
     */
    public List<MfaPolicyEntity> list(long tenantId) {
        return policyMapper.selectVisible(tenantId);
    }

    public MfaPolicyEntity create(long tenantId, MfaPolicyEntity form) {
        validate(form);
        form.setId(null);
        form.setTenantId(tenantId);
        if (form.getStatus() == null || form.getStatus().isBlank()) {
            form.setStatus(STATUS_ACTIVE);
        }
        if (form.getEnabledFactors() == null || form.getEnabledFactors().isBlank()) {
            form.setEnabledFactors(DEFAULT_FACTORS);
        }
        Long exists = policyMapper.selectCount(new LambdaQueryWrapper<MfaPolicyEntity>()
                .eq(MfaPolicyEntity::getTenantId, tenantId)
                .eq(MfaPolicyEntity::getName, form.getName()));
        if (exists != null && exists > 0) {
            throw new BizException(ErrorCode.CONFLICT, "同名的 MFA 策略已存在");
        }
        // 本租户一条默认都没有时，把新建的第一条自动置为默认。否则新租户配完策略后仍无生效策略，
        // 且该状态比「生效策略不明确」更难定位。
        // 判定必须用 countDefault 而不是 selectDefault：后者过滤 status，会漏掉「默认那条已停用」，
        // 于是新策略也被置成默认，与停用的那条冲突 uk_mfa_default，新建以 1062 错误结束。
        boolean becomesDefault = STATUS_ACTIVE.equals(form.getStatus()) && policyMapper.countDefault(tenantId) == 0;
        form.setIsDefault(becomesDefault ? 1 : 0);
        policyMapper.insert(form);
        audit(tenantId, "MFA_POLICY_CREATE", form, null, snapshot(form));
        return form;
    }

    public MfaPolicyEntity update(long tenantId, Long id, MfaPolicyEntity form) {
        MfaPolicyEntity existing = requireOwned(tenantId, id);
        validate(form);
        // PUT 是全量替换。updateById 在全局 update-strategy=not_null 下会跳过 null 字段，
        // 那样「清空描述」与「从 CONDITIONAL 改回 ADAPTIVE 后作废 conditions」都不会生效，
        // 库里的旧值会静默留存，等下次又改回 CONDITIONAL 时被重新套用。
        policyMapper.update(null, new LambdaUpdateWrapper<MfaPolicyEntity>()
                .eq(MfaPolicyEntity::getId, existing.getId())
                .set(MfaPolicyEntity::getName, form.getName())
                .set(MfaPolicyEntity::getDescription, form.getDescription())
                .set(MfaPolicyEntity::getMode, form.getMode())
                .set(MfaPolicyEntity::getEnabledFactors,
                        form.getEnabledFactors() == null || form.getEnabledFactors().isBlank()
                                ? existing.getEnabledFactors() : form.getEnabledFactors())
                .set(MfaPolicyEntity::getPreferredFactor, form.getPreferredFactor())
                .set(MfaPolicyEntity::getRiskThreshold, form.getRiskThreshold())
                .set(MfaPolicyEntity::getRememberDeviceDays, form.getRememberDeviceDays())
                .set(MfaPolicyEntity::getConditions, form.getConditions())
                .set(MfaPolicyEntity::getAllowRecoveryCode, form.getAllowRecoveryCode())
                .set(MfaPolicyEntity::getEnforceEnrollment, form.getEnforceEnrollment())
                .set(MfaPolicyEntity::getStatus, form.getStatus() == null || form.getStatus().isBlank()
                        ? existing.getStatus() : form.getStatus()));
        MfaPolicyEntity updated = policyMapper.selectById(existing.getId());
        audit(tenantId, "MFA_POLICY_UPDATE", updated, snapshot(existing), snapshot(updated));
        return updated;
    }

    public void delete(long tenantId, Long id) {
        MfaPolicyEntity existing = requireOwned(tenantId, id);
        // 与 PasswordPolicyService.delete 同一口径：删除默认策略会使整个租户静默回落到
        // 平台默认或内置兜底，而内置兜底是 ADAPTIVE，可能弱于管理员刚删除的那条
        if (Integer.valueOf(1).equals(existing.getIsDefault())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "默认 MFA 策略不允许删除，请先切换默认策略");
        }
        policyMapper.deleteById(existing.getId());
        audit(tenantId, "MFA_POLICY_DELETE", existing, snapshot(existing), null);
    }

    /**
     * 把某条策略设为它所属租户的默认策略：同一个事务里先清掉该租户已有的默认位，再置上这一条。
     *
     * <p>按<b>策略行自己的</b>租户重置，不是按调用方的上下文租户——平台管理员的会话绑定在其归属租户上，
     * 用调用方租户会清空归属租户的默认位，而平台级出现两条默认位并存（随后冲突 {@code uk_mfa_default}）。
     * 与 {@code PasswordPolicyService.markDefault} 同一理由。</p>
     *
     * <p>停用的策略不允许设为默认：那会使租户处于「存在默认标记但无生效策略」的状态，
     * 解析一路落到内置兜底，而界面上仍显示一条「默认」。此处显式拒绝。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public MfaPolicyEntity markDefault(long tenantId, Long id) {
        MfaPolicyEntity existing = requireOwned(tenantId, id);
        if (!STATUS_ACTIVE.equals(existing.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "策略「" + existing.getName() + "」当前是 " + existing.getStatus() + "，停用状态下不能设为默认，请先启用它");
        }
        policyMapper.clearDefault(existing.getTenantId());
        if (policyMapper.markDefault(existing.getTenantId(), existing.getId()) == 0) {
            // requireOwned 刚读到过，这里为 0 只可能是并发删除
            throw new BizException(ErrorCode.NOT_FOUND, "MFA 策略不存在");
        }
        MfaPolicyEntity updated = policyMapper.selectById(existing.getId());
        audit(tenantId, "MFA_POLICY_MARK_DEFAULT", updated, snapshot(existing), snapshot(updated));
        return updated;
    }

    public MfaPolicyEntity requireOwned(long tenantId, Long id) {
        MfaPolicyEntity entity = policyMapper.selectOne(new LambdaQueryWrapper<MfaPolicyEntity>()
                .eq(MfaPolicyEntity::getId, id)
                .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "MFA 策略不存在");
        }
        SecurityUtils.requireSameTenant(entity.getTenantId());
        // 平台管理员的会话仍绑定在其归属租户上，只比对 tenantId 会使「平台级策略只能由平台管理员修改」
        // 变成「无人可修改」，与 Controller 上声明的语义相反。此处与 requireSameTenant 一致地豁免 platformAdmin。
        if (entity.getTenantId() != null && entity.getTenantId() == TenantContext.PLATFORM_TENANT_ID
                && tenantId != TenantContext.PLATFORM_TENANT_ID && !SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "平台级策略只能由平台管理员修改");
        }
        return entity;
    }

    private void validate(MfaPolicyEntity form) {
        if (form.getName() == null || form.getName().isBlank()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "策略名称不能为空");
        }
        // 状态词表必须在此处校验：resolveEffective 只认字面量 ACTIVE，
        // "active" 或拼错的值会被静默判为不生效，而界面上仍显示为启用
        if (form.getStatus() != null && !form.getStatus().isBlank()) {
            String status = form.getStatus().trim().toUpperCase();
            if (!STATUS_ACTIVE.equals(status) && !STATUS_DISABLED.equals(status)) {
                throw new BizException(ErrorCode.VALIDATION_FAILED, "策略状态仅支持 ACTIVE/DISABLED");
            }
            form.setStatus(status);
        }
        String mode = form.getMode() == null ? MODE_ADAPTIVE : form.getMode().toUpperCase();
        if (!List.of(MODE_ALWAYS, MODE_ADAPTIVE, MODE_NEVER, MODE_CONDITIONAL).contains(mode)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "不支持的策略模式: " + form.getMode());
        }
        form.setMode(mode);
        if (MODE_CONDITIONAL.equals(mode) && (form.getConditions() == null || form.getConditions().isBlank())) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "CONDITIONAL 模式必须提供 conditions");
        }
        if (form.getEnabledFactors() != null && !form.getEnabledFactors().isBlank()) {
            for (String factor : form.getEnabledFactors().split(",")) {
                String normalized = MfaFactors.normalize(factor.trim());
                if (normalized.isEmpty()) {
                    continue;
                }
                if (!List.of(MfaFactors.TOTP, MfaFactors.WEBAUTHN, MfaFactors.PASSKEY, MfaFactors.EMAIL_OTP,
                        MfaFactors.SMS_OTP, MfaFactors.PUSH, MfaFactors.RECOVERY_CODE, MfaFactors.MAGIC_LINK)
                        .contains(normalized)) {
                    throw new BizException(ErrorCode.VALIDATION_FAILED, "不支持的认证因子: " + factor);
                }
            }
        }
        if (form.getConditions() != null && !form.getConditions().isBlank()
                && JsonUtils.toMap(form.getConditions()).isEmpty()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "conditions 不是合法的 JSON 对象");
        }
    }

    public static List<String> factorList(String enabledFactors) {
        if (enabledFactors == null || enabledFactors.isBlank()) {
            return new ArrayList<>();
        }
        return Arrays.stream(enabledFactors.split(","))
                .map(String::trim)
                .filter(value -> !value.isEmpty())
                .map(MfaFactors::normalize)
                .distinct()
                .toList();
    }

    /** 策略可选的因子，顺序即推荐优先级；控制台的下拉由它渲染，不在前端硬编码。 */
    public static List<String> supportedFactors() {
        return List.of(MfaFactors.PASSKEY, MfaFactors.WEBAUTHN, MfaFactors.TOTP, MfaFactors.PUSH,
                MfaFactors.EMAIL_OTP, MfaFactors.SMS_OTP, MfaFactors.MAGIC_LINK, MfaFactors.RECOVERY_CODE);
    }

    /**
     * PUSH 因子可选的下发通道；控制台与门户的下拉由它渲染，不在前端硬编码第二份清单。
     *
     * <p>清单直接拼自各发送器声明的 provider（{@link InternalPushSender#PROVIDER} 与
     * {@link ImPushSenders#DECLARED_PROVIDERS}），不另行维护，避免下拉中出现后端不识别的值、
     * 或后端可下发的通道在前端不可选。
     *
     * <p><b>不含 FCM 与 APNS</b>：两者不是补一个 HTTP 端点即可接通的通道——FCM 需要 google-services
     * 依赖与 OAuth2 服务账号，APNS 需要 HTTP/2 长连接加 P8 密钥，且收消息方是手机原生 App，
     * 必须由 App 集成厂商 SDK 取得 device token 再回传。本部署不含这些 SDK（离线内网、不新增依赖），
     * 也没有任何一端能产出 device token，选中后只会落到通配兜底并报错，因此不列为可选项。
     *
     * <p>已落库的 {@code nxi_push_device} 行一律不修改：那是用户数据兼审计线索。历史行若仍标着
     * FCM/APNS，解析时落到通配兜底并如实报错，不会被判为下发成功。</p>
     */
    public static List<String> supportedPushProviders() {
        List<String> providers = new ArrayList<>(ImPushSenders.DECLARED_PROVIDERS.size() + 1);
        providers.add(InternalPushSender.PROVIDER);
        providers.addAll(ImPushSenders.DECLARED_PROVIDERS);
        return List.copyOf(providers);
    }

    public static List<String> supportedModes() {
        return List.of(MODE_ALWAYS, MODE_ADAPTIVE, MODE_CONDITIONAL, MODE_NEVER);
    }

    /** MFA 策略直接决定认证强度，改动一律按 WARN 留痕。 */
    private void audit(long tenantId, String eventType, MfaPolicyEntity policy,
                       Map<String, Object> before, Map<String, Object> after) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("policyId", policy == null ? null : policy.getId());
        detail.put("name", policy == null ? null : policy.getName());
        detail.put("mode", policy == null ? null : policy.getMode());
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.CONFIG)
                .eventType(eventType)
                .result(AuditResult.SUCCESS)
                .severity(AuditSeverity.WARN)
                .targetType("MFA_POLICY")
                .targetId(policy == null ? null : String.valueOf(policy.getId()))
                .targetName(policy == null ? null : policy.getName())
                .resource("mfa-policy:" + (policy == null ? "-" : policy.getId()))
                .detail(detail)
                .beforeValue(before)
                .afterValue(after)
                .build());
    }

    /** 快照只取策略要素，不含 tenantId / deleted 这类与决策无关的列。 */
    private static Map<String, Object> snapshot(MfaPolicyEntity policy) {
        if (policy == null) {
            return null;
        }
        Map<String, Object> snapshot = new LinkedHashMap<>();
        snapshot.put("name", policy.getName());
        snapshot.put("mode", policy.getMode());
        snapshot.put("factors", factorList(policy.getEnabledFactors()));
        snapshot.put("preferredFactor", policy.getPreferredFactor());
        snapshot.put("riskThreshold", policy.getRiskThreshold());
        snapshot.put("rememberDeviceDays", policy.getRememberDeviceDays());
        snapshot.put("conditions", policy.getConditions());
        snapshot.put("allowRecoveryCode", policy.getAllowRecoveryCode());
        snapshot.put("enforceEnrollment", policy.getEnforceEnrollment());
        snapshot.put("isDefault", policy.getIsDefault());
        snapshot.put("status", policy.getStatus());
        return snapshot;
    }
}

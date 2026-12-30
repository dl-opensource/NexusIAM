package com.nexusiam.ueba.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.identity.support.UserStatusFlow;
import com.nexusiam.risk.impl.IpReputationService;
import com.nexusiam.risk.impl.entity.IpReputationEntity;
import com.nexusiam.risk.impl.mapper.IpReputationMapper;
import com.nexusiam.session.spi.SessionPort;
import com.nexusiam.ueba.entity.AlertEntity;
import com.nexusiam.ueba.entity.AlertRuleEntity;
import com.nexusiam.ueba.support.UebaConstants;
import com.nexusiam.ueba.support.UebaProperties;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;

/**
 * 告警自动处置。
 *
 * <p>自动处置是整个 UEBA 模块里唯一会<b>主动改变别人状态</b>的地方，因此两条原则不可让步：</p>
 * <ol>
 *   <li><b>处置失败绝不能让告警丢失。</b>所有异常都在本类内部收口，返回一个说明性的
 *       {@code auto_action_taken} 值（形如 {@code TERMINATE_SESSION:FAILED(...)}）落库，
 *       让管理员在告警详情里直接看到「想做什么、为什么没做成」。</li>
 *   <li><b>不做无法撤销或影响面无法估量的动作。</b>例如绝不封禁内网/私有地址段——
 *       那通常是企业共享的 NAT 出口，一封就是全公司下线；封禁也一律带过期时间。</li>
 * </ol>
 *
 * <p>{@code REQUIRE_MFA} 的落地方式是终止该用户的全部会话。原因是：MFA 要求只能在认证发生的
 * 那一刻施加，而告警产生时用户已经登录成功了；本模块无法回头修改那次登录的结论。
 * 终止会话迫使其重新认证，而重新认证时自适应 MFA 会读到已被本次告警抬高的风险分，
 * 于是自然地被要求二次认证——这是在不侵入登录流程的前提下唯一能真正生效的做法。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AlertAutoActionService {

    /** 写入 {@code nxi_ip_reputation.created_by} 的操作者标识。 */
    public static final String OPERATOR = "ueba-auto-action";

    private final ObjectProvider<SessionPort> sessionPortProvider;
    private final ObjectProvider<UserService> userServiceProvider;
    private final IpReputationMapper ipReputationMapper;
    private final IpReputationService ipReputationService;
    private final UebaProperties properties;

    /**
     * 执行规则配置的自动处置。
     *
     * @param alert 已落库的告警
     * @param rule  命中的规则，可为 null
     * @param ip    本次观测的来源 IP，{@code BLOCK_IP} 需要；可为 null
     * @return 实际执行结果，写入 {@code nxi_alert.auto_action_taken}；未配置动作时返回 null
     */
    public String apply(AlertEntity alert, AlertRuleEntity rule, String ip) {
        String action = rule == null ? null : rule.getAutoAction();
        if (action == null || action.isBlank() || UebaConstants.ACTION_NONE.equalsIgnoreCase(action.trim())) {
            return null;
        }
        String normalized = action.trim().toUpperCase();
        try {
            return switch (normalized) {
                // 两种处置都记 REASON_ALERT：logout_reason 是一份闭集词表，不是外键，
                // 具体是哪种处置、由哪一条告警触发，权威记录在 nxi_alert.auto_action_taken 上。
                // 原来这里传 "ALERT:<告警号>" / "ALERT_MFA:<告警号>"，两个都不在词表里，
                // 被 normalizeReason 静默回落成 USER——「UEBA 自动终止了失陷账号的会话」
                // 在会话审计里显示成「用户自己点了退出」，而且告警号也跟着一起丢了。
                case UebaConstants.ACTION_TERMINATE_SESSION -> terminateSessions(alert, SessionPort.REASON_ALERT);
                case UebaConstants.ACTION_REQUIRE_MFA -> terminateSessions(alert, SessionPort.REASON_ALERT);
                case UebaConstants.ACTION_DISABLE_USER -> disableUser(alert);
                case UebaConstants.ACTION_BLOCK_IP -> blockIp(alert, ip);
                default -> normalized + ":UNSUPPORTED(未知处置动作，已跳过)";
            };
        } catch (Exception e) {
            String reason = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            log.warn("告警 {} 的自动处置 {} 执行失败：{}", alert.getAlertNo(), normalized, reason);
            return normalized + ":FAILED(" + truncate(reason, 200) + ")";
        }
    }

    /** 终止该主体的全部在线会话。 */
    private String terminateSessions(AlertEntity alert, String reason) {
        if (!UebaConstants.SUBJECT_USER.equals(alert.getSubjectType()) || alert.getSubjectId() == null) {
            return "TERMINATE_SESSION:SKIPPED(主体不是用户账号，无会话可终止)";
        }
        SessionPort sessionPort = sessionPortProvider.getIfAvailable();
        if (sessionPort == null) {
            return "TERMINATE_SESSION:SKIPPED(会话模块未装配)";
        }
        sessionPort.revokeAllOfUser(alert.getTenantId(), alert.getSubjectId(), reason, null);
        // 会话行只能记「因告警被终止」：logout_reason 是闭集词表，无法承载告警号。
        // 正向链（告警 → 做了什么）在 nxi_alert.auto_action_taken 上，反向链（会话 → 哪条告警）
        // 就靠这一行日志，运维按用户与时间点回查。
        log.info("告警 {} 自动终止用户 {} 的全部会话（租户 {}）",
                alert.getAlertNo(), alert.getSubjectId(), alert.getTenantId());
        return UebaConstants.ACTION_TERMINATE_SESSION;
    }

    /** 停用账号。状态流转不合法时（例如账号已经是 SUSPENDED）由 UserService 抛出，这里转成说明文本。 */
    private String disableUser(AlertEntity alert) {
        if (!UebaConstants.SUBJECT_USER.equals(alert.getSubjectType()) || alert.getSubjectId() == null) {
            return "DISABLE_USER:SKIPPED(主体不是用户账号)";
        }
        UserService userService = userServiceProvider.getIfAvailable();
        if (userService == null) {
            return "DISABLE_USER:SKIPPED(用户模块未装配)";
        }
        userService.changeStatus(alert.getTenantId(), alert.getSubjectId(), UserStatusFlow.SUSPENDED,
                "UEBA 告警 " + alert.getAlertNo() + " 自动停用：" + alert.getTitle(), OPERATOR);
        return UebaConstants.ACTION_DISABLE_USER;
    }

    /**
     * 把来源 IP 加入 DENY 名单。
     *
     * <p>刻意不调用 {@link IpReputationService#create}：它内部会走
     * {@code SecurityUtils.requireSameTenant}，而自动处置通常发生在定时任务或异步事件线程里，
     * 那些线程没有安全上下文，租户会被解析成平台租户从而抛 {@code TENANT_FORBIDDEN}。
     * 这里直接按显式租户写库，并在写完后调用 {@code invalidateCache()} 让登录链路立刻看到新名单——
     * 少了这一步，封禁要等缓存过期才生效，对暴力破解来说太慢。</p>
     */
    private String blockIp(AlertEntity alert, String ip) {
        if (ip == null || ip.isBlank()) {
            return "BLOCK_IP:SKIPPED(本次观测没有可用的来源 IP)";
        }
        String target = ip.trim();
        if (!IpUtils.isValidIp(target)) {
            return "BLOCK_IP:SKIPPED(IP 格式非法：" + truncate(target, 64) + ")";
        }
        // 私有地址段一律不封：那通常是一整个办公网的 NAT 出口，封了等于全员下线
        if (IpUtils.isPrivate(target)) {
            return "BLOCK_IP:SKIPPED(来源为内网地址 " + target + "，封禁会影响整个内网出口，需人工确认)";
        }
        Long exists = ipReputationMapper.selectCount(new LambdaQueryWrapper<IpReputationEntity>()
                .eq(IpReputationEntity::getTenantId, alert.getTenantId())
                .eq(IpReputationEntity::getIpOrCidr, target)
                .eq(IpReputationEntity::getListType, IpReputationEntity.LIST_DENY));
        if (exists != null && exists > 0) {
            return "BLOCK_IP:ALREADY_BLOCKED(" + target + ")";
        }
        LocalDateTime now = LocalDateTime.now();
        IpReputationEntity entry = new IpReputationEntity();
        entry.setTenantId(alert.getTenantId());
        entry.setIpOrCidr(target);
        entry.setListType(IpReputationEntity.LIST_DENY);
        entry.setSource("AUTO");
        entry.setReason("UEBA 告警 " + alert.getAlertNo() + " 自动封禁：" + alert.getTitle());
        // risk_delta 给满，确保即使名单被人工提前解除，历史评分痕迹仍然一致
        entry.setRiskDelta(100);
        entry.setEffectiveAt(now);
        entry.setExpireAt(now.plusHours(Math.max(1, properties.getBlockIpHours())));
        entry.setHitCount(0L);
        entry.setCreatedBy(OPERATOR);
        ipReputationMapper.insert(entry);
        ipReputationService.invalidateCache();
        log.warn("UEBA 自动封禁 IP {} 至 {}（告警 {}）", target, entry.getExpireAt(), alert.getAlertNo());
        return UebaConstants.ACTION_BLOCK_IP + "(至 " + entry.getExpireAt() + ")";
    }

    private String truncate(String value, int max) {
        if (value == null || value.length() <= max) {
            return value;
        }
        return value.substring(0, max);
    }
}

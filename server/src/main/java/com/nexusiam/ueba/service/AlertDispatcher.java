package com.nexusiam.ueba.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.entity.SubjectRoleEntity;
import com.nexusiam.authz.mapper.RoleMapper;
import com.nexusiam.authz.mapper.SubjectRoleMapper;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.notify.impl.InboxService;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.template.TemplateSeedData;
import com.nexusiam.ueba.entity.AlertEntity;
import com.nexusiam.ueba.entity.AlertRuleEntity;
import com.nexusiam.ueba.support.Thresholds;
import com.nexusiam.ueba.support.UebaConstants;
import com.nexusiam.ueba.support.UebaProperties;
import com.nexusiam.ueba.vo.AlertRuleVO;
import com.nexusiam.ueba.vo.DetectionTypeVO;
import com.nexusiam.webhook.WebhookDispatcher;
import com.nexusiam.webhook.entity.WebhookEntity;
import com.nexusiam.webhook.mapper.WebhookMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 告警分发。
 *
 * <p>各渠道的落地方式并不相同，这里按既有能力分工，不声明未实现的能力：</p>
 * <ul>
 *   <li>{@code INBOX} 直接写 {@code nxi_inbox_message}，不经过消息模板：
 *       站内信是告警的兜底渠道，模板未配置时它也必须能送达，否则一条告警可能无人可见。</li>
 *   <li>{@code EMAIL} / {@code SMS} 走 {@link NotificationPort}，由通知模块负责模板渲染、
 *       服务商选择与发送日志。模板缺失时降级为「该渠道失败」，不影响告警本身落库。</li>
 *   <li>{@code WEBHOOK} 以及钉钉/飞书/企微走事件总线：发布
 *       {@link IdentityEvents#ALERT_RAISED}，由 {@code WebhookEventListener} 异步分发给订阅方。
 *       这是本仓库既有的出站路径，直接调用 {@code WebhookDispatcher} 会绕过订阅方的过滤表达式与重试机制。
 *       钉钉/飞书/企微在本系统里是三个指向各自机器人地址的 Webhook 订阅，
 *       因此它们复用同一条路径，而不是各自实现一套并未提供的 SDK 集成。</li>
 * </ul>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AlertDispatcher {

    /** 走 Webhook 家族路径的渠道：这四个在本系统里都是「一个订阅地址」的形态。 */
    private static final Set<String> WEBHOOK_FAMILY = Set.of(
            UebaConstants.CHANNEL_WEBHOOK, UebaConstants.CHANNEL_DINGTALK,
            UebaConstants.CHANNEL_FEISHU, UebaConstants.CHANNEL_WECOM);

    /**
     * 「确实发生了一次登录」的检测类型，只有这四类适合按 ANOMALY_LOGIN 模板提醒账号本人。
     *
     * <p>暴力破解刻意不在其中：它的证据是一串**失败**尝试，而模板正文写的是
     * 「您的账号于 X 在 Y 登录」，对根本没登进去的事件这么说是假消息。
     * 权限提升、批量导出、Agent 异常等同样排除：那些是运营侧的调查线索，
     * 提前告诉本人等于把调查动作泄露给可能的内鬼。</p>
     */
    private static final Set<String> LOGIN_ANOMALY_TYPES = Set.of(
            UebaConstants.DT_NEW_GEO, UebaConstants.DT_NEW_DEVICE,
            UebaConstants.DT_ANOMALY_HOUR, UebaConstants.DT_IMPOSSIBLE_TRAVEL);

    /** 面向本人的异常登录提醒场景，对应 builtin.{email,sms,inbox}.anomaly-login 那套模板。 */
    private static final String SCENE_ANOMALY_LOGIN = "ANOMALY_LOGIN";

    /**
     * 本人提醒里给的链接：个人中心的「安全设置」页签。
     *
     * <p>不能用 {@link UebaConstants#ALERT_LINK_PREFIX}：读取告警详情需要 {@code alert:read}，
     * 而收到该邮件的普通用户通常不持有该权限点，访问后返回 403。模板按钮文案是「检查账号安全」，
     * 因此链接须指向可修改密码、可查看自身会话与设备的页面。</p>
     */
    private static final String PROFILE_SECURITY_PATH = "/profile?tab=security";

    private static final DateTimeFormatter READABLE_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    private final InboxService inboxService;
    private final NotificationPort notificationPort;
    private final IdentityEventPublisher eventPublisher;
    private final WebhookMapper webhookMapper;
    private final WebhookDispatcher webhookDispatcher;
    private final RoleMapper roleMapper;
    private final SubjectRoleMapper subjectRoleMapper;
    private final UebaProperties properties;

    /**
     * 分发一条告警，返回分发结论。
     *
     * <p>任何渠道的失败都不会向外抛异常：告警已经落库，通知失败应该是
     * {@code notify_status = FAILED} 这个可查询的状态，而不是让整条告警回滚。
     * 检测流程里一次通知故障导致告警丢失，是本模块最不可接受的失败模式。</p>
     */
    public DispatchOutcome dispatch(AlertEntity alert, AlertRuleEntity rule) {
        List<String> channels = AlertRuleVO.split(rule == null ? null : rule.getChannels());
        if (channels.isEmpty()) {
            channels = List.of(UebaConstants.CHANNEL_INBOX);
        }
        List<Long> recipients = resolveRecipients(alert.getTenantId(), rule);
        List<String> succeeded = new ArrayList<>();
        List<String> failed = new ArrayList<>();
        Map<String, String> failures = new LinkedHashMap<>();

        for (String channel : channels) {
            try {
                switch (channel) {
                    case UebaConstants.CHANNEL_INBOX -> {
                        if (recipients.isEmpty()) {
                            failed.add(channel);
                            failures.put(channel, "没有可接收站内信的用户");
                        } else {
                            writeInbox(alert, recipients);
                            succeeded.add(channel);
                        }
                    }
                    case UebaConstants.CHANNEL_EMAIL, UebaConstants.CHANNEL_SMS -> {
                        String error = sendViaTemplate(alert, channel, recipients);
                        if (error == null) {
                            succeeded.add(channel);
                        } else {
                            failed.add(channel);
                            failures.put(channel, error);
                        }
                    }
                    default -> {
                        if (!WEBHOOK_FAMILY.contains(channel)) {
                            failed.add(channel);
                            failures.put(channel, "不支持的通知渠道：" + channel);
                            continue;
                        }
                        // alert.raised 已由 AlertService 在告警落库后统一发布过一次，
                        // WebhookEventListener 会把它分发给所有订阅方；这里只补规则指定的定向投递
                        String error = deliverToTargetedWebhook(alert, rule);
                        if (error == null) {
                            succeeded.add(channel);
                        } else {
                            failed.add(channel);
                            failures.put(channel, error);
                        }
                    }
                }
            } catch (Exception e) {
                failed.add(channel);
                failures.put(channel, e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
                log.warn("告警 {} 的 {} 渠道分发失败：{}", alert.getAlertNo(), channel, e.getMessage());
            }
        }
        // 本人提醒是运营渠道之外的额外副作用，刻意不计入 DispatchOutcome：
        // 那个结论落进 nxi_alert.notify_status，描述的是规则配置的渠道有没有送到，
        // 一封没发出去的 courtesy 提醒不该让整条告警显示成 PARTIAL/FAILED
        notifySubjectOfLoginAnomaly(alert, recipients);
        return new DispatchOutcome(distinct(succeeded), distinct(failed), failures, recipients.size());
    }

    /** 分发结论。 */
    public record DispatchOutcome(List<String> succeededChannels, List<String> failedChannels,
                                  Map<String, String> failureReasons, int recipientCount) {

        /** 汇总成 {@code nxi_alert.notify_status} 的取值。 */
        public String status() {
            if (succeededChannels.isEmpty() && failedChannels.isEmpty()) {
                return UebaConstants.NOTIFY_SKIPPED;
            }
            if (failedChannels.isEmpty()) {
                return UebaConstants.NOTIFY_SENT;
            }
            if (succeededChannels.isEmpty()) {
                return UebaConstants.NOTIFY_FAILED;
            }
            return UebaConstants.NOTIFY_PARTIAL;
        }
    }

    // ============================== 渠道实现 ==============================

    private void writeInbox(AlertEntity alert, List<Long> recipients) {
        String content = buildContent(alert);
        for (Long userId : recipients) {
            inboxService.write(alert.getTenantId(), userId, UebaConstants.INBOX_CATEGORY_SECURITY,
                    truncate(alert.getTitle(), UebaConstants.LEN_TITLE), content,
                    inboxLevel(alert.getSeverity()),
                    UebaConstants.ALERT_LINK_PREFIX + alert.getId(),
                    UebaConstants.BIZ_TYPE_ALERT, alert.getAlertNo(), null);
        }
    }

    /**
     * 通过消息模板发送邮件/短信。
     *
     * @return null 表示成功，否则返回失败原因
     */
    private String sendViaTemplate(AlertEntity alert, String channel, List<Long> recipients) {
        if (recipients.isEmpty()) {
            return "规则未配置收件人，且默认告警接收角色下没有用户";
        }
        boolean anySuccess = false;
        String lastError = null;
        for (Long userId : recipients) {
            try {
                NotificationPort.SendResult result = notificationPort.send(
                        NotificationPort.SendRequest.builder()
                                .tenantId(alert.getTenantId())
                                .channel(channel)
                                // 按渠道取内置告警模板：原来一律传 UebaConstants.TEMPLATE_SECURITY_ALERT
                                // （"SECURITY_ALERT"），模板表里没有这个编码，邮件与短信恒失败
                                .templateCode(TemplateSeedData.builtinCode(channel, UebaConstants.BIZ_TYPE_ALERT))
                                // scene=ALERT 会被 MessageDeliverer 归类为 SECURITY/WARN，与站内信保持一致
                                .scene(UebaConstants.BIZ_TYPE_ALERT)
                                .recipientUserId(userId)
                                .variables(templateVariables(alert))
                                .relatedEventId(alert.getAlertNo())
                                .bizType(UebaConstants.BIZ_TYPE_ALERT)
                                .bizId(alert.getAlertNo())
                                // 站内信由 INBOX 渠道单独负责，这里再记一次会产生重复消息
                                .recordInbox(false)
                                .build());
                if (result != null && result.isSuccess()) {
                    anySuccess = true;
                } else {
                    lastError = result == null ? "无发送结果"
                            : (result.getErrorMessage() == null ? result.getErrorCode() : result.getErrorMessage());
                }
            } catch (Exception e) {
                lastError = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
                log.warn("告警 {} 的 {} 通知发送失败 userId={}：{}", alert.getAlertNo(), channel, userId, lastError);
            }
        }
        if (anySuccess) {
            return null;
        }
        return lastError == null ? "无可用收件人" : lastError;
    }

    /**
     * 登录类异常额外提醒账号本人。
     *
     * <p>与运营渠道分开走，理由有三：</p>
     * <ul>
     *   <li><b>收件人不同</b>：{@link #resolveRecipients} 拿到的是规则配置的安全管理员，
     *       而账号真被盗时，能立刻改密码、踢会话的只有本人。</li>
     *   <li><b>文案不同</b>：ALERT 模板说的是「某主体触发了某检测」，写给运营看；
     *       ANOMALY_LOGIN 模板说的是「您的账号出现一次异常登录，如非本人操作请立即修改密码」，
     *       写给本人看。把运营文案发给普通用户，他不知道该做什么。</li>
     *   <li><b>链接不同</b>：见 {@link #PROFILE_SECURITY_PATH}。</li>
     * </ul>
     *
     * <p>渠道只取站内信与邮件，刻意不发短信：短信是按条计费的，而登录类异常在出差、
     * 换手机、节假日加班时会成片出现，给每个终端用户都发一条会在租户毫不知情的情况下
     * 产生一笔可观的账单。租户若确实要用短信提醒本人，可以在通知模块里自行把
     * {@code builtin.sms.anomaly-login} 接上。</p>
     *
     * <p>任何失败都只记日志：告警已经落库、运营渠道已经分发完毕，本人提醒是额外的好意，
     * 它没送到不该影响前面已经得出的结论。</p>
     */
    private void notifySubjectOfLoginAnomaly(AlertEntity alert, List<Long> operatorRecipients) {
        if (!properties.isNotifySubjectOnLoginAnomaly()
                || !LOGIN_ANOMALY_TYPES.contains(alert.getDetectionType())) {
            return;
        }
        Long subjectId = alert.getSubjectId();
        if (!UebaConstants.SUBJECT_USER.equals(alert.getSubjectType()) || subjectId == null) {
            return;
        }
        if (operatorRecipients.contains(subjectId)) {
            // 本人就是运营收件人之一（安全管理员自己的账号命中了检测）：
            // 他已经按 ALERT 模板收到过同一条告警，再发一封 ANOMALY_LOGIN 是同一件事说两遍
            return;
        }

        Map<String, Object> evidence = JsonUtils.toMap(alert.getEvidence());
        String ip = orUnknown(text(evidence.get("ip")));
        String location = orUnknown(text(evidence.get("geo")));
        String loginTime = readableTime(evidence.get("observedAt"), alert.getCreatedAt());
        // 设备指纹在不同检测下键名不同：新设备叫 observedDeviceFingerprint，会话劫持叫 currentDeviceFingerprint
        String device = firstText(evidence, "observedDeviceFingerprint", "deviceFingerprint",
                "currentDeviceFingerprint");
        String detectionLabel = DetectionTypeVO.labelOf(alert.getDetectionType());

        String title = "检测到您的账号异常登录";
        String content = "您的账号于 " + loginTime + " 从 " + location + "（IP " + ip + "）登录，被判定为"
                + detectionLabel + "。"
                + (device == null ? "" : "登录设备指纹：" + device + "。")
                + "如非本人操作，请立即修改密码，并在个人中心的「登录会话」里终止可疑会话，"
                + "同时建议开启多因素认证。";

        try {
            inboxService.write(alert.getTenantId(), subjectId, UebaConstants.INBOX_CATEGORY_SECURITY,
                    title, content, "WARN", PROFILE_SECURITY_PATH,
                    UebaConstants.BIZ_TYPE_ALERT, alert.getAlertNo(), null);
        } catch (Exception e) {
            log.warn("异常登录本人站内信写入失败 alert={} userId={}：{}", alert.getAlertNo(), subjectId, e.getMessage());
        }

        // 占位符一个都不能留空：PlaceholderResolver 对未知变量是原样保留的，
        // 少给一个键，用户收到的邮件里就会出现字面量 {{loginIp}}
        Map<String, Object> variables = new LinkedHashMap<>();
        variables.put("username", orUnknown(alert.getSubjectName()));
        variables.put("loginTime", loginTime);
        variables.put("loginLocation", location);
        variables.put("loginIp", ip);
        variables.put("device", orUnknown(device));
        variables.put("detectionTypeLabel", detectionLabel);
        variables.put("consoleUrl", PROFILE_SECURITY_PATH);
        try {
            NotificationPort.SendResult result = notificationPort.send(
                    NotificationPort.SendRequest.builder()
                            .tenantId(alert.getTenantId())
                            .channel(UebaConstants.CHANNEL_EMAIL)
                            .templateCode(TemplateSeedData.builtinCode(
                                    UebaConstants.CHANNEL_EMAIL, SCENE_ANOMALY_LOGIN))
                            .scene(SCENE_ANOMALY_LOGIN)
                            .recipientUserId(subjectId)
                            .recipientName(alert.getSubjectName())
                            .variables(variables)
                            .relatedEventId(alert.getAlertNo())
                            .bizType(UebaConstants.BIZ_TYPE_ALERT)
                            .bizId(alert.getAlertNo())
                            // 站内信上面已经直接落库了，这里再记一次就是两条重复消息
                            .recordInbox(false)
                            .build());
            if (result != null && !result.isSuccess()) {
                String code = result.getErrorCode();
                // 租户没配邮件通道、用户没绑邮箱都是常态，不值得占用运维的注意力
                if ("MAIL_CONFIG_MISSING".equals(code) || "RECIPIENT_UNRESOLVED".equals(code)) {
                    log.debug("异常登录本人邮件未送达 alert={} userId={} code={}", alert.getAlertNo(), subjectId, code);
                } else {
                    log.warn("异常登录本人邮件发送失败 alert={} userId={} code={} err={}", alert.getAlertNo(),
                            subjectId, code, result.getErrorMessage());
                }
            }
        } catch (Exception e) {
            log.warn("异常登录本人邮件发送异常 alert={} userId={}：{}", alert.getAlertNo(), subjectId, e.getMessage());
        }
    }

    private static String text(Object value) {
        if (value == null) {
            return null;
        }
        String str = String.valueOf(value).trim();
        return str.isEmpty() || "null".equals(str) ? null : str;
    }

    /** 证据里取不到的字段一律显示「未知」，而不是把 loginIp 这类占位符原样寄给用户。 */
    private static String orUnknown(String value) {
        return value == null ? "未知" : value;
    }

    /** 同一个含义在不同检测下键名不同，按优先级取第一个有值的。 */
    private static String firstText(Map<String, Object> evidence, String... keys) {
        for (String key : keys) {
            String value = text(evidence.get(key));
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    /**
     * 判定时刻 → 可读时间。
     *
     * <p>{@code evidence} 经过 JSON 往返，{@code observedAt} 落地为 ISO 字符串。无法解析时
     * 原样输出原始值：显示一个格式不规范的字符串优于显示一个错误的时刻，
     * 收件人依据该时刻判断那次登录是否为本人操作。</p>
     */
    private static String readableTime(Object raw, LocalDateTime fallback) {
        String value = text(raw);
        if (value == null) {
            return fallback == null ? "未知时间" : fallback.format(READABLE_TIME);
        }
        try {
            return LocalDateTime.parse(value).format(READABLE_TIME);
        } catch (DateTimeParseException e) {
            return value;
        }
    }

    /**
     * 发布 {@code alert.raised} 事件，由 {@code WebhookEventListener} 分发给所有订阅方。
     *
     * <p>「只发布一次」的决定权在 {@link AlertService}：告警落库后由它调用本方法，
     * 因此无论规则配了哪些渠道，Webhook 订阅方都能收到，且不会收到两份。</p>
     *
     * <p>载荷带上告警的完整可解释信息（{@code explainText} 与 {@code evidence}），
     * 使钉钉/飞书机器人订阅方无需再回调详情接口即可把告警渲染成卡片。</p>
     */
    public void publishRaised(AlertEntity alert, AlertRuleEntity rule) {
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.ALERT_RAISED, alert.getTenantId())
                .with("alertId", alert.getId())
                .with("alertNo", alert.getAlertNo())
                .with("title", alert.getTitle())
                .with("detectionType", alert.getDetectionType())
                .with("severity", alert.getSeverity())
                .with("ruleCode", alert.getRuleCode())
                .with("subjectType", alert.getSubjectType())
                .with("subjectId", alert.getSubjectId())
                .with("subjectName", alert.getSubjectName())
                .with("riskScore", alert.getRiskScore())
                .with("explainText", alert.getExplainText())
                .with("evidence", JsonUtils.toMap(alert.getEvidence()))
                .with("autoAction", rule == null ? null : rule.getAutoAction())
                .with("link", UebaConstants.ALERT_LINK_PREFIX + alert.getId()));
    }

    /**
     * 规则显式指定了 {@code webhook_id} 时的定向投递。
     *
     * @return null 表示成功或无需定向投递，否则返回失败原因
     */
    private String deliverToTargetedWebhook(AlertEntity alert, AlertRuleEntity rule) {
        if (rule == null || rule.getWebhookId() == null) {
            return null;
        }
        // 不用 WebhookService.require：它会调 SecurityUtils.isPlatformAdmin()，
        // 而定时任务与异步事件线程里没有安全上下文。这里自己按租户过滤，语义等价且不依赖线程上下文。
        WebhookEntity webhook = webhookMapper.selectOne(new LambdaQueryWrapper<WebhookEntity>()
                .eq(WebhookEntity::getId, rule.getWebhookId())
                .eq(WebhookEntity::getTenantId, alert.getTenantId()));
        if (webhook == null) {
            return "规则指定的 Webhook 订阅不存在或不属于本租户：" + rule.getWebhookId();
        }
        if (webhook.getEnabled() == null || webhook.getEnabled() != 1) {
            return "规则指定的 Webhook 订阅已停用：" + webhook.getName();
        }
        IdentityEvent event = IdentityEvent.of(IdentityEvents.ALERT_RAISED, alert.getTenantId())
                .with("alertNo", alert.getAlertNo())
                .with("title", alert.getTitle())
                .with("severity", alert.getSeverity())
                .with("detectionType", alert.getDetectionType())
                .with("explainText", alert.getExplainText())
                .with("evidence", JsonUtils.toMap(alert.getEvidence()));
        webhookDispatcher.deliver(webhook, event.getEventId(), event.getEventType(), event.toWebhookBody());
        return null;
    }

    // ============================== 收件人解析 ==============================

    /**
     * 解析告警收件人。
     *
     * <p>优先用规则显式配置的用户 ID；其次展开规则配置的角色编码；两者都没有时回落到
     * {@code nexusiam.ueba.default-notify-role-codes}（默认租户管理员 + 安全管理员）。
     * 必须有这层兜底：安全告警如果因为「规则忘了填收件人」而没人收到，
     * 那么整套检测的价值等于零，而这种配置疏漏在实践里非常常见。</p>
     */
    public List<Long> resolveRecipients(Long tenantId, AlertRuleEntity rule) {
        Set<Long> recipients = new LinkedHashSet<>();
        if (rule != null) {
            recipients.addAll(AlertRuleVO.splitLongs(rule.getNotifyUserIds()));
            recipients.addAll(userIdsOfRoles(tenantId, AlertRuleVO.split(rule.getNotifyRoleCodes())));
        }
        if (recipients.isEmpty()) {
            recipients.addAll(userIdsOfRoles(tenantId, properties.getDefaultNotifyRoleCodes()));
        }
        return new ArrayList<>(recipients);
    }

    /** 把角色编码展开成用户 ID。只取 USER 主体、状态 ACTIVE 且未过期的授权。 */
    private List<Long> userIdsOfRoles(Long tenantId, List<String> roleCodes) {
        List<String> codes = new ArrayList<>(Thresholds.distinct(roleCodes));
        if (codes.isEmpty()) {
            return List.of();
        }
        List<Long> scope = tenantId == null || tenantId == TenantContext.PLATFORM_TENANT_ID
                ? List.of(TenantContext.PLATFORM_TENANT_ID)
                : List.of(TenantContext.PLATFORM_TENANT_ID, tenantId);
        List<RoleEntity> roles = roleMapper.selectList(new LambdaQueryWrapper<RoleEntity>()
                .select(RoleEntity::getId)
                .in(RoleEntity::getTenantId, scope)
                .in(RoleEntity::getCode, codes)
                .eq(RoleEntity::getStatus, "ACTIVE"));
        if (roles.isEmpty()) {
            return List.of();
        }
        List<Long> roleIds = roles.stream().map(RoleEntity::getId).filter(java.util.Objects::nonNull).toList();
        LocalDateTime now = LocalDateTime.now();
        List<SubjectRoleEntity> grants = subjectRoleMapper.selectList(new LambdaQueryWrapper<SubjectRoleEntity>()
                .select(SubjectRoleEntity::getSubjectId)
                .in(SubjectRoleEntity::getTenantId, scope)
                .in(SubjectRoleEntity::getRoleId, roleIds)
                .eq(SubjectRoleEntity::getSubjectType, UebaConstants.SUBJECT_USER)
                .eq(SubjectRoleEntity::getStatus, "ACTIVE")
                .and(w -> w.isNull(SubjectRoleEntity::getExpireAt)
                        .or().gt(SubjectRoleEntity::getExpireAt, now)));
        Set<Long> userIds = new LinkedHashSet<>();
        for (SubjectRoleEntity grant : grants) {
            if (grant.getSubjectId() != null) {
                userIds.add(grant.getSubjectId());
            }
        }
        return new ArrayList<>(userIds);
    }

    // ============================== 文案 ==============================

    private Map<String, Object> templateVariables(AlertEntity alert) {
        Map<String, Object> variables = new LinkedHashMap<>();
        // 这四个键名必须与 builtin.email.alert / builtin.sms.alert 里的占位符一致，
        // 早先给的是 title / severity / explainText / link，模板一个都不认识，渲染出来全是空白
        variables.put("alertTitle", alert.getTitle());
        variables.put("alertLevel", alert.getSeverity());
        // 邮件与短信共用站内信那段正文，两个渠道读到的说法保持一致
        variables.put("alertDetail", buildContent(alert));
        variables.put("consoleUrl", UebaConstants.ALERT_LINK_PREFIX + alert.getId());
        variables.put("alertNo", alert.getAlertNo());
        variables.put("detectionType", alert.getDetectionType());
        variables.put("detectionTypeLabel", DetectionTypeVO.labelOf(alert.getDetectionType()));
        variables.put("subjectType", alert.getSubjectType());
        variables.put("subjectName", alert.getSubjectName());
        variables.put("riskScore", alert.getRiskScore());
        variables.put("createdAt", alert.getCreatedAt());
        return variables;
    }

    /** 站内信正文：标题 + 解释 + 关键证据，读完就能判断要不要处置。 */
    private String buildContent(AlertEntity alert) {
        StringBuilder sb = new StringBuilder(512);
        sb.append("严重度：").append(alert.getSeverity()).append('\n');
        sb.append("检测项：").append(DetectionTypeVO.labelOf(alert.getDetectionType())).append('\n');
        if (alert.getSubjectName() != null) {
            sb.append("主体：").append(alert.getSubjectName())
                    .append('（').append(alert.getSubjectType()).append('#').append(alert.getSubjectId()).append("）\n");
        }
        if (alert.getRiskScore() != null) {
            sb.append("风险评分：").append(alert.getRiskScore()).append('\n');
        }
        sb.append("\n异常解释：\n").append(alert.getExplainText() == null ? "（无）" : alert.getExplainText());
        if (alert.getAiExplanation() != null && !alert.getAiExplanation().isBlank()) {
            sb.append("\n\n补充说明：\n").append(alert.getAiExplanation());
        }
        if (alert.getAutoActionTaken() != null && !alert.getAutoActionTaken().isBlank()) {
            sb.append("\n\n已自动执行：").append(alert.getAutoActionTaken());
        }
        sb.append("\n\n告警编号：").append(alert.getAlertNo());
        return sb.toString();
    }

    private String inboxLevel(String severity) {
        // 站内信只有 INFO/SUCCESS/WARN/ERROR 四档，把告警严重度映射过去：
        // CRITICAL/HIGH → ERROR（红），MEDIUM → WARN（黄），LOW → INFO
        if (UebaConstants.severityAtLeast(severity, UebaConstants.SEVERITY_HIGH)) {
            return "ERROR";
        }
        if (UebaConstants.severityAtLeast(severity, UebaConstants.SEVERITY_MEDIUM)) {
            return "WARN";
        }
        return "INFO";
    }

    private List<String> distinct(List<String> values) {
        return new ArrayList<>(new LinkedHashSet<>(values));
    }

    private String truncate(String value, int max) {
        if (value == null || value.length() <= max) {
            return value;
        }
        return value.substring(0, max);
    }
}

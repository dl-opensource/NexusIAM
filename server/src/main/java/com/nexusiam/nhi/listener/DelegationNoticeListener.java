package com.nexusiam.nhi.listener;

import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.config.AsyncConfig;
import com.nexusiam.nhi.entity.NhiAgentEntity;
import com.nexusiam.nhi.entity.NhiServiceAccountEntity;
import com.nexusiam.nhi.mapper.NhiAgentMapper;
import com.nexusiam.nhi.mapper.NhiServiceAccountMapper;
import com.nexusiam.nhi.service.NhiPrincipalAssembler;
import com.nexusiam.nhi.support.NhiConstants;
import com.nexusiam.nhi.support.NhiTenants;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.template.TemplateSeedData;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * 委派变更通知受托方与相关责任人。
 *
 * <p>{@code builtin.email.delegation} 与 {@code builtin.inbox.delegation} 两张模板始终存在，
 * 但缺少本监听器时没有任何调用方：权限被授予或收回时当事人收不到通知，
 * 只能自行查阅控制台的委派列表。权限的横向流动是 IAM 里最需要通知的一类变更：
 * 受托方不知道已取得权限就不会使用，也不知道已失去权限，
 * 其调用会开始被拒绝，表现为系统故障。</p>
 *
 * <p>通知对象：</p>
 * <ul>
 *   <li><b>受托方是人</b>：用专门的 DELEGATION 模板，邮件里带委派方 / 范围 / 有效期表格；</li>
 *   <li><b>受托方是 Agent 或服务账号</b>：机器身份没有信箱，通知发给它的<b>责任人</b>
 *       （{@code owner_user_id}）。责任人是该非人类身份的问责对象，受托权限引发的后果由其承担。
 *       文案改用通用 NOTIFY 模板：DELEGATION 模板的表述是「委派给您」，
 *       发给责任人会把 Agent 与责任人混淆；</li>
 *   <li><b>授权方是人且不是本人操作</b>：管理员持 {@code delegation:grant} 可以授予任何主体的权限，
 *       当事人若不被告知，这条权限即成为其不可见的暴露面。本人自助授予时跳过，
 *       对本人主动发起的授予再发一次通知属于冗余。</li>
 * </ul>
 *
 * <p>撤销只通知受托方一侧。对授权方而言那是暴露面收窄，不构成损失，审计日志已足够；
 * 受托方则必须知道，否则只会收到无解释的 403。</p>
 *
 * <p>用 {@code AFTER_COMMIT} 而不是普通监听：委派已经落库，通知失败不得使其回滚，
 * 一封发送失败的邮件的影响远小于「授予成功却被回滚」。再叠一层 {@code @Async} 移到通知线程池，
 * 避免模板渲染与目录查询计入管理员本次请求的响应时间。</p>
 *
 * <p>本类不持有任何可变状态：待发明细全部是方法内的局部对象，
 * 监听器是单例，用实例字段暂存会使并发的两次委派互相混淆收件内容。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class DelegationNoticeListener {

    private static final String CHANNEL_INBOX = "INBOX";
    private static final String CHANNEL_EMAIL = "EMAIL";

    private static final String SCENE_DELEGATION = "DELEGATION";
    private static final String SCENE_NOTIFY = "NOTIFY";

    private static final String BIZ_TYPE = "DELEGATION";

    /** 同一个人既是责任人又是授权方时，两条正文合并成一封，标题也随之改成中性的 */
    private static final String MERGED_TITLE = "权限委派变更通知";

    private static final DateTimeFormatter READABLE = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    private final NhiAgentMapper agentMapper;
    private final NhiServiceAccountMapper serviceAccountMapper;
    private final NhiPrincipalAssembler principalAssembler;
    private final Optional<NotificationPort> notificationPort;

    @Value("${nexusiam.frontend.console-url:http://localhost:5173}")
    private String consoleUrl;

    @Async(AsyncConfig.EXECUTOR_NOTIFY)
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onIdentityEvent(IdentityEvent event) {
        if (event == null || notificationPort.isEmpty()) {
            return;
        }
        String eventType = event.getEventType();
        boolean granted = IdentityEvents.DELEGATION_GRANTED.equals(eventType);
        if (!granted && !IdentityEvents.DELEGATION_REVOKED.equals(eventType)) {
            return;
        }
        try {
            if (granted) {
                onGranted(event);
            } else {
                onRevoked(event);
            }
        } catch (Exception e) {
            // 事务已提交，这里再冒泡只会把异常丢进线程池的默认处理器，谁也看不见
            log.warn("委派通知发送失败 delegationId={} event={}: {}",
                    text(event.getPayload().get("delegationId")), eventType, e.getMessage());
        }
    }

    // ============================== 授予 ==============================

    private void onGranted(IdentityEvent event) {
        Map<String, Object> payload = event.getPayload();
        Long tenantId = event.getTenantId();
        String delegationId = text(payload.get("delegationId"));
        String delegateType = text(payload.get("delegateType"));
        Long delegateId = number(payload.get("delegateId"));
        String delegatorName = nameOr(payload.get("delegatorName"), payload.get("delegatorType"),
                payload.get("delegatorId"));
        String delegateName = nameOr(payload.get("delegateName"), delegateType, delegateId);
        String scope = scopeText(text(payload.get("scopeType")), payload.get("scopeValues"));
        String expireAt = readableTime(text(payload.get("expireAt")));
        String operator = text(payload.get("operator"));
        Map<Long, Pending> pending = new LinkedHashMap<>();

        if (NhiConstants.DELEGATOR_USER.equals(delegateType) && delegateId != null) {
            // 受托方是人：专门的委派模板，正文里"委派给您"说的就是他本人
            Map<String, Object> variables = new LinkedHashMap<>();
            variables.put("username", delegateName);
            variables.put("delegator", delegatorName);
            variables.put("scope", scope);
            variables.put("expireAt", expireAt);
            variables.put("consoleUrl", consoleUrl());
            send(tenantId, delegateId, delegateName, SCENE_DELEGATION, delegationId,
                    event.getEventId(), variables);
        } else {
            Long ownerId = ownerOf(tenantId, delegateType, delegateId);
            if (ownerId != null) {
                queue(pending, tenantId, ownerId,
                        "您名下的" + describe(delegateType, delegateName) + "收到一项权限委派",
                        delegatorName + " 将「" + scope + "」委派给" + describe(delegateType, delegateName)
                                + "，有效期至 " + expireAt + "。该身份此后可在此范围内代行操作。");
            }
        }

        Long delegatorId = number(payload.get("delegatorId"));
        if (NhiConstants.DELEGATOR_USER.equals(text(payload.get("delegatorType")))
                && delegatorId != null && !Boolean.TRUE.equals(payload.get("selfGranted"))) {
            queue(pending, tenantId, delegatorId, "您的权限已被委派",
                    (operator == null || operator.isBlank() ? "管理员" : operator)
                            + " 以您的名义将「" + scope + "」委派给" + describe(delegateType, delegateName)
                            + "，有效期至 " + expireAt + "。如非本人意愿，请立即联系管理员并在控制台撤销该委派。");
        }
        flush(tenantId, delegationId, event.getEventId(), pending);
    }

    // ============================== 撤销 ==============================

    private void onRevoked(IdentityEvent event) {
        Map<String, Object> payload = event.getPayload();
        Long tenantId = event.getTenantId();
        String delegationId = text(payload.get("delegationId"));
        String delegateType = text(payload.get("delegateType"));
        Long delegateId = number(payload.get("delegateId"));
        String delegatorName = nameOr(payload.get("delegatorName"), payload.get("delegatorType"),
                payload.get("delegatorId"));
        String delegateName = nameOr(payload.get("delegateName"), delegateType, delegateId);
        String scope = scopeText(text(payload.get("scopeType")), payload.get("scopeValues"));
        String revokedAt = readableTime(text(payload.get("revokedAt")));
        String operator = text(payload.get("operator"));
        String reason = text(payload.get("reason"));
        String tail = "撤销人：" + (operator == null || operator.isBlank() ? "system" : operator)
                + (reason == null || reason.isBlank() ? "" : "；原因：" + reason);

        Long userId;
        String title;
        String body;
        if (NhiConstants.DELEGATOR_USER.equals(delegateType)) {
            userId = delegateId;
            title = "您的一项权限委派已被撤销";
            body = delegatorName + " 委派给您的「" + scope + "」已于 " + revokedAt + " 被撤销。" + tail
                    + "。超出该范围的操作将不再被授权。";
        } else {
            userId = ownerOf(tenantId, delegateType, delegateId);
            title = "您名下的" + describe(delegateType, delegateName) + "的一项权限委派已被撤销";
            body = delegatorName + " 委派给" + describe(delegateType, delegateName) + "的「" + scope
                    + "」已于 " + revokedAt + " 被撤销。" + tail + "。该身份在此范围内的调用将开始被拒绝。";
        }
        if (userId == null) {
            return;
        }
        Map<Long, Pending> pending = new LinkedHashMap<>();
        queue(pending, tenantId, userId, title, body);
        flush(tenantId, delegationId, event.getEventId(), pending);
    }

    // ============================== 收件人与文案 ==============================

    /**
     * 受托方是 Agent / 服务账号时，接收通知的是它的责任人：机器身份自身没有信箱，
     * 而责任人是该非人类身份的问责对象。
     *
     * <p>同时校验租户：委派落库时已保证同租户，但通知一旦跨租户，就是把租户 A 的权限安排
     * 发送给租户 B 的主体，该风险不接受省略一次比较。</p>
     */
    private Long ownerOf(Long tenantId, String delegateType, Long delegateId) {
        if (delegateId == null) {
            return null;
        }
        if (NhiConstants.DELEGATOR_AGENT.equals(delegateType)) {
            NhiAgentEntity agent = agentMapper.selectById(delegateId);
            return agent != null && sameTenant(tenantId, agent.getTenantId()) ? agent.getOwnerUserId() : null;
        }
        if (NhiConstants.DELEGATOR_SERVICE_ACCOUNT.equals(delegateType)) {
            NhiServiceAccountEntity account = serviceAccountMapper.selectById(delegateId);
            return account != null && sameTenant(tenantId, account.getTenantId())
                    ? account.getOwnerUserId() : null;
        }
        return null;
    }

    private static boolean sameTenant(Long eventTenantId, Long rowTenantId) {
        return NhiTenants.normalize(eventTenantId) == NhiTenants.normalize(rowTenantId);
    }

    /**
     * 受托方在正文里的指代：人就是名字本身，机器身份是带类型的完整名词短语。
     * Agent 前面留一个空格，中英混排时"您名下的 Agent「x」"才不挤；服务账号不需要。
     */
    private static String describe(String subjectType, String subjectName) {
        if (NhiConstants.DELEGATOR_USER.equals(subjectType)) {
            return subjectName;
        }
        return NhiConstants.DELEGATOR_SERVICE_ACCOUNT.equals(subjectType)
                ? "服务账号「" + subjectName + "」"
                : " Agent「" + subjectName + "」";
    }

    /** 范围类型 → 可读名称。内部枚举直接印在邮件里不构成解释。 */
    private static String scopeText(String scopeType, Object scopeValues) {
        String label = switch (scopeType == null ? "" : scopeType) {
            case NhiConstants.SCOPE_ROLE -> "角色";
            case NhiConstants.SCOPE_PERMISSION -> "权限";
            case NhiConstants.SCOPE_RESOURCE -> "资源";
            case NhiConstants.SCOPE_TOOL -> "工具";
            default -> "范围";
        };
        List<String> values = stringList(scopeValues);
        return values.isEmpty() ? label : label + "：" + String.join("、", values);
    }

    // ============================== 同收件人合并 ==============================

    /** 一个人的待发明细：标题一封只有一个，正文可以叠多条 */
    private static final class Pending {
        private final String userName;
        private final String title;
        private final List<String> bodies = new ArrayList<>();

        private Pending(String userName, String title) {
            this.userName = userName;
            this.title = title;
        }
    }

    /**
     * 把一条通知归到收件人名下；同一收件人已存在通知时合并正文。
     *
     * <p>重复收件的情形确实存在：管理员把某用户的角色委派给该用户名下的 Agent，
     * 该用户既是责任人又是授权方。两条通知对应同一次变更，发送两封会被理解为发生了两次委派。</p>
     */
    private void queue(Map<Long, Pending> pending, Long tenantId, Long userId, String title, String body) {
        Pending entry = pending.computeIfAbsent(userId,
                key -> new Pending(principalAssembler.resolveUserName(tenantId, userId), title));
        entry.bodies.add(body);
    }

    private void flush(Long tenantId, String delegationId, String eventId, Map<Long, Pending> pending) {
        pending.forEach((userId, entry) -> {
            boolean merged = entry.bodies.size() > 1;
            Map<String, Object> variables = new LinkedHashMap<>();
            variables.put("title", merged ? MERGED_TITLE : entry.title);
            variables.put("body", String.join("\n", entry.bodies));
            variables.put("actionUrl", consoleUrl());
            variables.put("actionText", "查看委派");
            // 邮件版通用模板的按钮与"链接无法点击时"那行读的是 consoleUrl，两份都给上
            variables.put("consoleUrl", consoleUrl());
            send(tenantId, userId, entry.userName, SCENE_NOTIFY, delegationId, eventId, variables);
        });
    }

    // ============================== 发送 ==============================

    /**
     * 站内信加邮件各发一次。
     *
     * <p>站内信是兜底渠道：不依赖任何外部配置，只要人存在就一定落得下去；
     * 邮件则要看租户配没配通道、这个人绑没绑邮箱。两个渠道的 {@code recordInbox} 都必须是 false ——
     * 邮件路径上的 {@code recordInbox} 会另写一份站内信副本，与显式的 INBOX 发送撞成两条重复消息。</p>
     */
    private void send(Long tenantId, Long userId, String userName, String scene, String bizId,
                      String eventId, Map<String, Object> variables) {
        NotificationPort port = notificationPort.orElse(null);
        if (port == null || userId == null) {
            return;
        }
        for (String channel : List.of(CHANNEL_INBOX, CHANNEL_EMAIL)) {
            String code = TemplateSeedData.builtinCode(channel, scene);
            if (code == null) {
                log.warn("缺少内置委派通知模板 channel={} scene={}，跳过该渠道", channel, scene);
                continue;
            }
            try {
                NotificationPort.SendResult result = port.send(NotificationPort.SendRequest.builder()
                        .tenantId(tenantId)
                        .channel(channel)
                        .templateCode(code)
                        .scene(scene)
                        .recipientUserId(userId)
                        .recipientName(userName)
                        .variables(variables)
                        .relatedEventId(eventId)
                        .bizType(BIZ_TYPE)
                        .bizId(bizId)
                        .recordInbox(false)
                        .build());
                if (result != null && !result.isSuccess()) {
                    logUndelivered(channel, userId, bizId, result);
                }
            } catch (Exception e) {
                log.warn("委派通知发送异常 channel={} userId={} delegationId={}: {}",
                        channel, userId, bizId, e.getMessage());
            }
        }
    }

    /** 邮件通道未配、收件人没绑邮箱都是新租户的常态，不值得占用运维的注意力；其余情况才告警。 */
    private static void logUndelivered(String channel, Long userId, String bizId,
                                       NotificationPort.SendResult result) {
        String errorCode = result.getErrorCode();
        if ("MAIL_CONFIG_MISSING".equals(errorCode) || "RECIPIENT_UNRESOLVED".equals(errorCode)) {
            log.debug("委派通知未送达 channel={} userId={} code={}", channel, userId, errorCode);
            return;
        }
        log.warn("委派通知发送失败 channel={} userId={} delegationId={} code={} err={}",
                channel, userId, bizId, errorCode, result.getErrorMessage());
    }

    private String consoleUrl() {
        String url = consoleUrl == null || consoleUrl.isBlank() ? "http://localhost:5173" : consoleUrl;
        return url.replaceAll("/+$", "") + "/";
    }

    // ============================== 载荷取值 ==============================

    /**
     * 名称兜底。载荷里的名称由发布方在事务内解析好，正常不会缺；
     * 真缺了也不能让正文里出现 "null 将「角色」委派给您"。
     */
    private static String nameOr(Object name, Object type, Object id) {
        String resolved = text(name);
        if (resolved != null && !resolved.isBlank()) {
            return resolved;
        }
        return text(type) + ":" + (id == null ? "unknown" : String.valueOf(id));
    }

    private static String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static Long number(Object value) {
        if (value instanceof Number numberValue) {
            return numberValue.longValue();
        }
        if (value instanceof String textValue && !textValue.isBlank()) {
            try {
                return Long.valueOf(textValue.trim());
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    private static List<String> stringList(Object value) {
        if (!(value instanceof Collection<?> collection)) {
            return List.of();
        }
        List<String> values = new ArrayList<>(collection.size());
        for (Object item : collection) {
            if (item != null && !String.valueOf(item).isBlank()) {
                values.add(String.valueOf(item));
            }
        }
        return values;
    }

    /**
     * 载荷里的时间是 ISO 串（{@code 2026-10-01T00:00:00}），照原样印在邮件里像是给机器看的。
     * 解析不出来就退回原串 —— 时间格式不该成为整封通知发不出去的理由。
     */
    private static String readableTime(String iso) {
        if (iso == null || iso.isBlank()) {
            return "未设定";
        }
        try {
            return LocalDateTime.parse(iso).format(READABLE);
        } catch (DateTimeParseException e) {
            return iso;
        }
    }
}

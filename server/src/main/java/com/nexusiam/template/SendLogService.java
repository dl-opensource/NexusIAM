package com.nexusiam.template;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.support.MaskingUtils;
import com.nexusiam.template.entity.MsgSendLogEntity;
import com.nexusiam.template.mapper.MsgSendLogMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 消息发送日志：写入、状态流转、分页检索与统计。
 *
 * <h2>收件人在读路径上脱敏的原因</h2>
 *
 * <p>{@code recipient} 列同时承担两个角色：投递时的真实地址，与事后排查投递结果的线索。
 * 它原样落库（投递链路需要真实值），但<b>对外一律只给掩码</b>：{@code a***@example.com}、
 * {@code 138****8888}。持 {@code notify:read} 的岗位（品牌运营、审计员）可检索整租户的收件人列表，
 * 而该权限码的本意只是查看发送内容。定位到具体某个人走
 * {@link #revealRecipient}：一次只还原一条，且每次都留审计——逐条留痕才能回答
 * 「谁在这一天查看了多少个收件人」。</p>
 *
 * <p>脱敏只做在返回对象上，不回写数据库：{@code maskAuto} 产生的值一旦落库，
 * 投递链路下一次渲染模板就会把掩码当作真实地址发出。</p>
 */
@Service
@RequiredArgsConstructor
public class SendLogService {

    /** 收件人明文回显。与 {@code token.plaintext_revealed} 同一个命名口径：先域后动作，全小写点分。 */
    public static final String EVENT_RECIPIENT_REVEALED = "send_log.recipient_revealed";

    private final MsgSendLogMapper sendLogMapper;
    private final AuditService auditService;

    public MsgSendLogEntity createPending(Long tenantId, String channel, String templateCode, Long templateId,
                                          String scene, String locale, String recipient, String recipientName,
                                          String subject, String content, String provider,
                                          Map<String, Object> variables, String relatedEventId) {
        MsgSendLogEntity log = new MsgSendLogEntity();
        log.setTenantId(tenantId == null ? 0L : tenantId);
        log.setChannel(channel);
        log.setTemplateCode(templateCode);
        log.setTemplateId(templateId);
        log.setScene(scene);
        log.setLocale(locale);
        log.setRecipient(recipient);
        log.setRecipientName(recipientName);
        log.setSubject(scrubSubject(subject, variables));
        log.setContentDigest(content == null ? null
                : CodecUtils.sha256Hex(content.getBytes(StandardCharsets.UTF_8)).substring(0, 16));
        log.setProvider(provider);
        log.setStatus("PENDING");
        log.setAttemptCount(0);
        log.setVariables(variables == null ? null : JsonUtils.toJson(maskSensitive(variables)));
        log.setRelatedEventId(relatedEventId);
        sendLogMapper.insert(log);
        return log;
    }

    /** 掩码后的占位串，与存储配置里 AK/SK 的展示口径保持一致。 */
    private static final String MASKED = "******";

    /**
     * 变量名 → 是否属于一次性凭据。
     *
     * <p>{@code code} 是邮箱/短信验证码与找回密码验证码；{@code loginUrl} 与 {@code resetUrl}
     * 是带一次性令牌的魔法链接与重置链接——取得仍有效的那一条即可登入他人账号。
     * 后缀兜底用于覆盖运营自建模板时另起的名字（{@code resetToken}、{@code smsCode} 之类）。</p>
     *
     * <p>{@code verifyUrl} 刻意不在名单里：注册流程里它就是控制台地址加 {@code /register}，
     * 不带任何令牌，脱敏会使「链接是否渲染成功」这一最常见的排障问题无法判断。</p>
     */
    private static final Set<String> SENSITIVE_KEYS = Set.of(
            "code", "otp", "token", "password", "secret", "loginurl", "reseturl");

    private static boolean sensitiveKey(String key) {
        String name = key.toLowerCase(Locale.ROOT);
        if (SENSITIVE_KEYS.contains(name)) {
            return true;
        }
        return name.endsWith("token") || name.endsWith("code") || name.endsWith("otp")
                || name.endsWith("secret") || name.endsWith("password");
    }

    /**
     * 只掩值、不掩键，且空值原样保留。
     *
     * <p>返回副本：同一份 variables 还要交给投递链路渲染正文，就地改写会把实际发出的邮件也脱敏。</p>
     */
    private static Map<String, Object> maskSensitive(Map<String, Object> variables) {
        if (variables.isEmpty()) {
            return variables;
        }
        Map<String, Object> masked = new LinkedHashMap<>(variables.size());
        variables.forEach((key, value) -> {
            boolean blank = value == null
                    || (value instanceof CharSequence s && s.toString().isBlank());
            masked.put(key, key != null && !blank && sensitiveKey(key) ? MASKED : value);
        });
        return masked;
    }

    /**
     * 主题里也可能出现凭据。
     *
     * <p>内置模板的主题只有平台名与固定文案，但运营自建模板可以写成
     * {@code 您的验证码 {{code}}}，那样明文验证码就绕过变量掩码落进 {@code subject} 列——
     * 该列直接显示在发送日志列表里，比需要展开才可见的变量块暴露面更大。</p>
     *
     * <p>只替换敏感变量的字面值，主题其余部分原样保留：运维需要查看的正是收件人邮箱中的标题原文。</p>
     */
    private static String scrubSubject(String subject, Map<String, Object> variables) {
        if (subject == null || subject.isEmpty() || variables == null || variables.isEmpty()) {
            return subject;
        }
        String scrubbed = subject;
        for (Map.Entry<String, Object> entry : variables.entrySet()) {
            if (entry.getKey() == null || !sensitiveKey(entry.getKey())
                    || !(entry.getValue() instanceof CharSequence text)) {
                continue;
            }
            String secret = text.toString();
            if (!secret.isBlank()) {
                scrubbed = scrubbed.replace(secret, MASKED);
            }
        }
        return scrubbed;
    }

    public void markSent(Long logId, String providerMessageId) {
        MsgSendLogEntity update = new MsgSendLogEntity();
        update.setId(logId);
        update.setStatus("SENT");
        update.setProviderMessageId(providerMessageId);
        update.setSentAt(LocalDateTime.now());
        sendLogMapper.updateById(update);
    }

    public void markDelivered(Long logId) {
        MsgSendLogEntity update = new MsgSendLogEntity();
        update.setId(logId);
        update.setStatus("DELIVERED");
        update.setDeliveredAt(LocalDateTime.now());
        sendLogMapper.updateById(update);
    }

    public void markRead(Long logId) {
        MsgSendLogEntity update = new MsgSendLogEntity();
        update.setId(logId);
        update.setStatus("READ");
        update.setReadAt(LocalDateTime.now());
        sendLogMapper.updateById(update);
    }

    public void markFailed(Long logId, int attemptCount, String errorCode, String errorMessage) {
        MsgSendLogEntity update = new MsgSendLogEntity();
        update.setId(logId);
        update.setStatus("FAILED");
        update.setAttemptCount(attemptCount);
        update.setErrorCode(errorCode);
        update.setErrorMessage(errorMessage != null && errorMessage.length() > 1000
                ? errorMessage.substring(0, 1000) : errorMessage);
        sendLogMapper.updateById(update);
    }

    public void incrementAttempt(Long logId, int attemptCount) {
        MsgSendLogEntity update = new MsgSendLogEntity();
        update.setId(logId);
        update.setAttemptCount(attemptCount);
        sendLogMapper.updateById(update);
    }

    public PageResult<MsgSendLogEntity> page(Long tenantId, String channel, String status, String scene,
                                             String recipient, LocalDateTime from, LocalDateTime to,
                                             PageQuery query) {
        LambdaQueryWrapper<MsgSendLogEntity> wrapper = new LambdaQueryWrapper<MsgSendLogEntity>()
                .eq(MsgSendLogEntity::getTenantId, tenantId)
                .eq(channel != null && !channel.isBlank(), MsgSendLogEntity::getChannel, channel)
                .eq(status != null && !status.isBlank(), MsgSendLogEntity::getStatus, status)
                .eq(scene != null && !scene.isBlank(), MsgSendLogEntity::getScene, scene)
                .like(recipient != null && !recipient.isBlank(), MsgSendLogEntity::getRecipient, recipient)
                .ge(from != null, MsgSendLogEntity::getCreatedAt, from)
                .le(to != null, MsgSendLogEntity::getCreatedAt, to)
                .orderByDesc(MsgSendLogEntity::getId);
        if (query.getKeyword() != null) {
            wrapper.and(w -> w.like(MsgSendLogEntity::getSubject, query.getKeyword())
                    .or().like(MsgSendLogEntity::getTemplateCode, query.getKeyword()));
        }
        IPage<MsgSendLogEntity> page = sendLogMapper.selectPage(
                Page.of(query.getPageNum(), query.getPageSize()), wrapper);
        // 逐行做读投影：selectPage 每次返回的都是新对象，改它们不影响库里的真实地址。
        // 注意上面 recipient 的模糊查询走的是库里的原文，用户按完整邮箱检索仍然能命中
        page.getRecords().forEach(SendLogService::maskRecipient);
        return PageResult.of(page.getRecords(), page.getTotal(), page.getCurrent(), page.getSize());
    }

    /**
     * 详情。与列表同一口径：收件人已脱敏。
     *
     * <p>不提供 {@code unmasked} 参数：详情页可直接展开，把明文放进它的返回值等于
     * 使掩码只覆盖列表。需要明文走 {@link #revealRecipient}。</p>
     */
    public MsgSendLogEntity get(Long tenantId, Long id) {
        return maskRecipient(stored(tenantId, id));
    }

    /**
     * 还原某一条记录的真实收件人，并记录一条审计。
     *
     * <p>返回值只有收件人字符串，不返回整行未脱敏记录：该动作的目的是确认邮件的收件人，
     * 不是为详情页提供明文数据源。</p>
     *
     * @param reason 调用方填写的用途说明，可为空。写进审计明细后，「为什么查看」与「谁查看」同等重要
     * @return 记录不存在或不属于该租户时为 {@code null}；记录存在但收件人为空时返回空串且不写审计
     *         （没有任何值被还原，记录审计只会稀释有效条目）
     */
    public String revealRecipient(Long tenantId, Long id, String reason) {
        MsgSendLogEntity entity = stored(tenantId, id);
        if (entity == null) {
            return null;
        }
        String recipient = entity.getRecipient();
        if (recipient == null || recipient.isBlank()) {
            return recipient;
        }
        // 明细里放掩码值而不是原文：哈希链长期留存、可被审计员批量读取，写入明文
        // 等于在掩码之外另存一份未脱敏副本
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("logId", entity.getId());
        detail.put("channel", entity.getChannel());
        detail.put("scene", entity.getScene());
        detail.put("templateCode", entity.getTemplateCode());
        detail.put("recipient", MaskingUtils.maskAuto(recipient));
        if (reason != null && !reason.isBlank()) {
            detail.put("reason", reason.trim());
        }
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.TEMPLATE)
                .eventType(EVENT_RECIPIENT_REVEALED)
                .action(EVENT_RECIPIENT_REVEALED)
                .targetType("MSG_SEND_LOG")
                .targetId(String.valueOf(entity.getId()))
                .targetName(entity.getTemplateCode())
                .detail(detail)
                .build());
        return recipient;
    }

    /** 库里那一条原文，含租户校验。只有脱敏读与回显两处消费，故不对包外开放。 */
    private MsgSendLogEntity stored(Long tenantId, Long id) {
        MsgSendLogEntity entity = sendLogMapper.selectById(id);
        if (entity == null) {
            return null;
        }
        return entity.getTenantId().equals(tenantId) ? entity : null;
    }

    /** 读投影脱敏：邮箱走 {@code a***@example.com}、手机号走 {@code 138****8888}，其余按首尾保留。 */
    private static MsgSendLogEntity maskRecipient(MsgSendLogEntity entity) {
        if (entity != null) {
            entity.setRecipient(MaskingUtils.maskAuto(entity.getRecipient()));
        }
        return entity;
    }

    public Map<String, Object> stats(Long tenantId, LocalDateTime from) {
        LocalDateTime since = from == null ? LocalDateTime.now().minusDays(7) : from;
        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("byStatus", toCountMap(sendLogMapper.countByStatus(tenantId, since)));
        stats.put("byChannel", toCountMap(sendLogMapper.countByChannel(tenantId, since)));
        stats.put("since", since.toString());
        return stats;
    }

    private Map<String, Long> toCountMap(List<Map<String, Object>> rows) {
        Map<String, Long> result = new LinkedHashMap<>();
        for (Map<String, Object> row : rows) {
            result.put(String.valueOf(row.get("k")), ((Number) row.get("c")).longValue());
        }
        return result;
    }
}

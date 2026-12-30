package com.nexusiam.template.mail;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.template.entity.MailConfigEntity;
import com.nexusiam.template.mapper.MailConfigMapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 邮件发送配置：SMTP / SENDGRID / ALIYUN_DM / TENCENT_SES。
 * 密码与 API Key 用 DataCryptoService 加密存储，API 返回脱敏；含 Redis 限流与测试发送。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class MailConfigService {

    private static final String MASK = "******";
    public static final List<String> PROVIDERS = List.of("SMTP", "SENDGRID", "ALIYUN_DM", "TENCENT_SES");

    private final MailConfigMapper mailConfigMapper;
    private final DataCryptoService dataCryptoService;
    private final MailDispatchService mailDispatchService;
    private final AuditService auditService;
    private final StringRedisTemplate redisTemplate;

    @Data
    @Schema(description = "邮件配置保存请求，密码/API Key 传明文，落库前加密")
    public static class SaveRequest {
        private Long id;
        private String provider = "SMTP";
        private String host;
        private Integer port;
        private String username;
        @Schema(description = "SMTP 密码；服务商格式 AccessKeyId:AccessKeySecret")
        private String password;
        private Integer useSsl = 0;
        private Integer useStarttls = 1;
        @NotBlank
        private String fromAddress;
        private String fromName;
        private String replyTo;
        private String apiKey;
        private String apiEndpoint;
        private String region;
        private Integer dailyLimit = 0;
        private Integer ratePerMinute = 0;
        private Integer connectionTimeoutMs = 5000;
        private Integer readTimeoutMs = 10000;
        private Integer isDefault = 0;
    }

    public PageResult<Map<String, Object>> page(Long tenantId, PageQuery query) {
        IPage<MailConfigEntity> page = mailConfigMapper.selectPage(Page.of(query.getPageNum(), query.getPageSize()),
                new LambdaQueryWrapper<MailConfigEntity>()
                        .eq(MailConfigEntity::getTenantId, tenantId)
                        .orderByDesc(MailConfigEntity::getIsDefault)
                        .orderByDesc(MailConfigEntity::getId));
        List<Map<String, Object>> records = page.getRecords().stream().map(this::toVo).toList();
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    @Transactional
    public MailConfigEntity save(Long tenantId, SaveRequest request) {
        String provider = request.getProvider() == null ? "SMTP" : request.getProvider().toUpperCase();
        if (!PROVIDERS.contains(provider)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "不支持的邮件服务商: " + request.getProvider());
        }
        MailConfigEntity entity = request.getId() == null ? null : requireOwn(tenantId, request.getId());
        boolean create = entity == null;
        if (create) {
            entity = new MailConfigEntity();
            entity.setTenantId(tenantId);
        }
        entity.setProvider(provider);
        entity.setHost(request.getHost());
        entity.setPort(request.getPort());
        entity.setUsername(request.getUsername());
        if (request.getPassword() != null && !request.getPassword().isBlank() && !MASK.equals(request.getPassword())) {
            entity.setPasswordCipher(dataCryptoService.encrypt(tenantId, request.getPassword()));
        }
        entity.setUseSsl(request.getUseSsl());
        entity.setUseStarttls(request.getUseStarttls());
        entity.setFromAddress(request.getFromAddress().trim());
        entity.setFromName(request.getFromName());
        entity.setReplyTo(request.getReplyTo());
        if (request.getApiKey() != null && !request.getApiKey().isBlank() && !MASK.equals(request.getApiKey())) {
            entity.setApiKeyCipher(dataCryptoService.encrypt(tenantId, request.getApiKey()));
        }
        entity.setApiEndpoint(request.getApiEndpoint());
        entity.setRegion(request.getRegion());
        entity.setDailyLimit(request.getDailyLimit());
        entity.setRatePerMinute(request.getRatePerMinute());
        entity.setConnectionTimeoutMs(request.getConnectionTimeoutMs());
        entity.setReadTimeoutMs(request.getReadTimeoutMs());
        entity.setStatus("ACTIVE");
        if (request.getIsDefault() != null && request.getIsDefault() == 1) {
            mailConfigMapper.update(null, new com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper<MailConfigEntity>()
                    .eq(MailConfigEntity::getTenantId, tenantId)
                    .set(MailConfigEntity::getIsDefault, 0));
            entity.setIsDefault(1);
        } else if (create) {
            entity.setIsDefault(request.getIsDefault());
        }
        if (create) {
            mailConfigMapper.insert(entity);
        } else {
            mailConfigMapper.updateById(entity);
        }
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.CONFIG)
                .eventType(create ? "mail_config.create" : "mail_config.update")
                .action(create ? "mail_config.create" : "mail_config.update")
                .targetType("MAIL_CONFIG")
                .targetId(String.valueOf(entity.getId()))
                .targetName(entity.getProvider() + "/" + entity.getFromAddress())
                .build());
        return entity;
    }

    public void delete(Long tenantId, Long id) {
        MailConfigEntity entity = requireOwn(tenantId, id);
        mailConfigMapper.deleteById(id);
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.CONFIG)
                .eventType("mail_config.delete")
                .action("mail_config.delete")
                .targetType("MAIL_CONFIG")
                .targetId(String.valueOf(id))
                .build());
    }

    /** 默认配置解析：先租户级（is_default 优先），回退平台级（tenant_id=0）。 */
    public MailConfigEntity resolveDefault(Long tenantId) {
        MailConfigEntity config = selectDefault(tenantId);
        if (config == null && tenantId != null && tenantId != 0L) {
            config = selectDefault(0L);
        }
        return config;
    }

    private MailConfigEntity selectDefault(Long tenantId) {
        MailConfigEntity config = mailConfigMapper.selectOne(new LambdaQueryWrapper<MailConfigEntity>()
                .eq(MailConfigEntity::getTenantId, tenantId)
                .eq(MailConfigEntity::getStatus, "ACTIVE")
                .eq(MailConfigEntity::getIsDefault, 1)
                .last("LIMIT 1"));
        if (config == null) {
            config = mailConfigMapper.selectOne(new LambdaQueryWrapper<MailConfigEntity>()
                    .eq(MailConfigEntity::getTenantId, tenantId)
                    .eq(MailConfigEntity::getStatus, "ACTIVE")
                    .orderByDesc(MailConfigEntity::getId)
                    .last("LIMIT 1"));
        }
        return config;
    }

    public MailConfigEntity requireOwn(Long tenantId, Long id) {
        MailConfigEntity entity = mailConfigMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.CONFIG_NOT_FOUND, "邮件配置不存在");
        }
        if (!entity.getTenantId().equals(tenantId) && !SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN);
        }
        return entity;
    }

    public String decryptPassword(MailConfigEntity entity) {
        return entity.getPasswordCipher() == null ? null : dataCryptoService.decrypt(entity.getPasswordCipher());
    }

    public String decryptApiKey(MailConfigEntity entity) {
        return entity.getApiKeyCipher() == null ? null : dataCryptoService.decrypt(entity.getApiKeyCipher());
    }

    /** Redis 计数限流：每分钟速率 + 每日总量；超限抛 RATE_LIMITED。 */
    public void acquireQuota(MailConfigEntity config) {
        if (config == null) {
            return;
        }
        try {
            if (config.getRatePerMinute() != null && config.getRatePerMinute() > 0) {
                String minuteKey = "nxi:mail:rate:" + config.getId() + ":"
                        + LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMddHHmm"));
                Long count = redisTemplate.opsForValue().increment(minuteKey);
                if (count != null && count == 1L) {
                    redisTemplate.expire(minuteKey, Duration.ofSeconds(70));
                }
                if (count != null && count > config.getRatePerMinute()) {
                    throw new BizException(ErrorCode.RATE_LIMITED, "邮件发送超过每分钟速率限制");
                }
            }
            if (config.getDailyLimit() != null && config.getDailyLimit() > 0) {
                String dailyKey = "nxi:mail:daily:" + config.getId() + ":" + LocalDate.now();
                Long count = redisTemplate.opsForValue().increment(dailyKey);
                if (count != null && count == 1L) {
                    redisTemplate.expire(dailyKey, Duration.ofHours(30));
                }
                if (count != null && count > config.getDailyLimit()) {
                    throw new BizException(ErrorCode.RATE_LIMITED, "邮件发送超过每日总量限制");
                }
            }
        } catch (BizException e) {
            throw e;
        } catch (Exception e) {
            // Redis 不可用时降级放行，保证通知主链路可用
            log.warn("mail quota check degraded: {}", e.getMessage());
        }
    }

    /** 发送测试邮件并回写测试结果。 */
    public MailModels.SendOutcome test(Long tenantId, Long id, String toEmail) {
        MailConfigEntity config = requireOwn(tenantId, id);
        MailModels.MailMessage message = MailModels.MailMessage.builder()
                .to(List.of(toEmail))
                .subject("【NexusIAM】邮件通道测试 / Mail channel test")
                .html("<div style=\"font-family:Arial,sans-serif;font-size:14px;color:#111111;\">"
                        + "<p>这是一封来自 NexusIAM 的测试邮件。</p>"
                        + "<p>This is a test email from NexusIAM.</p>"
                        + "<p style=\"color:#999999;font-size:12px;\">发送时间: " + LocalDateTime.now() + "</p>"
                        + "</div>")
                .build();
        MailModels.SendOutcome outcome = mailDispatchService.send(config,
                decryptPassword(config), decryptApiKey(config), message);
        MailConfigEntity update = new MailConfigEntity();
        update.setId(config.getId());
        update.setLastTestAt(LocalDateTime.now());
        update.setLastTestResult(outcome.isSuccess() ? "SUCCESS" : "FAILED");
        mailConfigMapper.updateById(update);
        return outcome;
    }

    public Map<String, Object> toVo(MailConfigEntity entity) {
        Map<String, Object> vo = new LinkedHashMap<>();
        vo.put("id", entity.getId());
        vo.put("tenantId", entity.getTenantId());
        vo.put("provider", entity.getProvider());
        vo.put("host", entity.getHost());
        vo.put("port", entity.getPort());
        vo.put("username", entity.getUsername());
        vo.put("password", entity.getPasswordCipher() == null ? null : MASK);
        vo.put("apiKey", entity.getApiKeyCipher() == null ? null : MASK);
        vo.put("useSsl", entity.getUseSsl());
        vo.put("useStarttls", entity.getUseStarttls());
        vo.put("fromAddress", entity.getFromAddress());
        vo.put("fromName", entity.getFromName());
        vo.put("replyTo", entity.getReplyTo());
        vo.put("apiEndpoint", entity.getApiEndpoint());
        vo.put("region", entity.getRegion());
        vo.put("dailyLimit", entity.getDailyLimit());
        vo.put("ratePerMinute", entity.getRatePerMinute());
        vo.put("connectionTimeoutMs", entity.getConnectionTimeoutMs());
        vo.put("readTimeoutMs", entity.getReadTimeoutMs());
        vo.put("isDefault", entity.getIsDefault());
        vo.put("lastTestAt", entity.getLastTestAt());
        vo.put("lastTestResult", entity.getLastTestResult());
        vo.put("status", entity.getStatus());
        vo.put("updatedAt", entity.getUpdatedAt());
        return vo;
    }
}

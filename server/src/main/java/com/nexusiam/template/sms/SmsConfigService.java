package com.nexusiam.template.sms;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.template.entity.SmsConfigEntity;
import com.nexusiam.template.mail.MailModels;
import com.nexusiam.template.mapper.SmsConfigMapper;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 短信通道配置：ALIYUN / TENCENT / HUAWEI / CUSTOM。
 * AccessKey 与 Secret 用 DataCryptoService 加密，API 输出脱敏。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SmsConfigService {

    private static final String MASK = "******";

    /**
     * 对外声明的服务商清单直接引用 SPI 侧的常量：清单与真实实现同源，
     * 控制台不会给出「可选、可保存但无法下发」的服务商。
     */
    public static final List<String> PROVIDERS = SmsSenders.SmsDispatchService.DECLARED_PROVIDERS;

    private final SmsConfigMapper smsConfigMapper;
    private final DataCryptoService dataCryptoService;
    private final SmsSenders.SmsDispatchService smsDispatchService;
    private final AuditService auditService;

    @Data
    @Schema(description = "短信配置保存请求，AK/SK 传明文，落库前加密")
    public static class SaveRequest {
        private Long id;
        @NotBlank
        private String provider = "ALIYUN";
        @Schema(description = "AccessKeyId / SecretId")
        private String accessKey;
        @Schema(description = "AccessKeySecret / SecretKey")
        private String accessSecret;
        private String endpoint;
        private String region;
        private String signName;
        @Schema(description = "扩展参数：腾讯云必填 smsSdkAppId；华为云必填 from（短信签名通道号码），"
                + "可选 statusCallback / extend；自定义网关可选 bodyTemplate / headers / contentType / "
                + "accessKeyHeader / signature{algorithm,encoding,header,payload,prefix,timestampHeader,nonceHeader} / "
                + "response{codeField,successCode,messageField,idField}")
        private Map<String, Object> extra;
        private Integer isDefault = 0;
        private String status = "ACTIVE";
    }

    public PageResult<Map<String, Object>> page(Long tenantId, PageQuery query) {
        IPage<SmsConfigEntity> page = smsConfigMapper.selectPage(Page.of(query.getPageNum(), query.getPageSize()),
                new LambdaQueryWrapper<SmsConfigEntity>()
                        .eq(SmsConfigEntity::getTenantId, tenantId)
                        .orderByDesc(SmsConfigEntity::getIsDefault)
                        .orderByDesc(SmsConfigEntity::getId));
        List<Map<String, Object>> records = page.getRecords().stream().map(this::toVo).toList();
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    @Transactional
    public SmsConfigEntity save(Long tenantId, SaveRequest request) {
        String provider = request.getProvider() == null ? "ALIYUN" : request.getProvider().trim().toUpperCase();
        if (!PROVIDERS.contains(provider)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "不支持的短信服务商: " + request.getProvider());
        }
        if (!smsDispatchService.supports(provider)) {
            // 声明清单与实现清单同源，此处正常不会触发；保留该校验是为了让「删除某个发送实现」
            // 在保存配置时即被精确拒绝，而不是等到发送验证码时静默失败
            throw new BizException(ErrorCode.UNSUPPORTED,
                    "短信服务商 " + provider + " 没有可用的发送实现，配置无法保存；当前可用: "
                            + smsDispatchService.supportedProviders());
        }
        SmsConfigEntity entity = request.getId() == null ? null : requireOwn(tenantId, request.getId());
        boolean create = entity == null;
        if (create) {
            entity = new SmsConfigEntity();
            entity.setTenantId(tenantId);
        }
        entity.setProvider(provider);
        if (isSecret(request.getAccessKey())) {
            entity.setAccessKeyCipher(dataCryptoService.encrypt(tenantId, request.getAccessKey().trim()));
        }
        if (isSecret(request.getAccessSecret())) {
            entity.setAccessSecretCipher(dataCryptoService.encrypt(tenantId, request.getAccessSecret().trim()));
        }
        entity.setEndpoint(request.getEndpoint());
        entity.setRegion(request.getRegion());
        entity.setSignName(request.getSignName());
        // 必须在覆盖 entity.extra 之前读旧值：读接口把 extra 里的凭据脱敏成 ******，
        // 提交回来的 ****** 表示「这一项不修改」，需按库里存的原文补回
        Map<String, Object> storedExtra = JsonUtils.toMap(entity.getExtra());
        Map<String, Object> mergedExtra = request.getExtra() == null
                ? null : restoreMaskedExtra(request.getExtra(), storedExtra);
        entity.setExtra(mergedExtra == null || mergedExtra.isEmpty() ? null : JsonUtils.toJson(mergedExtra));
        entity.setStatus(request.getStatus() == null ? "ACTIVE" : request.getStatus().toUpperCase());
        if (request.getIsDefault() != null && request.getIsDefault() == 1) {
            smsConfigMapper.update(null, new com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper<SmsConfigEntity>()
                    .eq(SmsConfigEntity::getTenantId, tenantId)
                    .set(SmsConfigEntity::getIsDefault, 0));
            entity.setIsDefault(1);
        } else if (create) {
            entity.setIsDefault(request.getIsDefault() == null ? 0 : request.getIsDefault());
        }
        if (create) {
            smsConfigMapper.insert(entity);
        } else {
            smsConfigMapper.updateById(entity);
        }
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.CONFIG)
                .eventType(create ? "sms_config.create" : "sms_config.update")
                .action(create ? "sms_config.create" : "sms_config.update")
                .targetType("SMS_CONFIG")
                .targetId(String.valueOf(entity.getId()))
                .targetName(entity.getProvider() + "/" + entity.getSignName())
                .build());
        return entity;
    }

    @Transactional
    public void delete(Long tenantId, Long id) {
        SmsConfigEntity entity = requireOwn(tenantId, id);
        smsConfigMapper.deleteById(entity.getId());
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.CONFIG)
                .eventType("sms_config.delete")
                .action("sms_config.delete")
                .targetType("SMS_CONFIG")
                .targetId(String.valueOf(id))
                .build());
    }

    /** 默认配置解析：先租户级（is_default 优先），回退平台级（tenant_id=0）。 */
    public SmsConfigEntity resolveDefault(Long tenantId) {
        SmsConfigEntity config = selectDefault(tenantId);
        if (config == null && tenantId != null && tenantId != 0L) {
            config = selectDefault(0L);
        }
        return config;
    }

    private SmsConfigEntity selectDefault(Long tenantId) {
        if (tenantId == null) {
            return null;
        }
        SmsConfigEntity config = smsConfigMapper.selectOne(new LambdaQueryWrapper<SmsConfigEntity>()
                .eq(SmsConfigEntity::getTenantId, tenantId)
                .eq(SmsConfigEntity::getStatus, "ACTIVE")
                .eq(SmsConfigEntity::getIsDefault, 1)
                .last("LIMIT 1"));
        if (config == null) {
            config = smsConfigMapper.selectOne(new LambdaQueryWrapper<SmsConfigEntity>()
                    .eq(SmsConfigEntity::getTenantId, tenantId)
                    .eq(SmsConfigEntity::getStatus, "ACTIVE")
                    .orderByDesc(SmsConfigEntity::getId)
                    .last("LIMIT 1"));
        }
        return config;
    }

    public SmsConfigEntity requireOwn(Long tenantId, Long id) {
        SmsConfigEntity entity = smsConfigMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.CONFIG_NOT_FOUND, "短信配置不存在");
        }
        if (!entity.getTenantId().equals(tenantId) && !SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN);
        }
        return entity;
    }

    public String decryptAccessKey(SmsConfigEntity entity) {
        return entity == null || entity.getAccessKeyCipher() == null
                ? null : dataCryptoService.decrypt(entity.getAccessKeyCipher());
    }

    public String decryptAccessSecret(SmsConfigEntity entity) {
        return entity == null || entity.getAccessSecretCipher() == null
                ? null : dataCryptoService.decrypt(entity.getAccessSecretCipher());
    }

    /** 发送测试短信并返回结果。 */
    public MailModels.SendOutcome test(Long tenantId, Long id, String mobile, String content) {
        SmsConfigEntity config = requireOwn(tenantId, id);
        SmsSenders.SmsMessage message = SmsSenders.SmsMessage.builder()
                .mobile(mobile)
                .content(content == null ? "【NexusIAM】短信通道测试" : content)
                .signName(config.getSignName())
                .build();
        return smsDispatchService.send(config, decryptAccessKey(config), decryptAccessSecret(config), message);
    }

    public Map<String, Object> toVo(SmsConfigEntity entity) {
        Map<String, Object> vo = new LinkedHashMap<>();
        vo.put("id", entity.getId());
        vo.put("tenantId", entity.getTenantId());
        vo.put("provider", entity.getProvider());
        vo.put("accessKey", entity.getAccessKeyCipher() == null ? null : MASK);
        vo.put("accessSecret", entity.getAccessSecretCipher() == null ? null : MASK);
        vo.put("endpoint", entity.getEndpoint());
        vo.put("region", entity.getRegion());
        vo.put("signName", entity.getSignName());
        vo.put("extra", entity.getExtra() == null ? null : maskExtra(JsonUtils.toMap(entity.getExtra())));
        vo.put("isDefault", entity.getIsDefault());
        vo.put("status", entity.getStatus());
        vo.put("updatedAt", entity.getUpdatedAt());
        return vo;
    }

    private static boolean isSecret(String value) {
        return value != null && !value.isBlank() && !MASK.equals(value);
    }

    /** {@code extra.headers} 是自定义网关放静态令牌的地方，整个子树的值都是凭据。 */
    private static final String EXTRA_HEADERS = "headers";

    /** 键名归一化后含这些词的标量值视为静态凭据。 */
    private static final List<String> SECRET_KEY_HINTS =
            List.of(EXTRA_HEADERS, "token", "secret", "password", "credential", "apikey", "authorization");

    /**
     * 读接口返回前对 {@code extra} 脱敏。
     *
     * <p>{@code extra} 明文落库：其结构因服务商而异（腾讯要 smsSdkAppId、华为要 from、
     * 自定义网关要 bodyTemplate / signature / response），整列加密后发送实现无法按键取值。
     * 而 {@code SmsSenders.CustomHttpSmsSender} 的契约明确规定「需要鉴权请用 HMAC 签名
     * （SK 只作密钥）或 {@code extra.headers} 里的静态令牌」，即 {@code headers} 的值
     * 就是凭据。AK/SK 在同一个 VO 里已脱敏为 {@link #MASK}，若 extra 原样返回，
     * 只持有读权限的角色（例如审计员）即可取得网关令牌。</p>
     *
     * <p>脱敏规则：{@code headers} 子树下的每个标量值、以及键名归一化后含 token / secret /
     * password / credential / apikey / authorization 的标量值，一律换成 {@link #MASK}；
     * <b>键名保留</b>，管理员仍可看出配置了哪些请求头。smsSdkAppId、from、successCode 这类
     * 非凭据标量原样返回，脱敏后配置将不可用。</p>
     */
    private static Map<String, Object> maskExtra(Map<String, Object> extra) {
        Map<String, Object> masked = new LinkedHashMap<>();
        extra.forEach((key, value) -> masked.put(key, maskNode(key, value, false)));
        return masked;
    }

    /** {@code parentSecret} 为真表示本节点整体处于凭据位置（即 {@code extra.headers} 之下）。 */
    private static Object maskNode(String key, Object value, boolean parentSecret) {
        boolean secret = parentSecret || isSecretKey(key);
        if (value instanceof Map<?, ?> nested) {
            Map<String, Object> masked = new LinkedHashMap<>();
            nested.forEach((childKey, childValue) -> masked.put(String.valueOf(childKey),
                    maskNode(String.valueOf(childKey), childValue, secret)));
            return masked;
        }
        // 列表刻意不脱敏：文档化的 extra 契约里没有列表形态的凭据，而列表脱敏后无法可靠还原
        // （管理员可能增删或重排元素），按错位还原会写坏配置，后果比不脱敏更严重。
        if (value == null) {
            return null;
        }
        return secret ? MASK : value;
    }

    /**
     * 把 {@link #maskExtra} 脱敏的位置用库里存的旧值补回。
     *
     * <p>与 AK/SK 的 {@link #isSecret} 判定同源：提交上来的 {@code ******} 表示「这一项不修改」，
     * 不是「把密钥设成六个星号」。管理员从详情抽屉复制到编辑表单再保存时走的就是这条路径——
     * 缺少这一步，一次无关改动（例如只改状态）就会把网关令牌覆盖成 ******，短信立即无法下发。</p>
     *
     * <p>被管理员真正删除的键不会出现在提交里，因此也不会被补回，删除语义保持不变。</p>
     */
    private static Map<String, Object> restoreMaskedExtra(Map<String, Object> submitted,
                                                          Map<String, Object> stored) {
        Map<String, Object> merged = new LinkedHashMap<>();
        submitted.forEach((key, value) -> merged.put(key, restoreNode(value, stored.get(key))));
        return merged;
    }

    private static Object restoreNode(Object submitted, Object stored) {
        if (submitted instanceof Map<?, ?> nested) {
            Map<String, Object> storedMap = JsonUtils.toMap(stored);
            Map<String, Object> merged = new LinkedHashMap<>();
            nested.forEach((childKey, childValue) -> merged.put(String.valueOf(childKey),
                    restoreNode(childValue, storedMap.get(String.valueOf(childKey)))));
            return merged;
        }
        return MASK.equals(submitted) ? stored : submitted;
    }

    private static boolean isSecretKey(String key) {
        if (key == null) {
            return false;
        }
        String normalized = key.toLowerCase().replace("_", "").replace("-", "");
        return SECRET_KEY_HINTS.stream().anyMatch(normalized::contains);
    }
}

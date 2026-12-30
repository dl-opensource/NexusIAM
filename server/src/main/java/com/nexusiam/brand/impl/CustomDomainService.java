package com.nexusiam.brand.impl;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.app.support.SecretMasking;
import com.nexusiam.brand.impl.dto.CertUploadRequest;
import com.nexusiam.brand.impl.dto.CustomDomainRequest;
import com.nexusiam.brand.impl.entity.CustomDomainEntity;
import com.nexusiam.brand.impl.mapper.CustomDomainMapper;
import com.nexusiam.brand.impl.system.SystemConfigService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.crypto.DataCryptoService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 自定义域名：CRUD、CNAME 校验目标下发、DNS TXT verify_token 校验、证书上传（私钥加密存储）、
 * 证书取回、有效期提醒。
 *
 * <p>平台进程不终结 TLS，证书由部署里的 nginx 持有。因此这里的证书能力是
 * 「加密留档 + 有效期跟踪 + 到期提醒 + 取回 PEM」，不是自动签发或自动装载：
 * {@code ssl_mode} 只有 MANUAL / NONE 两个真实取值，ACME 没有实现。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CustomDomainService {

    private static final String VERIFY_RECORD_PREFIX = "_nexusiam-verify.";

    private final CustomDomainMapper domainMapper;
    private final DataCryptoService dataCryptoService;
    private final AuditService auditService;
    private final SystemConfigService systemConfigService;

    @Value("${nexusiam.base-url:http://localhost:8080}")
    private String baseUrl;

    public PageResult<Map<String, Object>> page(Long tenantId, PageQuery query) {
        IPage<CustomDomainEntity> page = domainMapper.selectPage(Page.of(query.getPageNum(), query.getPageSize()),
                new LambdaQueryWrapper<CustomDomainEntity>()
                        .eq(CustomDomainEntity::getTenantId, tenantId)
                        .like(query.getKeyword() != null, CustomDomainEntity::getDomain, query.getKeyword())
                        .orderByDesc(CustomDomainEntity::getId));
        List<Map<String, Object>> records = page.getRecords().stream().map(this::toVo).toList();
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public CustomDomainEntity create(Long tenantId, CustomDomainRequest request) {
        String domain = request.getDomain().trim().toLowerCase();
        Long exists = domainMapper.selectCount(new LambdaQueryWrapper<CustomDomainEntity>()
                .eq(CustomDomainEntity::getDomain, domain));
        if (exists != null && exists > 0) {
            throw new BizException(ErrorCode.CONFLICT, "域名已被占用: " + domain);
        }
        CustomDomainEntity entity = new CustomDomainEntity();
        entity.setTenantId(tenantId);
        entity.setDomain(domain);
        entity.setPurpose(request.getPurpose() == null ? "LOGIN" : request.getPurpose().toUpperCase());
        entity.setSslMode(request.getSslMode() == null ? "MANUAL" : request.getSslMode().toUpperCase());
        entity.setVerifyToken(CodecUtils.randomToken(32));
        entity.setCnameTarget(cnameTarget());
        entity.setVerified(0);
        entity.setIsPrimary(request.getIsPrimary() == null ? 0 : request.getIsPrimary());
        entity.setStatus("PENDING");
        domainMapper.insert(entity);
        audit(tenantId, "custom_domain.create", entity);
        return entity;
    }

    /** DNS 校验所需信息下发：CNAME 目标 + TXT 记录名 + 期望值。 */
    public Map<String, Object> verifyInfo(Long tenantId, Long id) {
        CustomDomainEntity entity = require(tenantId, id);
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("domain", entity.getDomain());
        info.put("cnameTarget", entity.getCnameTarget());
        info.put("txtRecordName", VERIFY_RECORD_PREFIX + entity.getDomain());
        info.put("txtRecordValue", entity.getVerifyToken());
        info.put("verified", entity.getVerified() == 1);
        return info;
    }

    /** 执行 DNS TXT 校验；平台级 system config domain.verify.skip=true 时跳过 DNS 直接通过（联调用）。 */
    public Map<String, Object> verify(Long tenantId, Long id) {
        CustomDomainEntity entity = require(tenantId, id);
        /*
         * 这个开关必须读平台租户，不能读调用方自己的租户。SystemConfigController 允许持有
         * system:write 的租户管理员写本租户配置，按调用方租户读就等于把「免 DNS 校验」交给
         * 每个租户自己开：开完之后任意域名都能免校验通过并置成 ACTIVE，登录页随之挂到那个
         * 域名上——一次自助的域名劫持。
         */
        boolean skip = systemConfigService.getBoolean(TenantContext.PLATFORM_TENANT_ID, "domain.verify.skip", false);
        boolean passed = skip || dnsTxtContains(VERIFY_RECORD_PREFIX + entity.getDomain(), entity.getVerifyToken());
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("domain", entity.getDomain());
        result.put("passed", passed);
        if (passed) {
            entity.setVerified(1);
            entity.setVerifiedAt(LocalDateTime.now());
            if ("PENDING".equals(entity.getStatus()) || "DISABLED".equals(entity.getStatus())) {
                entity.setStatus("ACTIVE");
            }
            domainMapper.updateById(entity);
            audit(tenantId, "custom_domain.verify", entity);
        } else {
            result.put("message", "未检测到 TXT 记录或值不匹配，请确认 DNS 已生效（TTL 可能有延迟）");
        }
        return result;
    }

    private boolean dnsTxtContains(String name, String expected) {
        try {
            java.util.Hashtable<String, String> env = new java.util.Hashtable<>();
            env.put("java.naming.factory.initial", "com.sun.jndi.dns.DnsContextFactory");
            javax.naming.directory.DirContext ctx = new javax.naming.directory.InitialDirContext(env);
            try {
                javax.naming.directory.Attributes attrs = ctx.getAttributes(name, new String[]{"TXT"});
                javax.naming.directory.Attribute txt = attrs.get("TXT");
                if (txt == null) {
                    return false;
                }
                for (int i = 0; i < txt.size(); i++) {
                    String value = String.valueOf(txt.get(i)).replace("\"", "");
                    if (value.contains(expected)) {
                        return true;
                    }
                }
                return false;
            } finally {
                ctx.close();
            }
        } catch (Exception e) {
            log.warn("dns txt lookup failed for {}: {}", name, e.getMessage());
            return false;
        }
    }

    /** 上传证书，私钥用 DataCryptoService 加密存储，同时解析有效期。 */
    public Map<String, Object> uploadCert(Long tenantId, Long id, CertUploadRequest request) {
        CustomDomainEntity entity = require(tenantId, id);
        try {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) factory.generateCertificate(
                    new ByteArrayInputStream(request.getCertificatePem().getBytes(StandardCharsets.UTF_8)));
            entity.setCertificatePem(request.getCertificatePem());
            // 按域名归属租户的 DEK 加密，而不是调用方租户：平台管理员代租户上传时，
            // 用平台 DEK 会把该租户的私钥挂到平台密钥生命周期上
            entity.setPrivateKeyCipher(dataCryptoService.encrypt(entity.getTenantId(), request.getPrivateKeyPem()));
            entity.setCertNotBefore(toLocal(cert.getNotBefore().toInstant()));
            entity.setCertNotAfter(toLocal(cert.getNotAfter().toInstant()));
            entity.setSslMode("MANUAL");
            domainMapper.updateById(entity);
            audit(tenantId, "custom_domain.upload_cert", entity);
            return Map.of("notBefore", String.valueOf(entity.getCertNotBefore()),
                    "notAfter", String.valueOf(entity.getCertNotAfter()),
                    "subject", cert.getSubjectX500Principal().getName());
        } catch (BizException e) {
            throw e;
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "证书解析失败: " + e.getMessage(), e);
        }
    }

    /**
     * 取回已上传的证书链与私钥明文，供运维装到真正的 TLS 终结点上。
     *
     * <p><b>为什么必须有这条通道。</b>平台进程自己不终结 TLS —— 部署里由 nginx 持有证书
     * （见 {@code docs/DEPLOYMENT.md} 的反代配置）。所以「上传证书」在这里的意义是
     * 加密留档 + 有效期跟踪 + 到期提醒，而证书要真正生效，必须由运维取回 PEM 装进 nginx。
     * 没有取回通道时上传就是只进不出的黑洞：界面显示「有效」，线上却还在用旧证书。</p>
     *
     * <p>明文只出现在本次响应里，审计只落私钥指纹、绝不落 PEM 原文。权限与上传同级
     * （{@code custom-domain:write}），只读权限拿不到私钥。</p>
     */
    public Map<String, Object> revealCert(Long tenantId, Long id) {
        CustomDomainEntity entity = require(tenantId, id);
        String certificatePem = entity.getCertificatePem();
        String privateKeyCipher = entity.getPrivateKeyCipher();
        if (certificatePem == null || certificatePem.isBlank()
                || privateKeyCipher == null || privateKeyCipher.isBlank()) {
            throw new BizException(ErrorCode.NOT_FOUND, "该域名尚未上传证书与私钥");
        }
        // 解密按密文里的 keyId 找 DEK，与调用方租户无关：平台管理员跨租户取回也能解开
        String privateKeyPem = dataCryptoService.decrypt(privateKeyCipher);
        auditService.record(AuditEvent.builder()
                .tenantId(entity.getTenantId())
                .category(AuditCategory.BRAND)
                .eventType("custom_domain.reveal_cert")
                .action("custom_domain.reveal_cert")
                .result(AuditResult.SUCCESS)
                .severity(AuditSeverity.WARN)
                .targetType("CUSTOM_DOMAIN")
                .targetId(String.valueOf(entity.getId()))
                .targetName(entity.getDomain())
                .detail(Map.of("privateKeyFingerprint", SecretMasking.fingerprint(privateKeyPem)))
                .build());
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("domain", entity.getDomain());
        result.put("certificatePem", certificatePem);
        result.put("privateKeyPem", privateKeyPem);
        result.put("notBefore", entity.getCertNotBefore());
        result.put("notAfter", entity.getCertNotAfter());
        result.put("certState", certState(entity));
        return result;
    }

    public void update(Long tenantId, Long id, CustomDomainRequest request) {
        CustomDomainEntity entity = require(tenantId, id);
        if (request.getPurpose() != null) {
            entity.setPurpose(request.getPurpose().toUpperCase());
        }
        if (request.getSslMode() != null) {
            entity.setSslMode(request.getSslMode().toUpperCase());
        }
        if (request.getIsPrimary() != null && request.getIsPrimary() == 1) {
            setPrimary(tenantId, entity);
        }
        domainMapper.updateById(entity);
        audit(tenantId, "custom_domain.update", entity);
    }

    public void setPrimary(Long tenantId, CustomDomainEntity entity) {
        domainMapper.update(null, new LambdaUpdateWrapper<CustomDomainEntity>()
                .eq(CustomDomainEntity::getTenantId, tenantId)
                .set(CustomDomainEntity::getIsPrimary, 0));
        entity.setIsPrimary(1);
    }

    public void delete(Long tenantId, Long id) {
        CustomDomainEntity entity = require(tenantId, id);
        domainMapper.deleteById(id);
        audit(tenantId, "custom_domain.delete", entity);
    }

    /** 按域名反查已校验租户，host 可带端口。 */
    public CustomDomainEntity findVerifiedByHost(String host) {
        if (host == null || host.isBlank()) {
            return null;
        }
        String domain = host.trim().toLowerCase();
        int colon = domain.indexOf(':');
        if (colon > 0) {
            domain = domain.substring(0, colon);
        }
        return domainMapper.selectOne(new LambdaQueryWrapper<CustomDomainEntity>()
                .eq(CustomDomainEntity::getDomain, domain)
                .eq(CustomDomainEntity::getVerified, 1)
                .in(CustomDomainEntity::getStatus, List.of("ACTIVE", "PENDING"))
                .orderByDesc(CustomDomainEntity::getIsPrimary)
                .last("LIMIT 1"));
    }

    public CustomDomainEntity require(Long tenantId, Long id) {
        CustomDomainEntity entity = domainMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "域名不存在");
        }
        if (!entity.getTenantId().equals(tenantId) && !SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN);
        }
        return entity;
    }

    public Map<String, Object> toVo(CustomDomainEntity entity) {
        Map<String, Object> vo = new LinkedHashMap<>();
        vo.put("id", entity.getId());
        vo.put("tenantId", entity.getTenantId());
        vo.put("domain", entity.getDomain());
        vo.put("purpose", entity.getPurpose());
        vo.put("sslMode", entity.getSslMode());
        vo.put("cnameTarget", entity.getCnameTarget());
        vo.put("verifyToken", entity.getVerifyToken());
        vo.put("verified", entity.getVerified() == 1);
        vo.put("verifiedAt", entity.getVerifiedAt());
        vo.put("isPrimary", entity.getIsPrimary());
        vo.put("certNotBefore", entity.getCertNotBefore());
        vo.put("certNotAfter", entity.getCertNotAfter());
        vo.put("hasCertificate", entity.getCertificatePem() != null && !entity.getCertificatePem().isBlank());
        vo.put("status", effectiveStatus(entity));
        vo.put("certState", certState(entity));
        vo.put("createdAt", entity.getCreatedAt());
        return vo;
    }

    private String effectiveStatus(CustomDomainEntity entity) {
        if (entity.getCertNotAfter() != null && entity.getCertNotAfter().isBefore(LocalDateTime.now())) {
            return "EXPIRED";
        }
        return entity.getStatus();
    }

    /** 证书有效期提醒状态：NONE/VALID/EXPIRING_SOON/EXPIRED（30 天内到期为 EXPIRING_SOON）。 */
    private String certState(CustomDomainEntity entity) {
        LocalDateTime notAfter = entity.getCertNotAfter();
        if (notAfter == null) {
            return "NONE";
        }
        LocalDateTime now = LocalDateTime.now();
        if (notAfter.isBefore(now)) {
            return "EXPIRED";
        }
        if (notAfter.isBefore(now.plusDays(30))) {
            return "EXPIRING_SOON";
        }
        return "VALID";
    }

    private String cnameTarget() {
        String configured = systemConfigService.getString(0L, "domain.cname.target", null);
        if (configured != null && !configured.isBlank()) {
            return configured;
        }
        try {
            return URI.create(baseUrl).getHost();
        } catch (Exception e) {
            return "localhost";
        }
    }

    private LocalDateTime toLocal(java.time.Instant instant) {
        return LocalDateTime.ofInstant(instant, ZoneId.systemDefault());
    }

    private void audit(Long tenantId, String action, CustomDomainEntity entity) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.BRAND)
                .eventType(action)
                .action(action)
                .targetType("CUSTOM_DOMAIN")
                .targetId(String.valueOf(entity.getId()))
                .targetName(entity.getDomain())
                .build());
    }

    /** 校验通过后才允许绑定生效，未校验域名解析品牌时抛此错误供上层提示。 */
    public void requireVerified(CustomDomainEntity entity) {
        if (entity == null || entity.getVerified() != 1) {
            throw new BizException(ErrorCode.DOMAIN_NOT_VERIFIED, "域名尚未完成校验");
        }
    }
}

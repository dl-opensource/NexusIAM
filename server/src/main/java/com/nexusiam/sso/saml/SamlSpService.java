package com.nexusiam.sso.saml;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.app.service.SigningKeyService;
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
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * SAML SP 注册表管理。
 *
 * <p>租户拦截器未启用，本类每一条查询都显式带 tenant_id；协议层按 entityID 反查时
 * 若上下文没有租户，则退化为全局唯一性判定，命中多条直接拒绝（避免跨租户串数据）。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SamlSpService {

    private static final Set<String> STATUSES = Set.of(SamlSpEntity.STATUS_ACTIVE, SamlSpEntity.STATUS_DISABLED);
    private static final Set<String> SLO_BINDINGS = Set.of(SamlSpEntity.BINDING_POST, "REDIRECT");
    private static final int MAX_ATTRIBUTE_MAPPING = 64;
    private static final int MAX_ATTRIBUTE_NAME = 255;
    private static final String TARGET_TYPE = "SAML_SP";

    private final SamlSpMapper samlSpMapper;
    private final SigningKeyService signingKeyService;
    private final SamlSigningKeyResolver signingKeyResolver;
    private final SamlIdpEndpoints endpoints;
    private final TenantResolver tenantResolver;
    private final AuditService auditService;

    // ============================================================== 查询

    public PageResult<SamlSpVO> page(SamlSpQuery query) {
        SamlSpQuery condition = query == null ? new SamlSpQuery() : query;
        long tenantId = resolveTenantScope(condition.getTenantId());
        String keyword = SamlXmlSupport.emptyToNull(condition.getKeyword());
        LambdaQueryWrapper<SamlSpEntity> wrapper = new LambdaQueryWrapper<SamlSpEntity>()
                .eq(SamlSpEntity::getTenantId, tenantId)
                .eq(SamlXmlSupport.hasText(condition.getEntityId()), SamlSpEntity::getEntityId,
                        trim(condition.getEntityId()))
                .eq(SamlXmlSupport.hasText(condition.getAcsBinding()), SamlSpEntity::getAcsBinding,
                        upper(condition.getAcsBinding()))
                .eq(SamlXmlSupport.hasText(condition.getNameIdFormat()), SamlSpEntity::getNameIdFormat,
                        trim(condition.getNameIdFormat()))
                .eq(SamlXmlSupport.hasText(condition.getStatus()), SamlSpEntity::getStatus,
                        upper(condition.getStatus()))
                .and(keyword != null, w -> w.like(SamlSpEntity::getName, keyword)
                        .or().like(SamlSpEntity::getEntityId, keyword)
                        .or().like(SamlSpEntity::getAcsUrl, keyword))
                .orderByDesc(SamlSpEntity::getId);
        IPage<SamlSpEntity> page = samlSpMapper.selectPage(
                Page.of(condition.getPageNum(), condition.getPageSize()), wrapper);
        List<SamlSpVO> records = page.getRecords().stream().map(e -> toVO(e, false)).toList();
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public SamlSpVO get(Long id) {
        return toVO(requireOwned(id), true);
    }

    // ============================================================== 写入

    @Transactional(rollbackFor = Exception.class)
    public SamlSpVO create(SamlSpUpsertRequest request) {
        long tenantId = currentTenant();
        SamlSpEntity entity = SamlSpEntity.builder().tenantId(tenantId).build();
        apply(request, entity, tenantId, null);
        samlSpMapper.insert(entity);
        audit("saml.sp.created", entity, AuditResult.SUCCESS, null, null);
        return toVO(entity, true);
    }

    @Transactional(rollbackFor = Exception.class)
    public SamlSpVO update(Long id, SamlSpUpsertRequest request) {
        SamlSpEntity existing = requireOwned(id);
        String before = snapshot(existing);
        apply(request, existing, existing.getTenantId(), id);
        persistUpdate(existing);
        SamlSpEntity fresh = requireOwned(id);
        audit("saml.sp.updated", fresh, AuditResult.SUCCESS, before, snapshot(fresh));
        return toVO(fresh, true);
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(Long id) {
        SamlSpEntity existing = requireOwned(id);
        // uk_saml_entity 是 (tenant_id, entity_id, deleted) 三列唯一键：逻辑删除只把 deleted 置 1，
        // 同一个 entityID 的 SP 删到第二次就会和第一条墓碑行撞唯一键，报 500。
        // 所以删除前先把 entity_id 改写成墓碑值，历史行仍可追溯。
        samlSpMapper.update(null, new LambdaUpdateWrapper<SamlSpEntity>()
                .eq(SamlSpEntity::getId, id)
                .eq(SamlSpEntity::getTenantId, existing.getTenantId())
                .set(SamlSpEntity::getEntityId, tombstoneEntityId(existing))
                .set(SamlSpEntity::getUpdatedAt, java.time.LocalDateTime.now()));
        samlSpMapper.deleteById(id);
        audit("saml.sp.deleted", existing, AuditResult.SUCCESS, snapshot(existing), null);
    }

    /** entity_id 是 VARCHAR(255)，墓碑后缀留足空间，超长就截断。 */
    private static String tombstoneEntityId(SamlSpEntity entity) {
        String suffix = "#deleted#" + entity.getId();
        String base = entity.getEntityId() == null ? "" : entity.getEntityId();
        int max = 255 - suffix.length();
        return (base.length() > max ? base.substring(0, max) : base) + suffix;
    }

    // ============================================================== 元数据解析

    /**
     * 解析上传的 SP 元数据并按需回填配置。这是建 SP 的推荐路径：
     * entityID / ACS / SLO / 证书全部来自 SP 自己签发的元数据，比手填可靠。
     */
    @Transactional(rollbackFor = Exception.class)
    public SamlSpMetadataVO parseMetadata(Long id, SamlSpMetadataParseRequest request) {
        SamlSpEntity entity = requireOwned(id);
        SamlSpMetadataParser.ParsedMetadata parsed = SamlSpMetadataParser.parse(request.getXml());
        boolean apply = request.getApply() == null || request.getApply();

        SamlSpMetadataVO.SamlSpMetadataVOBuilder vo = SamlSpMetadataVO.builder()
                .entityId(parsed.entityId())
                .acsUrl(parsed.acsUrl())
                .acsBinding(parsed.acsBinding())
                .sloUrl(parsed.sloUrl())
                .sloBinding(parsed.sloBinding())
                .nameIdFormat(parsed.nameIdFormat())
                .nameIdFormats(parsed.nameIdFormats())
                .certificatePem(parsed.certificatePem())
                .encryptionCertificatePem(parsed.encryptionCertificatePem())
                .wantAuthnRequestsSigned(parsed.wantAuthnRequestsSigned())
                .applied(apply);

        if (!apply) {
            return vo.build();
        }

        String before = snapshot(entity);
        entity.setSpMetadata(request.getXml());
        entity.setEntityId(parsed.entityId());
        entity.setAcsUrl(parsed.acsUrl());
        entity.setAcsBinding(parsed.acsBinding());
        if (SamlXmlSupport.hasText(parsed.sloUrl())) {
            entity.setSloUrl(parsed.sloUrl());
            entity.setSloBinding(parsed.sloBinding() == null ? SamlSpEntity.BINDING_POST : parsed.sloBinding());
        }
        entity.setNameIdFormat(parsed.nameIdFormat());
        if (SamlXmlSupport.hasText(parsed.certificatePem())) {
            entity.setSpCertificate(parsed.certificatePem());
        }
        // 加密证书与签名证书分两发的 SP 只能在这里拿到，手填很容易错贴成签名证书
        if (SamlXmlSupport.hasText(parsed.encryptionCertificatePem())) {
            entity.setEncryptionCertificatePem(parsed.encryptionCertificatePem());
        }
        if (parsed.wantAuthnRequestsSigned() != null) {
            entity.setWantAuthnRequestsSigned(parsed.wantAuthnRequestsSigned() ? 1 : 0);
        }
        // 元数据里带了证书才谈得上验签；开了强制验签但拿不到证书必须报错而不是静默放行
        validateForProtocol(entity);
        requireUniqueEntityId(entity.getTenantId(), entity.getEntityId(), entity.getId());
        persistUpdate(entity);

        SamlSpEntity fresh = requireOwned(id);
        audit("saml.sp.metadata_applied", fresh, AuditResult.SUCCESS, before, snapshot(fresh));
        return vo.sp(toVO(fresh, true)).build();
    }

    // ============================================================== 协议层查询

    /**
     * 按 entityID 定位 SP。
     *
     * <p>tenantId 非空且非平台租户时严格按租户过滤；否则在全表按 entityID 检索，
     * 命中恰好一条才返回，命中多条说明 entityID 冲突，必须拒绝而不是任选一条。</p>
     */
    public SamlSpEntity findByEntityId(Long tenantId, String entityId) {
        String normalized = trim(entityId);
        if (normalized == null) {
            return null;
        }
        if (tenantId != null && tenantId != TenantContext.PLATFORM_TENANT_ID) {
            return samlSpMapper.selectOne(new LambdaQueryWrapper<SamlSpEntity>()
                    .eq(SamlSpEntity::getTenantId, tenantId)
                    .eq(SamlSpEntity::getEntityId, normalized)
                    .last("LIMIT 1"));
        }
        List<SamlSpEntity> candidates = samlSpMapper.selectList(new LambdaQueryWrapper<SamlSpEntity>()
                .eq(SamlSpEntity::getEntityId, normalized));
        if (candidates.isEmpty()) {
            return null;
        }
        if (candidates.size() > 1) {
            List<SamlSpEntity> active = candidates.stream().filter(SamlSpEntity::isActive).toList();
            if (active.size() == 1) {
                return active.get(0);
            }
            throw new BizException(ErrorCode.SAML_SP_NOT_FOUND,
                    "entityID " + normalized + " 在多个租户下重复注册，请使用租户级端点 /saml2/{tenantCode}/sso");
        }
        return candidates.get(0);
    }

    public SamlSpEntity requireActiveByEntityId(Long tenantId, String entityId) {
        SamlSpEntity entity = findByEntityId(tenantId, entityId);
        if (entity == null) {
            throw new BizException(ErrorCode.SAML_SP_NOT_FOUND, "未注册的 SAML SP: " + trim(entityId));
        }
        if (!entity.isActive()) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "SAML SP 已停用，拒绝签发断言: " + entity.getEntityId());
        }
        return entity;
    }

    public SamlSpEntity requireActive(Long id) {
        SamlSpEntity entity = requireOwned(id);
        if (!entity.isActive()) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "SAML SP 已停用: " + entity.getEntityId());
        }
        return entity;
    }

    // ============================================================== 校验

    private void apply(SamlSpUpsertRequest request, SamlSpEntity entity, long tenantId, Long selfId) {
        entity.setTenantId(tenantId);
        entity.setEntityId(requireNonBlank(request.getEntityId(), "entityId", 255));
        entity.setName(requireNonBlank(request.getName(), "name", 128));
        entity.setAcsUrl(requireEndpointUrl(request.getAcsUrl(), "acsUrl"));
        entity.setAcsBinding(normalizeAcsBinding(request.getAcsBinding()));
        entity.setSloUrl(optionalEndpointUrl(request.getSloUrl(), "sloUrl"));
        entity.setSloBinding(normalizeSloBinding(request.getSloBinding(), entity.getSloUrl()));
        entity.setSpMetadata(optionalArchive(request.getSpMetadata(), "spMetadata"));
        entity.setSpCertificate(optionalCertificate(request.getSpCertificate()));
        entity.setEncryptionCertificatePem(optionalCertificate(request.getEncryptionCertificate()));
        entity.setNameIdFormat(normalizeNameIdFormat(request.getNameIdFormat()));
        entity.setSignAssertion(flag(request.getSignAssertion(), true));
        entity.setSignResponse(flag(request.getSignResponse(), false));
        entity.setEncryptAssertion(flag(request.getEncryptAssertion(), false));
        entity.setWantAuthnRequestsSigned(flag(request.getWantAuthnRequestsSigned(), false));
        entity.setForceAuthn(flag(request.getForceAuthn(), false));
        entity.setAttributeMapping(JsonUtils.toJson(normalizeAttributeMapping(request.getAttributeMapping())));
        entity.setDefaultRelayState(optionalRelayState(request.getDefaultRelayState()));
        entity.setSigningKeyId(normalizeSigningKey(request.getSigningKeyId(), tenantId));
        entity.setStatus(normalizeStatus(request.getStatus()));
        if (entity.getDeleted() == null) {
            entity.setDeleted(0);
        }
        requireUniqueEntityId(tenantId, entity.getEntityId(), selfId);
        validateForProtocol(entity);
    }

    /** 协议可用性校验：签名、验签、加密三项配置必须自洽。 */
    private void validateForProtocol(SamlSpEntity entity) {
        if (!entity.signAssertionEnabled() && !entity.signResponseEnabled()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "signAssertion 与 signResponse 不能同时关闭：未签名的断言任何拿到它的人都能重放");
        }
        if (entity.encryptAssertionEnabled()) {
            /*
             * 加密用的是 SP 的公钥：没有证书就无法封装对称密钥，下发时只能失败。
             * 在此处指明缺失项，避免管理员在 SP 侧对着「unable to decrypt」推断原因。
             * 取的是 assertionEncryptionCertificate()，与签发时用的是同一个方法。
             */
            String certificate = entity.assertionEncryptionCertificate();
            if (!SamlXmlSupport.hasText(certificate)) {
                throw new BizException(ErrorCode.VALIDATION_FAILED,
                        "开启断言加密（encryptAssertion）必须同时提供 SP 证书："
                                + "断言要用 SP 的公钥加密，可填 encryptionCertificate 或 spCertificate");
            }
            // 算法可用性提前验：EC 证书走不了 RSA-OAEP，保存时就拒，不拖到第一次登录
            SamlCertificateSupport.encryptionPublicKey(SamlCertificateSupport.parse(certificate));
        }
        if (entity.wantSignedAuthnRequests() && !SamlXmlSupport.hasText(entity.getSpCertificate())) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "开启「强制校验 AuthnRequest 签名」必须同时提供 SP 证书（spCertificate），否则无法验签");
        }
    }

    /**
     * 显式写入所有可变列。
     *
     * <p>MyBatis-Plus 全局配置是 NOT_NULL 字段策略，用 updateById 时 null 字段会被跳过，
     * 管理员就永远清不掉 sloUrl / spCertificate / defaultRelayState / signingKeyId。
     * 同时 wrapper 更新不会触发 MetaObjectHandler 的 updateFill，所以 updatedAt 要自己写。</p>
     */
    private void persistUpdate(SamlSpEntity entity) {
        samlSpMapper.update(null, new LambdaUpdateWrapper<SamlSpEntity>()
                .eq(SamlSpEntity::getId, entity.getId())
                .eq(SamlSpEntity::getTenantId, entity.getTenantId())
                .set(SamlSpEntity::getEntityId, entity.getEntityId())
                .set(SamlSpEntity::getName, entity.getName())
                .set(SamlSpEntity::getAcsUrl, entity.getAcsUrl())
                .set(SamlSpEntity::getAcsBinding, entity.getAcsBinding())
                .set(SamlSpEntity::getSloUrl, entity.getSloUrl())
                .set(SamlSpEntity::getSloBinding, entity.getSloBinding())
                .set(SamlSpEntity::getSpMetadata, entity.getSpMetadata())
                .set(SamlSpEntity::getSpCertificate, entity.getSpCertificate())
                .set(SamlSpEntity::getEncryptionCertificatePem, entity.getEncryptionCertificatePem())
                .set(SamlSpEntity::getNameIdFormat, entity.getNameIdFormat())
                .set(SamlSpEntity::getSignAssertion, entity.getSignAssertion())
                .set(SamlSpEntity::getSignResponse, entity.getSignResponse())
                .set(SamlSpEntity::getEncryptAssertion, entity.getEncryptAssertion())
                .set(SamlSpEntity::getWantAuthnRequestsSigned, entity.getWantAuthnRequestsSigned())
                .set(SamlSpEntity::getForceAuthn, entity.getForceAuthn())
                .set(SamlSpEntity::getAttributeMapping, entity.getAttributeMapping())
                .set(SamlSpEntity::getDefaultRelayState, entity.getDefaultRelayState())
                .set(SamlSpEntity::getSigningKeyId, entity.getSigningKeyId())
                .set(SamlSpEntity::getStatus, entity.getStatus())
                .set(SamlSpEntity::getUpdatedAt, java.time.LocalDateTime.now()));
    }

    private void requireUniqueEntityId(long tenantId, String entityId, Long selfId) {
        Long count = samlSpMapper.selectCount(new LambdaQueryWrapper<SamlSpEntity>()
                .eq(SamlSpEntity::getTenantId, tenantId)
                .eq(SamlSpEntity::getEntityId, entityId)
                .ne(selfId != null, SamlSpEntity::getId, selfId));
        if (count != null && count > 0) {
            throw new BizException(ErrorCode.CONFLICT, "该租户下已存在相同 entityID 的 SP: " + entityId);
        }
    }

    private String normalizeAcsBinding(String raw) {
        String value = upper(raw);
        if (value == null) {
            return SamlSpEntity.BINDING_POST;
        }
        if (SamlSpEntity.BINDING_ARTIFACT.equals(value)) {
            throw new BizException(ErrorCode.UNSUPPORTED,
                    "Artifact 绑定需要 IdP 提供 ArtifactResolutionService（SOAP 端点）与 artifact 存储，"
                            + "当前版本未实现，请选择 POST 绑定");
        }
        if (!SamlSpEntity.BINDING_POST.equals(value)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "acsBinding 仅支持 POST（当前版本未实现 ARTIFACT 解析）");
        }
        return value;
    }

    private String normalizeSloBinding(String raw, String sloUrl) {
        if (sloUrl == null) {
            return SamlSpEntity.BINDING_POST;
        }
        String value = upper(raw);
        if (value == null) {
            return SamlSpEntity.BINDING_POST;
        }
        if (!SLO_BINDINGS.contains(value)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "sloBinding 仅支持 POST / REDIRECT");
        }
        return value;
    }

    private String normalizeNameIdFormat(String raw) {
        String value = trim(raw);
        if (value == null) {
            return SamlConstants.NAMEID_UNSPECIFIED;
        }
        if (!SamlConstants.NAMEID_FORMAT_SET.contains(value)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "不支持的 NameID 格式: " + value + "，可选值 " + SamlConstants.NAMEID_FORMATS);
        }
        return value;
    }

    private String normalizeStatus(String raw) {
        String value = upper(raw);
        if (value == null) {
            return SamlSpEntity.STATUS_ACTIVE;
        }
        if (!STATUSES.contains(value)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "status 仅支持 ACTIVE / DISABLED");
        }
        return value;
    }

    private Long normalizeSigningKey(Long signingKeyId, long tenantId) {
        if (signingKeyId == null) {
            return null;
        }
        // 提前暴露密钥不存在 / 跨租户 / 非 ACTIVE / 非 SIGNING / 算法不支持 XML-DSig 等问题
        signingKeyResolver.resolveForMetadata(tenantId, signingKeyId);
        return signingKeyId;
    }

    private String optionalCertificate(String raw) {
        String value = trim(raw);
        if (value == null) {
            return null;
        }
        return SamlCertificateSupport.normalizePem(value);
    }

    private String optionalArchive(String raw, String field) {
        String value = trim(raw);
        if (value == null) {
            return null;
        }
        if (value.getBytes(StandardCharsets.UTF_8).length > SamlConstants.MAX_METADATA_BYTES) {
            throw new BizException(ErrorCode.PAYLOAD_TOO_LARGE, field + " 超过大小上限");
        }
        return value;
    }

    private String optionalRelayState(String raw) {
        String value = trim(raw);
        if (value == null) {
            return null;
        }
        if (value.getBytes(StandardCharsets.UTF_8).length > 512) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "defaultRelayState 长度超过 512 字节");
        }
        rejectControlChars(value, "defaultRelayState");
        return value;
    }

    private Map<String, Object> normalizeAttributeMapping(Map<String, Object> mapping) {
        Map<String, Object> result = new LinkedHashMap<>();
        if (mapping == null || mapping.isEmpty()) {
            return result;
        }
        if (mapping.size() > MAX_ATTRIBUTE_MAPPING) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "attributeMapping 最多 " + MAX_ATTRIBUTE_MAPPING + " 项");
        }
        for (Map.Entry<String, Object> entry : mapping.entrySet()) {
            String field = trim(entry.getKey());
            if (field == null) {
                throw new BizException(ErrorCode.VALIDATION_FAILED, "attributeMapping 存在空的 IAM 字段名");
            }
            if (!SamlAttributeResolver.isSupportedField(field)) {
                throw new BizException(ErrorCode.VALIDATION_FAILED,
                        "不支持的 IAM 字段: " + field + "，可用字段 " + SamlAttributeResolver.SUPPORTED_FIELDS
                                + "，扩展属性请用 " + SamlAttributeResolver.EXTENDED_PREFIX + "<属性名>");
            }
            if (!(entry.getValue() instanceof String samlName) || samlName.isBlank()) {
                throw new BizException(ErrorCode.VALIDATION_FAILED,
                        "attributeMapping[" + field + "] 必须是非空的 SAML Attribute 名称字符串");
            }
            String trimmedName = samlName.trim();
            if (trimmedName.length() > MAX_ATTRIBUTE_NAME) {
                throw new BizException(ErrorCode.VALIDATION_FAILED,
                        "attributeMapping[" + field + "] 名称过长");
            }
            rejectControlChars(trimmedName, "attributeMapping[" + field + "]");
            result.put(field, trimmedName);
        }
        return result;
    }

    private String requireEndpointUrl(String raw, String field) {
        String value = requireNonBlank(raw, field, 512);
        requireHttpUrl(value, field);
        return value;
    }

    private String optionalEndpointUrl(String raw, String field) {
        String value = trim(raw);
        if (value == null) {
            return null;
        }
        if (value.length() > 512) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, field + " 长度超过 512");
        }
        requireHttpUrl(value, field);
        return value;
    }

    private void requireHttpUrl(String value, String field) {
        URI uri;
        try {
            uri = new URI(value);
        } catch (URISyntaxException e) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, field + " 不是合法 URL");
        }
        String scheme = uri.getScheme();
        if (!uri.isAbsolute() || scheme == null
                || !("https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme))) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, field + " 必须是绝对的 http/https URL");
        }
        if (!SamlXmlSupport.hasText(uri.getHost())) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, field + " 缺少主机名");
        }
        rejectControlChars(value, field);
    }

    private String requireNonBlank(String raw, String field, int maxLength) {
        String value = trim(raw);
        if (value == null) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, field + " 不能为空");
        }
        if (value.length() > maxLength) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, field + " 长度超过 " + maxLength);
        }
        rejectControlChars(value, field);
        return value;
    }

    private void rejectControlChars(String value, String field) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                throw new BizException(ErrorCode.VALIDATION_FAILED, field + " 含非法控制字符");
            }
        }
    }

    private static Integer flag(Boolean value, boolean defaultValue) {
        return (value == null ? defaultValue : value) ? 1 : 0;
    }

    // ============================================================== 装配

    private SamlSpEntity requireOwned(Long id) {
        if (id == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "SAML SP 不存在");
        }
        SamlSpEntity entity = samlSpMapper.selectOne(new LambdaQueryWrapper<SamlSpEntity>()
                .eq(SamlSpEntity::getId, id)
                .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "SAML SP 不存在: " + id);
        }
        SecurityUtils.requireSameTenant(entity.getTenantId());
        return entity;
    }

    private long currentTenant() {
        Long tenantId = SecurityUtils.currentTenantId();
        if (tenantId == null || tenantId == TenantContext.PLATFORM_TENANT_ID) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "无法确定租户，请在请求头 X-Tenant-Code 中指定租户后再注册 SAML SP");
        }
        return tenantId;
    }

    private long resolveTenantScope(Long requested) {
        long current = TenantContext.tenantId();
        if (requested == null || requested == current) {
            return current;
        }
        if (!SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN);
        }
        return requested;
    }

    public SamlSpVO toVO(SamlSpEntity entity, boolean includeMetadata) {
        String tenantCode = entity.getTenantId() == null ? null : tenantCodeOf(entity.getTenantId());
        String signingKeyKid = signingKeyKid(entity.getSigningKeyId());
        return SamlSpVO.builder()
                .id(entity.getId())
                .tenantId(entity.getTenantId())
                .entityId(entity.getEntityId())
                .name(entity.getName())
                .acsUrl(entity.getAcsUrl())
                .acsBinding(entity.getAcsBinding())
                .sloUrl(entity.getSloUrl())
                .sloBinding(entity.getSloBinding())
                .nameIdFormat(entity.getNameIdFormat())
                .signAssertion(entity.signAssertionEnabled())
                .signResponse(entity.signResponseEnabled())
                .encryptAssertion(entity.encryptAssertionEnabled())
                .wantAuthnRequestsSigned(entity.wantSignedAuthnRequests())
                .forceAuthn(entity.forceAuthnEnabled())
                .attributeMapping(readMapping(entity.getAttributeMapping()))
                .defaultRelayState(entity.getDefaultRelayState())
                .signingKeyId(entity.getSigningKeyId())
                .signingKeyKid(signingKeyKid)
                .status(entity.getStatus())
                .spCertificate(entity.getSpCertificate())
                .encryptionCertificate(entity.getEncryptionCertificatePem())
                .spMetadataPresent(SamlXmlSupport.hasText(entity.getSpMetadata()))
                .spMetadata(includeMetadata ? entity.getSpMetadata() : null)
                .idpEntityId(endpoints.entityId(tenantCode))
                .idpMetadataUrl(endpoints.metadataUrl(tenantCode))
                .idpSsoRedirectUrl(endpoints.ssoUrl(tenantCode))
                .idpSsoPostUrl(endpoints.ssoUrl(tenantCode))
                .idpSloUrl(endpoints.sloUrl(tenantCode))
                .createdAt(entity.getCreatedAt())
                .updatedAt(entity.getUpdatedAt())
                .build();
    }

    /** SP 引用的签名密钥可能已被吊销/删除，展示层降级为 null 并记日志，不阻断列表查询。 */
    private String signingKeyKid(Long keyId) {
        if (keyId == null) {
            return null;
        }
        try {
            return signingKeyService.require(keyId).getKid();
        } catch (BizException e) {
            log.warn("SAML SP 引用的签名密钥不可用(id={}): {}", keyId, e.getMessage());
            return null;
        }
    }

    private String tenantCodeOf(Long tenantId) {
        return tenantResolver.resolveById(tenantId).map(TenantResolver.TenantInfo::code).orElse(null);
    }

    /** 协议层读取 SP 的属性映射；JSON 损坏时按空映射（下发默认属性集）处理并记日志。 */
    public Map<String, Object> attributeMappingOf(SamlSpEntity entity) {
        return entity == null ? Map.of() : readMapping(entity.getAttributeMapping());
    }

    private Map<String, Object> readMapping(String json) {
        if (!SamlXmlSupport.hasText(json)) {
            return Map.of();
        }
        try {
            Map<String, Object> parsed = JsonUtils.toMap(json);
            return parsed == null ? Map.of() : parsed;
        } catch (RuntimeException e) {
            log.warn("SAML SP attribute_mapping JSON 解析失败，按空映射处理: {}", e.getMessage());
            return Map.of();
        }
    }

    private String snapshot(SamlSpEntity entity) {
        Map<String, Object> snapshot = new LinkedHashMap<>();
        snapshot.put("entityId", entity.getEntityId());
        snapshot.put("name", entity.getName());
        snapshot.put("acsUrl", entity.getAcsUrl());
        snapshot.put("acsBinding", entity.getAcsBinding());
        snapshot.put("sloUrl", entity.getSloUrl());
        snapshot.put("sloBinding", entity.getSloBinding());
        snapshot.put("nameIdFormat", entity.getNameIdFormat());
        snapshot.put("signAssertion", entity.signAssertionEnabled());
        snapshot.put("signResponse", entity.signResponseEnabled());
        snapshot.put("wantAuthnRequestsSigned", entity.wantSignedAuthnRequests());
        snapshot.put("forceAuthn", entity.forceAuthnEnabled());
        snapshot.put("signingKeyId", entity.getSigningKeyId());
        snapshot.put("status", entity.getStatus());
        snapshot.put("encryptAssertion", entity.encryptAssertionEnabled());
        snapshot.put("hasSpCertificate", SamlXmlSupport.hasText(entity.getSpCertificate()));
        snapshot.put("hasEncryptionCertificate", SamlXmlSupport.hasText(entity.getEncryptionCertificatePem()));
        return JsonUtils.toJson(snapshot);
    }

    private void audit(String eventType, SamlSpEntity entity, AuditResult result, String before, String after) {
        UserPrincipal principal = SecurityUtils.currentPrincipal().orElse(null);
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("entityId", entity.getEntityId());
        detail.put("acsBinding", entity.getAcsBinding());
        detail.put("nameIdFormat", entity.getNameIdFormat());
        detail.put("signAssertion", entity.signAssertionEnabled());
        detail.put("signResponse", entity.signResponseEnabled());
        AuditEvent event = AuditEvent.builder()
                .tenantId(entity.getTenantId())
                .category(AuditCategory.CONFIG)
                .eventType(eventType)
                .action(eventType.substring(eventType.lastIndexOf('.') + 1))
                .result(result)
                .severity(AuditSeverity.INFO)
                .actorType(principal == null ? "SYSTEM" : principal.getPrincipalType())
                .actorId(principal == null ? null : String.valueOf(principal.getId()))
                .actorName(principal == null ? null : principal.getUsername())
                .targetType(TARGET_TYPE)
                .targetId(String.valueOf(entity.getId()))
                .targetName(entity.getName())
                .resource("saml_sp")
                .detail(detail)
                .beforeValue(before)
                .afterValue(after)
                .build();
        auditService.record(event);
    }

    private static String trim(String value) {
        return SamlXmlSupport.emptyToNull(value);
    }

    private static String upper(String value) {
        String trimmed = trim(value);
        return trimmed == null ? null : trimmed.toUpperCase(java.util.Locale.ROOT);
    }
}

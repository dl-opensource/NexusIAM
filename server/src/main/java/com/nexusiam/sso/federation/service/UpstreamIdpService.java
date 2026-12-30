package com.nexusiam.sso.federation.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.meta.IamFieldCatalog;
import com.nexusiam.sso.federation.dto.UpstreamIdpQuery;
import com.nexusiam.sso.federation.dto.UpstreamIdpSaveRequest;
import com.nexusiam.sso.federation.entity.UpstreamIdpEntity;
import com.nexusiam.sso.federation.mapper.UpstreamIdpMapper;
import com.nexusiam.sso.federation.provider.FederationCache;
import com.nexusiam.sso.federation.provider.FederationHttpClient;
import com.nexusiam.sso.federation.provider.ProviderAdapter;
import com.nexusiam.sso.federation.provider.ProviderConfig;
import com.nexusiam.sso.federation.provider.ProviderException;
import com.nexusiam.sso.federation.provider.ProviderRegistry;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.sso.federation.vo.ProviderFieldSpec;
import com.nexusiam.sso.federation.vo.PublicProviderVO;
import com.nexusiam.sso.federation.vo.UpstreamIdpVO;
import com.nexusiam.sso.federation.vo.UpstreamTestResultVO;
import com.nexusiam.sso.saml.SamlUpstreamEndpoints;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.entity.UserLinkEntity;
import com.nexusiam.sync.mapper.IdSourceMapper;
import com.nexusiam.sync.mapper.UserLinkMapper;
import com.nexusiam.sync.service.SourceConfigSecrets;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 上游身份提供方（{@code nxi_upstream_idp}）的管理面。
 *
 * <p>七条约定：</p>
 * <ol>
 *   <li><b>凭据只进不出。</b>{@code config} 里的凭据键写库前经
 *       {@link SourceConfigSecrets#encryptTree} 加密（底层是 {@code DataCryptoService}），
 *       出参一律经 {@link SourceConfigSecrets#maskTree} 脱敏；VO 上只有掩码与
 *       {@code secretConfigured} 布尔位，密文与明文都不出这一层。</li>
 *   <li><b>掩码即「不变」。</b>更新时凭据键回传 {@code ******} 或 {@code __UNCHANGED__}
 *       表示沿用库里已存的密文。不得把占位符当成新密钥存入：会导致上游鉴权全部失败，
 *       且日志表现类似「密钥过期」。</li>
 *   <li><b>config 的键集合由适配器自己声明。</b>校验直接读
 *       {@link ProviderAdapter#catalog()}，不在此处重复维护一份键名，避免表单与实现不一致。</li>
 *   <li><b>自检必须真连一次上游。</b>{@link #test} 把请求交给适配器的
 *       {@code verify}，成功与否取决于上游的回答，绝不返回硬编码的 success。</li>
 *   <li><b>属性映射的目标字段也要在保存时校验。</b>词表取自
 *       {@link FederationLoginService#MAPPABLE_TARGETS}，与控制台下拉框读的是同一份；
 *       运行时对未知目标只记一条 debug 日志，配置能存下、界面照常显示，但登录时不生效，
 *       且没有指向拼写错误的线索。</li>
 *   <li><b>更新一律逐列显式 SET。</b>全局 {@code update-strategy: not_null} 下
 *       {@code updateById} 会整体跳过实体上为 null 的字段，可空列因此只能写值、不能清空，
 *       与身份源侧 {@code IdentitySourceService.update} 的取舍一致。</li>
 *   <li><b>落地组织与默认角色在保存期就要核对。</b>两者在运行时都只有「跳过并记一条日志」
 *       的容错，配置错了不会当场报错，只会让之后每一次登录静默少一个角色、少一个组织。</li>
 * </ol>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class UpstreamIdpService {

    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_INACTIVE = "INACTIVE";

    public static final String POLICY_AUTO_BY_EMAIL = "AUTO_BY_EMAIL";
    public static final String POLICY_FIRST_LOGIN_MANUAL = "FIRST_LOGIN_MANUAL";
    public static final String POLICY_FORBIDDEN = "FORBIDDEN";
    public static final String POLICY_ADMIN_ONLY = "ADMIN_ONLY";

    /**
     * 组织落地模式：完全不解析部门，只用 {@code targetOrgId}。
     * 也是 {@code nxi_upstream_idp.org_landing_mode} 的列默认值，不配置就没有任何行为变化。
     */
    public static final String LANDING_OFF = "OFF";
    /** 只在首次建号时按解析结果挂组织，之后登录不再改动这个人的组织。 */
    public static final String LANDING_FIRST_ONLY = "FIRST_ONLY";
    /** 每次登录都让本上游写的归属域与本次解析结果对齐。 */
    public static final String LANDING_FOLLOW = "FOLLOW";
    /** 不改多部门集合，只把解析到的第一个组织改为主组织。 */
    public static final String LANDING_PRIMARY_ONLY = "PRIMARY_ONLY";

    /** 组织落地模式词表，与 {@code UpstreamIdpSaveRequest} 的 {@code @Pattern} 同一套。 */
    public static final List<String> LANDING_MODES =
            List.of(LANDING_OFF, LANDING_FIRST_ONLY, LANDING_FOLLOW, LANDING_PRIMARY_ONLY);

    /**
     * 部门标识 claim 的点路径词法：每段都是字母/数字/下划线/中划线，段间用 {@code .}，
     * <b>不允许空段</b>。
     *
     * <p>保存期报错而不是运行时静默解析不出：拼错的路径不会报错，只会让每次登录都走
     * 「解析不出就回落」的静默分支，表现为「配了但没生效」。</p>
     *
     * <p>空段必须单独拦下：{@code AbstractProviderAdapter.resolvePath} 按 {@code split(".")}
     * 逐段取值，{@code user..dept} 会用空串去 {@code Map.get} 并永远得到 null，
     * 而除多余的点之外每个字符都合法。多写一个点很常见（例如从 JSONPath 的 {@code $..name} 粘贴）。</p>
     */
    private static final Pattern CLAIM_PATH_PATTERN =
            Pattern.compile("^[A-Za-z0-9_-]+(?:\\.[A-Za-z0-9_-]+)*$");

    /** 本平台作为 SAML 服务提供方（SP）的类型值，与 {@code SamlUpstreamProviderAdapter.type()} 一致。 */
    public static final String TYPE_SAML = "SAML";

    /** 前端可能使用的另一种「凭据不变」占位符，统一归一成 {@link SourceConfigSecrets#MASK}。 */
    private static final String UNCHANGED_PLACEHOLDER = "__UNCHANGED__";

    private static final List<String> POLICIES =
            List.of(POLICY_AUTO_BY_EMAIL, POLICY_FIRST_LOGIN_MANUAL, POLICY_FORBIDDEN, POLICY_ADMIN_ONLY);

    /** 合法邮箱域名（已转小写）：标签由字母数字与中划线组成、不以中划线开头或结尾，至少两段。 */
    private static final Pattern DOMAIN_PATTERN =
            Pattern.compile("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$");

    /** 配置变更后需要清掉的进程内缓存前缀：发现文档、JWKS、企业微信 access_token。 */
    private static final List<String> CACHE_PREFIXES = List.of("oidc:discovery:", "jwks:", "wecom:token:");

    /**
     * 刻意不可映射的属性目标与各自的原因。
     *
     * <p>它们与「拼错的未知字段」必须分开报：未知字段是词表滞后或拼写错误，这三个是设计上禁止。
     * 报成「不在可用取值里」会让管理员以为换个写法可以绕过，而绕过的后果分别是
     * 把上游身份指向另一个人、以及打开账号接管。</p>
     */
    private static final Map<String, String> UNMAPPABLE_TARGETS = unmappableTargets();

    private final UpstreamIdpMapper idpMapper;
    private final UserLinkMapper userLinkMapper;
    /**
     * 组织落地的来源身份源存在性校验直接读 {@code nxi_id_source}，不引入整个
     * {@code IdentitySourceService}：只需三个列，引入服务会把同步模块的大量写操作
     * 带进联邦登录的依赖图。
     */
    private final IdSourceMapper idSourceMapper;
    private final ProviderRegistry providerRegistry;
    private final SourceConfigSecrets secrets;
    private final FederationCache cache;
    private final AuditService auditService;
    private final TenantResolver tenantResolver;
    private final OrgService orgService;
    /**
     * defaultRoles 的存在性校验复用 {@code RoleService} 的可见范围（本租户 + 平台内置），
     * 与运行时 {@code FederationLoginService.grantDefaultRoles} 授予角色时走的
     * {@code requireRole} 完全同源；另查一遍角色表会产生两套角色有效性规则。
     */
    private final RoleService roleService;
    /**
     * 属性映射的目标字段按字段目录校验，目录里的 upstreamTarget 词表就是
     * {@code FederationLoginService.MAPPABLE_TARGETS}，控制台的下拉框读的也是它。
     */
    private final IamFieldCatalog fieldCatalog;

    @Value("${nexusiam.base-url:http://localhost:8080}")
    private String baseUrl;

    // ============================== 配置契约 ==============================

    /** 全部上游类型的配置契约，含明确标注为「暂不支持」的类型。 */
    public List<ProviderCatalogVO> catalogs() {
        return providerRegistry.catalogs();
    }

    // ============================== 查询 ==============================

    public PageResult<UpstreamIdpVO> page(Long tenantId, UpstreamIdpQuery query) {
        LambdaQueryWrapper<UpstreamIdpEntity> wrapper = new LambdaQueryWrapper<UpstreamIdpEntity>()
                .eq(UpstreamIdpEntity::getTenantId, tenantId)
                .eq(hasText(query.getType()), UpstreamIdpEntity::getType, upper(query.getType()))
                .eq(hasText(query.getStatus()), UpstreamIdpEntity::getStatus, upper(query.getStatus()))
                .eq(hasText(query.getAccountLinkPolicy()), UpstreamIdpEntity::getAccountLinkPolicy,
                        upper(query.getAccountLinkPolicy()))
                .eq(query.getShowOnLoginPage() != null, UpstreamIdpEntity::getShowOnLoginPage,
                        query.getShowOnLoginPage());
        String keyword = query.getKeyword();
        if (hasText(keyword)) {
            String like = keyword.trim();
            wrapper.and(w -> w.like(UpstreamIdpEntity::getName, like)
                    .or().like(UpstreamIdpEntity::getCode, like));
        }
        wrapper.orderByAsc(UpstreamIdpEntity::getSortNo).orderByDesc(UpstreamIdpEntity::getId);

        Page<UpstreamIdpEntity> page = new Page<>(query.getPageNum(), query.getPageSize());
        idpMapper.selectPage(page, wrapper);
        Map<Long, Long> linkCounts = linkCounts(tenantId,
                page.getRecords().stream().map(UpstreamIdpEntity::getId).toList());
        String tenantCode = tenantCodeOf(tenantId);
        List<UpstreamIdpVO> vos = page.getRecords().stream()
                .map(entity -> toVO(entity, linkCounts.getOrDefault(entity.getId(), 0L), tenantCode))
                .toList();
        return PageResult.of(vos, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public UpstreamIdpVO get(Long tenantId, Long id) {
        UpstreamIdpEntity entity = requireOwned(tenantId, id);
        return toVO(entity, linkCounts(tenantId, List.of(id)).getOrDefault(id, 0L), tenantCodeOf(tenantId));
    }

    /**
     * 按 id 取本租户的上游身份源。
     *
     * <p>跨租户访问同样报 {@code NOT_FOUND} 而不是 {@code FORBIDDEN}：
     * 不向调用方泄露「这个 id 在别的租户存在」。</p>
     */
    public UpstreamIdpEntity requireOwned(Long tenantId, Long id) {
        if (id == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "上游身份源 ID 不能为空");
        }
        UpstreamIdpEntity entity = idpMapper.selectOne(new LambdaQueryWrapper<UpstreamIdpEntity>()
                .eq(UpstreamIdpEntity::getId, id)
                .eq(UpstreamIdpEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "上游身份源不存在: " + id);
        }
        return entity;
    }

    /** 登录链路用：按租户内编码取启用中的上游身份源。 */
    public UpstreamIdpEntity requireActiveByCode(long tenantId, String code) {
        UpstreamIdpEntity entity = requireByCode(tenantId, code);
        if (!STATUS_ACTIVE.equalsIgnoreCase(entity.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "上游登录方式 " + entity.getName() + " 已停用，请联系管理员");
        }
        return entity;
    }

    /**
     * 按租户内编码取上游身份源，<b>不看状态</b>。
     *
     * <p>供 SP 元数据端点使用：元数据的用途是「先去上游把本平台登记好，再回来启用」，
     * 用 {@link #requireActiveByCode} 会形成循环依赖：未启用时取不到元数据，因此无法启用。
     * 元数据本身不含机密（entityID + ACS + 公钥），提前暴露一个未启用的 SP 地址不构成风险。</p>
     */
    public UpstreamIdpEntity requireByCode(long tenantId, String code) {
        if (!hasText(code)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "上游身份源编码不能为空");
        }
        UpstreamIdpEntity entity = idpMapper.selectOne(new LambdaQueryWrapper<UpstreamIdpEntity>()
                .eq(UpstreamIdpEntity::getTenantId, tenantId)
                .eq(UpstreamIdpEntity::getCode, code.trim())
                .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "上游登录方式不存在: " + code);
        }
        return entity;
    }

    /**
     * 解密后的协议参数，只在内存中存在，供适配器发起上游请求。
     *
     * <p>返回值不得写日志、不得进审计明细、不得返回前端。</p>
     */
    public ProviderConfig decryptedConfig(UpstreamIdpEntity entity) {
        return new ProviderConfig(secrets.decryptTree(JsonUtils.toMap(entity.getConfig())));
    }

    /** 属性映射（IAM 字段 → 上游 claim 的点路径）。 */
    public Map<String, String> attributeMappingOf(UpstreamIdpEntity entity) {
        Map<String, Object> raw = JsonUtils.toMap(entity.getAttributeMapping());
        Map<String, String> mapping = new LinkedHashMap<>();
        raw.forEach((key, value) -> {
            if (value != null && !String.valueOf(value).isBlank()) {
                mapping.put(key.trim(), String.valueOf(value).trim());
            }
        });
        return mapping;
    }

    /** 登录页可见的上游登录方式。匿名可访问，因此只返回渲染按钮所需的展示字段。 */
    public List<PublicProviderVO> publicProviders(String tenantCode) {
        TenantResolver.TenantInfo tenant = tenantResolver.resolveByCode(tenantCode)
                .orElseThrow(() -> new BizException(ErrorCode.TENANT_NOT_FOUND, "租户不存在: " + tenantCode));
        if (!tenant.isActive()) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "租户已停用，无法登录");
        }
        List<UpstreamIdpEntity> entities = idpMapper.selectList(new LambdaQueryWrapper<UpstreamIdpEntity>()
                .eq(UpstreamIdpEntity::getTenantId, tenant.id())
                .eq(UpstreamIdpEntity::getStatus, STATUS_ACTIVE)
                .eq(UpstreamIdpEntity::getShowOnLoginPage, 1)
                .orderByAsc(UpstreamIdpEntity::getSortNo)
                .orderByAsc(UpstreamIdpEntity::getId));
        List<PublicProviderVO> result = new ArrayList<>(entities.size());
        for (UpstreamIdpEntity entity : entities) {
            // 类型没有适配器的历史数据不展示：点击后只会报错
            if (!providerRegistry.isSupported(entity.getType())) {
                continue;
            }
            result.add(PublicProviderVO.builder()
                    .code(entity.getCode())
                    .name(entity.getName())
                    .type(entity.getType())
                    .logo(entity.getLogo())
                    .icon(entity.getIcon())
                    .buttonText(hasText(entity.getButtonText()) ? entity.getButtonText() : entity.getName())
                    .buttonColor(entity.getButtonColor())
                    .sortNo(entity.getSortNo())
                    .authorizeUrl(authorizeUrl(entity.getCode(), tenant.code()))
                    .build());
        }
        return result;
    }

    // ============================== 写操作 ==============================

    @Transactional(rollbackFor = Exception.class)
    public Long create(Long tenantId, UpstreamIdpSaveRequest request) {
        ProviderAdapter adapter = providerRegistry.require(request.getType());
        String code = request.getCode().trim();
        if (codeExists(tenantId, code, null)) {
            throw new BizException(ErrorCode.CONFLICT, "上游身份源编码已存在: " + code);
        }
        Map<String, Object> config = normalizeIncoming(request.getConfig());
        // 新建时没有旧密文可沿用，掩码会被 mergeSecrets 直接丢掉，随后由必填校验报错
        config = secrets.mergeSecrets(config, Map.of());
        validateConfig(adapter, config);
        checkTargetOrg(tenantId, request);
        String orgLandingMode = landingMode(request.getOrgLandingMode());
        checkOrgLanding(tenantId, orgLandingMode, request.getOrgSourceId(), request.getOrgClaimPath());
        String defaultRoles = joinRoles(request.getDefaultRoles());
        checkDefaultRoles(tenantId, defaultRoles);
        String trustedEmailDomains = joinTrustedDomains(request.getTrustedEmailDomains());

        UpstreamIdpEntity entity = UpstreamIdpEntity.builder()
                .tenantId(tenantId)
                .code(code)
                .name(request.getName().trim())
                .type(adapter.type())
                .logo(emptyToNull(request.getLogo()))
                .icon(emptyToNull(request.getIcon()))
                .config(JsonUtils.toJson(secrets.encryptTree(tenantId, config)))
                .attributeMapping(normalizeMapping(tenantId, request.getAttributeMapping()))
                .accountLinkPolicy(policy(request.getAccountLinkPolicy()))
                .autoProvision(flag(request.getAutoProvision(), true))
                .targetOrgId(request.getTargetOrgId())
                .orgLandingMode(orgLandingMode)
                .orgSourceId(LANDING_OFF.equals(orgLandingMode) ? null : request.getOrgSourceId())
                .orgClaimPath(LANDING_OFF.equals(orgLandingMode)
                        ? null : emptyToNull(request.getOrgClaimPath()))
                .defaultRoles(defaultRoles)
                .trustedEmailDomains(trustedEmailDomains)
                .jitEnabled(flag(request.getJitEnabled(), true))
                .showOnLoginPage(flag(request.getShowOnLoginPage(), true))
                .sortNo(request.getSortNo() == null ? 0 : request.getSortNo())
                .buttonText(emptyToNull(request.getButtonText()))
                .buttonColor(emptyToNull(request.getButtonColor()))
                .status(hasText(request.getStatus()) ? request.getStatus().trim().toUpperCase(Locale.ROOT)
                        : STATUS_ACTIVE)
                .createdBy(SecurityUtils.currentUsername())
                .build();
        try {
            idpMapper.insert(entity);
        } catch (DuplicateKeyException e) {
            // 两个请求同时通过上面的 codeExists 预检时，唯一键 uk_idp_code 是最后一道闸
            throw new BizException(ErrorCode.CONFLICT, "上游身份源编码已存在: " + code, e);
        }
        audit(tenantId, "upstream_idp.created", AuditResult.SUCCESS, entity.getId(), code,
                changeDetail(adapter, entity, config, true));
        return entity.getId();
    }

    @Transactional(rollbackFor = Exception.class)
    public void update(Long tenantId, Long id, UpstreamIdpSaveRequest request) {
        UpstreamIdpEntity existing = requireOwned(tenantId, id);
        ProviderAdapter adapter = providerRegistry.require(request.getType());
        String code = request.getCode().trim();
        if (codeExists(tenantId, code, id)) {
            throw new BizException(ErrorCode.CONFLICT, "上游身份源编码已存在: " + code);
        }
        guardTypeChange(tenantId, existing, adapter.type());
        Map<String, Object> storedConfig = JsonUtils.toMap(existing.getConfig());
        Map<String, Object> config = secrets.mergeSecrets(normalizeIncoming(request.getConfig()), storedConfig);
        validateConfig(adapter, config);
        checkTargetOrg(tenantId, request);
        String orgLandingMode = landingMode(request.getOrgLandingMode());
        checkOrgLanding(tenantId, orgLandingMode, request.getOrgSourceId(), request.getOrgClaimPath());
        String defaultRoles = joinRoles(request.getDefaultRoles());
        checkDefaultRoles(tenantId, defaultRoles);
        String trustedEmailDomains = joinTrustedDomains(request.getTrustedEmailDomains());
        // 保存后的完整新状态，不参与 SQL 拼装，只用于集中「本次保存生效的值」：
        // 下面那条 UPDATE 与审计明细必须取同一份来源，
        // 否则审计会记下管理员以为存进去、实际没落库的值。
        UpstreamIdpEntity next = new UpstreamIdpEntity();
        next.setCode(code);
        next.setName(request.getName().trim());
        next.setType(adapter.type());
        next.setLogo(emptyToNull(request.getLogo()));
        next.setIcon(emptyToNull(request.getIcon()));
        next.setConfig(JsonUtils.toJson(secrets.encryptTree(tenantId, config)));
        next.setAttributeMapping(normalizeMapping(tenantId, request.getAttributeMapping()));
        next.setAccountLinkPolicy(policy(request.getAccountLinkPolicy()));
        next.setAutoProvision(flag(request.getAutoProvision(), true));
        next.setTargetOrgId(request.getTargetOrgId());
        next.setOrgLandingMode(orgLandingMode);
        // 回到 OFF 时把两个配套字段一起清掉：留着它们会让已停用落地的上游看上去仍指向某身份源，
        // 无法判断哪个配置在生效
        next.setOrgSourceId(LANDING_OFF.equals(orgLandingMode) ? null : request.getOrgSourceId());
        next.setOrgClaimPath(LANDING_OFF.equals(orgLandingMode)
                ? null : emptyToNull(request.getOrgClaimPath()));
        next.setDefaultRoles(defaultRoles);
        next.setTrustedEmailDomains(trustedEmailDomains);
        next.setJitEnabled(flag(request.getJitEnabled(), true));
        next.setShowOnLoginPage(flag(request.getShowOnLoginPage(), true));
        next.setSortNo(request.getSortNo() == null ? 0 : request.getSortNo());
        next.setButtonText(emptyToNull(request.getButtonText()));
        next.setButtonColor(emptyToNull(request.getButtonColor()));
        // status 是 NOT NULL 列，不能跟着其余可空列一起 SET NULL；请求留空按「不改」处理，
        // 与停用/启用走 changeStatus 的分工保持不变
        next.setStatus(hasText(request.getStatus())
                ? request.getStatus().trim().toUpperCase(Locale.ROOT)
                : existing.getStatus());

        // 逐列显式 SET 而不是 updateById：全局 update-strategy=not_null 会整体跳过实体上为 null 的字段，
        // 这几列一旦设过值就清不掉（把「登录按钮文案」删空保存后值仍在）。
        // 其中 default_roles 与 trusted_email_domains 清不掉是安全问题：前者让已下线的角色继续被授予
        // 该上游之后每次 JIT 建号的用户，后者让管理员无法收窄「未验证邮箱也自动关联」的可信域，
        // 界面上看不出这两项仍在生效。
        // 代价是「没填就是清空」：调用方必须提交完整负载，控制台编辑弹窗回填整条记录。
        idpMapper.update(null, new LambdaUpdateWrapper<UpstreamIdpEntity>()
                .eq(UpstreamIdpEntity::getId, id)
                .eq(UpstreamIdpEntity::getTenantId, tenantId)
                .set(UpstreamIdpEntity::getCode, next.getCode())
                .set(UpstreamIdpEntity::getName, next.getName())
                .set(UpstreamIdpEntity::getType, next.getType())
                .set(UpstreamIdpEntity::getLogo, next.getLogo())
                .set(UpstreamIdpEntity::getIcon, next.getIcon())
                .set(UpstreamIdpEntity::getConfig, next.getConfig())
                .set(UpstreamIdpEntity::getAttributeMapping, next.getAttributeMapping())
                .set(UpstreamIdpEntity::getAccountLinkPolicy, next.getAccountLinkPolicy())
                .set(UpstreamIdpEntity::getAutoProvision, next.getAutoProvision())
                .set(UpstreamIdpEntity::getTargetOrgId, next.getTargetOrgId())
                .set(UpstreamIdpEntity::getOrgLandingMode, next.getOrgLandingMode())
                .set(UpstreamIdpEntity::getOrgSourceId, next.getOrgSourceId())
                .set(UpstreamIdpEntity::getOrgClaimPath, next.getOrgClaimPath())
                .set(UpstreamIdpEntity::getDefaultRoles, next.getDefaultRoles())
                .set(UpstreamIdpEntity::getTrustedEmailDomains, next.getTrustedEmailDomains())
                .set(UpstreamIdpEntity::getJitEnabled, next.getJitEnabled())
                .set(UpstreamIdpEntity::getShowOnLoginPage, next.getShowOnLoginPage())
                .set(UpstreamIdpEntity::getSortNo, next.getSortNo())
                .set(UpstreamIdpEntity::getButtonText, next.getButtonText())
                .set(UpstreamIdpEntity::getButtonColor, next.getButtonColor())
                .set(UpstreamIdpEntity::getStatus, next.getStatus())
                // update(null, wrapper) 交不出实体，AutoFillHandler.updateFill 因此不会触发；
                // 不显式写这一列，控制台的「更新时间」就只剩 MySQL 的 ON UPDATE，值没变时它不动
                .set(UpstreamIdpEntity::getUpdatedAt, LocalDateTime.now()));

        // 端点/密钥变了，缓存里的发现文档与 JWKS 必须立刻失效，否则会用旧地址继续跑一小时
        evictCaches();
        audit(tenantId, "upstream_idp.updated", AuditResult.SUCCESS, id, code,
                changeDetail(adapter, next, config, secretRotated(config, storedConfig)));
    }

    @Transactional(rollbackFor = Exception.class)
    public void changeStatus(Long tenantId, Long id, String status) {
        UpstreamIdpEntity existing = requireOwned(tenantId, id);
        String target = status == null ? "" : status.trim().toUpperCase(Locale.ROOT);
        if (!STATUS_ACTIVE.equals(target) && !STATUS_INACTIVE.equals(target)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "status 只能是 ACTIVE 或 INACTIVE，当前: " + status);
        }
        if (target.equalsIgnoreCase(existing.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "上游身份源已经处于 " + target + " 状态");
        }
        if (STATUS_ACTIVE.equals(target)) {
            // 重新启用前先确认这个类型在本版本里有真实实现，否则登录页会出现点击即报错的按钮
            providerRegistry.require(existing.getType());
        }
        UpstreamIdpEntity update = new UpstreamIdpEntity();
        update.setId(id);
        update.setStatus(target);
        idpMapper.updateById(update);
        audit(tenantId, "upstream_idp.status_changed", AuditResult.SUCCESS, id, existing.getCode(),
                Map.of("from", String.valueOf(existing.getStatus()), "to", target));
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(Long tenantId, Long id) {
        UpstreamIdpEntity existing = requireOwned(tenantId, id);
        long links = linkCounts(tenantId, List.of(id)).getOrDefault(id, 0L);
        if (links > 0) {
            throw new BizException(ErrorCode.CONFLICT, "该上游身份源下仍有 " + links
                    + " 条账号关联，直接删除会让这些用户失去该登录方式；"
                    + "如只想停止使用请改为停用，或先到「账号关联」中解绑");
        }
        int affected;
        try {
            // @TableLogic 让它成为逻辑删除；WHERE 里再带一次 tenant_id，
            // 不依赖 requireOwned 的前置检查（TOCTOU 窗口内行可能被换租户）
            affected = idpMapper.delete(new LambdaQueryWrapper<UpstreamIdpEntity>()
                    .eq(UpstreamIdpEntity::getId, id)
                    .eq(UpstreamIdpEntity::getTenantId, tenantId));
        } catch (DuplicateKeyException e) {
            // uk_idp_code 是 (tenant_id, code, deleted)：同一个 code 第二次逻辑删除会撞唯一键
            throw new BizException(ErrorCode.CONFLICT,
                    "编码为 " + existing.getCode() + " 的上游身份源此前已被删除并占用了唯一键 "
                            + "(tenant_id, code, deleted)，无法再次逻辑删除；请改用其它编码", e);
        }
        if (affected == 0) {
            throw new BizException(ErrorCode.NOT_FOUND, "上游身份源不存在或已被删除: " + id);
        }
        evictCaches();
        audit(tenantId, "upstream_idp.deleted", AuditResult.SUCCESS, id, existing.getCode(),
                Map.of("type", String.valueOf(existing.getType())));
    }

    // ============================== 连通性自检 ==============================

    /**
     * 真实地连一次上游。
     *
     * <p>失败不是异常而是结果：{@code success=false} 时把上游的 HTTP 状态与错误原文
     * （已剔除凭据）原样带回，管理员据此区分「client_id 写错」「密钥过期」「网络不通」。</p>
     */
    public UpstreamTestResultVO test(Long tenantId, Long id) {
        UpstreamIdpEntity entity = requireOwned(tenantId, id);
        ProviderAdapter adapter = providerRegistry.require(entity.getType());
        UpstreamTestResultVO result;
        try {
            result = adapter.verify(decryptedConfig(entity));
        } catch (ProviderException e) {
            result = UpstreamTestResultVO.builder()
                    .success(false)
                    .latencyMs(0)
                    .endpoint(e.getEndpoint())
                    .upstreamStatus(e.getUpstreamStatus())
                    .upstreamMessage(e.getUpstreamMessage())
                    .message(e.getMessage())
                    .checkedAt(LocalDateTime.now())
                    .build();
        } catch (RuntimeException e) {
            log.warn("[federation] 上游自检异常 idp={} type={}: {}", id, entity.getType(), e.toString());
            result = UpstreamTestResultVO.builder()
                    .success(false)
                    .latencyMs(0)
                    .message("自检未能完成: " + e.getMessage())
                    .checkedAt(LocalDateTime.now())
                    .build();
        }
        if (result == null) {
            // 适配器契约要求返回非 null；真出现 null 说明实现有缺陷，如实报告而不是当成成功
            result = UpstreamTestResultVO.builder()
                    .success(false)
                    .message("适配器未返回自检结果，请检查该类型的实现")
                    .checkedAt(LocalDateTime.now())
                    .build();
        }
        if (result.getCheckedAt() == null) {
            result.setCheckedAt(LocalDateTime.now());
        }
        // 只记结论与上游状态码；detail 里可能含 issuer/endpoint，绝不含凭据
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("type", entity.getType());
        detail.put("latencyMs", result.getLatencyMs());
        detail.put("endpoint", result.getEndpoint());
        detail.put("upstreamStatus", result.getUpstreamStatus());
        audit(tenantId, "upstream_idp.tested",
                result.isSuccess() ? AuditResult.SUCCESS : AuditResult.FAILURE,
                id, entity.getCode(), detail,
                result.isSuccess() ? AuditSeverity.INFO : AuditSeverity.WARN,
                result.isSuccess() ? null : ErrorCode.UPSTREAM_IDP_FAILED.name(),
                result.isSuccess() ? null : result.getMessage());
        return result;
    }

    // ============================== 登录链路辅助 ==============================

    /** 记录一次成功登录的使用时间，供管理端判断哪些上游还在用。 */
    public void touchLastUsed(Long idpId) {
        if (idpId == null) {
            return;
        }
        UpstreamIdpEntity update = new UpstreamIdpEntity();
        update.setId(idpId);
        update.setLastUsedAt(LocalDateTime.now());
        idpMapper.updateById(update);
    }

    // ============================== 内部工具 ==============================

    private Map<Long, Long> linkCounts(Long tenantId, List<Long> idpIds) {
        Map<Long, Long> counts = new LinkedHashMap<>();
        if (idpIds == null || idpIds.isEmpty()) {
            return counts;
        }
        for (Long idpId : idpIds) {
            // 只数本上游自己的关联：provider_id 是多态列，同租户里数值与本 id 相同的身份源绑定
            // 会被算进来，让无人使用的上游显示大量关联而无法删除
            counts.put(idpId, userLinkMapper.selectCount(new LambdaQueryWrapper<UserLinkEntity>()
                    .eq(UserLinkEntity::getTenantId, tenantId)
                    .eq(UserLinkEntity::getProviderKind, UserLinkEntity.KIND_UPSTREAM_IDP)
                    .eq(UserLinkEntity::getProviderId, idpId)));
        }
        return counts;
    }

    private boolean codeExists(Long tenantId, String code, Long excludeId) {
        return idpMapper.selectCount(new LambdaQueryWrapper<UpstreamIdpEntity>()
                .eq(UpstreamIdpEntity::getTenantId, tenantId)
                .eq(UpstreamIdpEntity::getCode, code)
                .ne(excludeId != null, UpstreamIdpEntity::getId, excludeId)) > 0;
    }

    /** 把 {@code __UNCHANGED__} 归一成 {@code ******}，交给 {@link SourceConfigSecrets#mergeSecrets} 统一处理。 */
    private Map<String, Object> normalizeIncoming(Map<String, Object> incoming) {
        Map<String, Object> result = new LinkedHashMap<>();
        if (incoming == null) {
            return result;
        }
        incoming.forEach((key, value) -> {
            if (key == null || key.isBlank()) {
                return;
            }
            if (value instanceof String text && UNCHANGED_PLACEHOLDER.equals(text.trim())) {
                result.put(key.trim(), SourceConfigSecrets.MASK);
            } else {
                result.put(key.trim(), value);
            }
        });
        return result;
    }

    /**
     * 按适配器自己声明的字段契约校验 config。
     *
     * <p>未声明的键一律拒绝，在保存时提示正确键名，而不是静默忽略拼错的键。</p>
     */
    private void validateConfig(ProviderAdapter adapter, Map<String, Object> config) {
        ProviderCatalogVO catalog = adapter.catalog();
        List<ProviderFieldSpec> fields = catalog.getFields() == null ? List.of() : catalog.getFields();
        Set<String> declared = new LinkedHashSet<>();
        for (ProviderFieldSpec field : fields) {
            declared.add(field.getName());
        }
        List<String> unknown = config.keySet().stream()
                .filter(key -> !declared.contains(key))
                .sorted()
                .toList();
        if (!unknown.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "类型 " + adapter.type()
                    + " 不认识这些 config 键: " + unknown + "；可用键为 " + declared);
        }
        for (ProviderFieldSpec field : fields) {
            Object value = config.get(field.getName());
            String text = value == null ? null : String.valueOf(value).trim();
            boolean blank = text == null || text.isEmpty();
            if (field.isRequired() && blank) {
                throw new BizException(ErrorCode.BAD_REQUEST, "类型 " + adapter.type()
                        + " 缺少必填配置项 " + field.getName() + "（" + field.getLabel() + "）");
            }
            if (blank) {
                continue;
            }
            List<String> options = field.getOptions();
            if (options != null && !options.isEmpty()
                    && options.stream().noneMatch(option -> option.equalsIgnoreCase(text))) {
                throw new BizException(ErrorCode.BAD_REQUEST, "config." + field.getName()
                        + " 只能是 " + options + " 之一，当前值: " + text);
            }
            if ("number".equals(field.getWidget())) {
                try {
                    Long.parseLong(text);
                } catch (NumberFormatException e) {
                    throw new BizException(ErrorCode.BAD_REQUEST,
                            "config." + field.getName() + " 必须是整数，当前值: " + text, e);
                }
            }
        }
    }

    /** 自动建号的落地组织必须真实存在，否则错误会在第一次联邦登录的建号事务里暴露。 */
    private void checkTargetOrg(Long tenantId, UpstreamIdpSaveRequest request) {
        if (request.getTargetOrgId() == null) {
            return;
        }
        // 未启用自动建号时 targetOrgId 只是给 JIT 用的默认值，允许暂时指向已删除的组织；
        // 启用自动建号则必须在保存时就校验，避免把错误推迟到用户第一次登录
        if (!Boolean.TRUE.equals(request.getAutoProvision())) {
            return;
        }
        orgService.requireOrg(tenantId, request.getTargetOrgId());
    }

    /**
     * 改类型的护栏：已有用户通过该上游登录过，就不允许再改类型。
     *
     * <p>{@code nxi_user_link} 以 {@code (tenant_id, provider_kind, provider_id, open_id)} 定位绑定，
     * 而 {@code open_id} 的语义完全由类型决定（企业微信的 userid、钉钉的 userid、SAML 的 NameID、
     * OIDC 的 sub 各自成一套）。改类型会把历史存下的 open_id 按新类型规则重新解读：
     * 已有用户再次登录时按新规则取到的标识匹配不上任何一行，于是走 JIT 再建一个账号，
     * 同一个人得到两套身份与两套角色，旧的那套仍留在「账号关联」里。</p>
     *
     * <p>计数走 {@link #linkCounts}，它已经带了 {@code provider_kind}：少了那个条件，
     * 同租户里数值与本 id 相同的身份源绑定会被计入，从而错误拒绝一个本可以改类型的上游。</p>
     *
     * <p>与 {@code IdentitySourceService.guardTypeChange} 同一口径，后果不同：同步侧改错类型会导致
     * 下一轮同步大面积重复建号，联邦侧会在登录时分裂身份。</p>
     */
    private void guardTypeChange(Long tenantId, UpstreamIdpEntity existing, String newType) {
        String current = existing.getType() == null ? "" : existing.getType();
        if (current.equalsIgnoreCase(newType)) {
            return;
        }
        long links = linkCounts(tenantId, List.of(existing.getId())).getOrDefault(existing.getId(), 0L);
        if (links > 0) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "该上游已产生 " + links + " 条账号关联，不允许把类型从 " + existing.getType()
                            + " 改为 " + newType + "（open_id 的语义随类型变化，改类型会让历史登录方式全部失效、"
                            + "第二次登录重复建号）。请新建一个 " + newType + " 上游，"
                            + "确认新链路可用后再停用旧的");
        }
        log.warn("[federation] 上游身份源类型变更 id={} {} -> {}（尚无账号关联，允许）",
                existing.getId(), existing.getType(), newType);
    }

    /**
     * 组织落地的组合校验。
     *
     * <p>{@code mode=OFF} 时什么都不查：那是列默认值，保证不配置时行为不变。
     * 非 OFF 时四件事必须同时成立，缺一即保存失败：</p>
     * <ol>
     *   <li>{@code orgSourceId} 必填，且指向本租户存在、启用中的身份源——
     *       组织树是靠那条同步链路进到 IAM 的，源不存在就等于所有解析必然落空；</li>
     *   <li>该源的方向必须会把组织<b>送进</b> IAM（{@code INBOUND}/{@code BIDIRECTIONAL}）；</li>
     *   <li>该源的 {@code data_types} 必须覆盖 {@code ORG}（为 NULL 是按能力全同步，也算覆盖）；</li>
     *   <li>{@code orgClaimPath} 必填且词法合法。</li>
     * </ol>
     *
     * <p>为什么在保存期报错：解析不出组织时运行时的正确行为是「回落到 {@code targetOrgId}、
     * 记一条 WARN、登录继续」，这是为保住登录可用性刻意留下的软失败。配置错误会一直走这条分支，
     * 界面上没有差别，现象只是「这个人挂不上部门」。这种组合只能由保存期拦住，
     * 与 {@link #checkDefaultRoles} 同一理由。</p>
     */
    private void checkOrgLanding(Long tenantId, String mode, Long orgSourceId, String orgClaimPath) {
        if (LANDING_OFF.equals(mode)) {
            return;
        }
        if (orgSourceId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "orgLandingMode=" + mode
                    + " 时必须选择组织来源身份源（orgSourceId）：部门标识要按哪个源的 external_id"
                    + " 反查组织，没有来源就无从解析");
        }
        IdSourceEntity source = idSourceMapper.selectOne(new LambdaQueryWrapper<IdSourceEntity>()
                .eq(IdSourceEntity::getId, orgSourceId)
                .eq(IdSourceEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (source == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "组织来源身份源不存在或不属于本租户: " + orgSourceId);
        }
        if (!"ACTIVE".equalsIgnoreCase(source.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "组织来源身份源 " + source.getName()
                    + " 已停用；其组织树不再同步，登录时的部门解析将全部失败");
        }
        String dataTypes = source.getDataTypes();
        boolean coversOrg = dataTypes == null || dataTypes.isBlank()
                || Arrays.stream(dataTypes.split(","))
                        .anyMatch(item -> "ORG".equals(item.trim().toUpperCase(Locale.ROOT)));
        if (!coversOrg) {
            throw new BizException(ErrorCode.BAD_REQUEST, "组织来源身份源 " + source.getName()
                    + " 的数据分类没有勾选「组织（ORG）」：IAM 里根本没有它的部门，"
                    + "orgLandingMode=" + mode + " 的解析必然全部落空、每次登录只会回落到落地组织");
        }
        // 纯出站的源只会把 IAM 的组织往外推，部门树与 external_id 永远不会进 IAM，
        // 于是按 external_id 的反查必然落空——这个组合在界面上选得到，但结果只是静默回落
        if (SyncConstants.DIRECTION_OUTBOUND.equalsIgnoreCase(source.getDirection())) {
            throw new BizException(ErrorCode.BAD_REQUEST, "组织来源身份源 " + source.getName()
                    + " 的同步方向是「仅出站（OUTBOUND）」：它只把 IAM 的组织推出去，部门树不会进到这里，"
                    + "登录时的 external_id 反查必然全部落空、每次登录只回落到落地组织；"
                    + "请把该源改为 INBOUND/BIDIRECTIONAL，或换一个入站方向的源");
        }
        String path = orgClaimPath == null ? "" : orgClaimPath.trim();
        if (path.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "orgLandingMode=" + mode
                    + " 时必须填写部门标识的 claim 路径（orgClaimPath），"
                    + "例如企业微信的 department、钉钉的 dept_id_list");
        }
        if (path.length() > 128 || !CLAIM_PATH_PATTERN.matcher(path).matches()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "orgClaimPath 不是合法的点路径: " + orgClaimPath
                    + "；每段只允许字母、数字、下划线、中划线，多层用 . 分隔且不能有空段（如 user.department_id）");
        }
    }

    /** 归一化组织落地模式：留空按 {@code OFF}，非法取值当场拒绝。 */
    private String landingMode(String requested) {
        if (!hasText(requested)) {
            return LANDING_OFF;
        }
        String normalized = requested.trim().toUpperCase(Locale.ROOT);
        if (!LANDING_MODES.contains(normalized)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "orgLandingMode 只能是 " + LANDING_MODES
                    + "，当前值: " + requested);
        }
        return normalized;
    }

    /** 读回给界面：历史空值一律按 {@code OFF} 呈现，与运行时判据一致。 */
    private String landingModeOf(UpstreamIdpEntity entity) {
        return hasText(entity.getOrgLandingMode())
                ? entity.getOrgLandingMode().trim().toUpperCase(Locale.ROOT)
                : LANDING_OFF;
    }

    /**
     * 默认角色必须在保存时就核对：每一个角色都要真实存在且对本租户可见。
     *
     * <p>运行时 {@code FederationLoginService.grantDefaultRoles} 对认不出的角色只记一条 warn
     * 就跳过，配置能存下、界面照常回显，但该上游之后每次 JIT 建号的用户都静默少一个角色，
     * 线索只在登录日志里。</p>
     *
     * <p>校验对象是归一化之后、真正要落库的那一串，解析也复用运行时的
     * {@link SubjectTypes#splitTokens}（纯数字当角色 ID，其余当角色编码）。
     * 两边规则分叉会出现「保存时通过、登录时跳过」的偏差。</p>
     */
    private void checkDefaultRoles(Long tenantId, String storedRoles) {
        Set<String> tokens = SubjectTypes.splitTokens(storedRoles);
        if (tokens.isEmpty()) {
            return;
        }
        Set<Long> ids = new LinkedHashSet<>();
        List<String> codes = new ArrayList<>();
        for (String token : tokens) {
            Long roleId = SubjectTypes.parseId(token);
            if (roleId == null) {
                codes.add(token);
            } else {
                ids.add(roleId);
            }
        }
        List<String> missing = new ArrayList<>();
        Set<Long> knownIds = new LinkedHashSet<>();
        for (RoleEntity role : roleService.rolesByIds(tenantId, ids)) {
            knownIds.add(role.getId());
        }
        for (Long roleId : ids) {
            if (!knownIds.contains(roleId)) {
                missing.add(String.valueOf(roleId));
            }
        }
        for (String code : codes) {
            if (roleService.findRoleId(tenantId, code).isEmpty()) {
                missing.add(code);
            }
        }
        if (!missing.isEmpty()) {
            throw new BizException(ErrorCode.NOT_FOUND, "默认角色不存在或本租户不可见: " + missing
                    + "；defaultRoles 只接受角色 ID 或角色编码，已删除的角色与别的租户的角色都算不存在");
        }
    }

    private boolean secretRotated(Map<String, Object> merged, Map<String, Object> stored) {
        for (Map.Entry<String, Object> entry : merged.entrySet()) {
            if (!SourceConfigSecrets.isSensitiveKey(entry.getKey())) {
                continue;
            }
            Object oldValue = stored.get(entry.getKey());
            Object newValue = entry.getValue();
            if (oldValue == null ? newValue != null : !String.valueOf(oldValue).equals(String.valueOf(newValue))) {
                return true;
            }
        }
        for (String key : stored.keySet()) {
            if (SourceConfigSecrets.isSensitiveKey(key) && !merged.containsKey(key)) {
                return true;
            }
        }
        return false;
    }

    /** 审计明细只放结构与「凭据是否变更」，不放任何凭据值。 */
    private Map<String, Object> changeDetail(ProviderAdapter adapter, UpstreamIdpEntity entity,
                                            Map<String, Object> config, boolean secretRotated) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("type", adapter.type());
        detail.put("name", entity.getName());
        detail.put("accountLinkPolicy", entity.getAccountLinkPolicy());
        detail.put("autoProvision", entity.getAutoProvision());
        detail.put("jitEnabled", entity.getJitEnabled());
        detail.put("showOnLoginPage", entity.getShowOnLoginPage());
        detail.put("targetOrgId", entity.getTargetOrgId());
        detail.put("orgLandingMode", entity.getOrgLandingMode());
        detail.put("orgSourceId", entity.getOrgSourceId());
        detail.put("orgClaimPath", entity.getOrgClaimPath());
        detail.put("defaultRoles", entity.getDefaultRoles());
        detail.put("trustedEmailDomains", entity.getTrustedEmailDomains());
        detail.put("configKeys", new ArrayList<>(config.keySet()));
        detail.put("secretFields", secretFieldNames(config));
        detail.put("secretRotated", secretRotated);
        return detail;
    }

    private List<String> secretFieldNames(Map<String, Object> config) {
        List<String> names = new ArrayList<>();
        config.forEach((key, value) -> {
            if (SourceConfigSecrets.isSensitiveKey(key) && value != null && !String.valueOf(value).isBlank()) {
                names.add(key);
            }
        });
        return names;
    }

    /**
     * 属性映射存库前的归一化与词表校验。
     *
     * <p>校验的是归一化之后的那份：键值为空的条目会被丢掉，
     * 拿原始入参去校验会把「填了一个空串」报成非法目标，而它不会落库。</p>
     */
    String normalizeMapping(Long tenantId, Map<String, String> mapping) {
        if (mapping == null || mapping.isEmpty()) {
            return null;
        }
        Map<String, String> normalized = new LinkedHashMap<>();
        mapping.forEach((key, value) -> {
            if (key != null && !key.isBlank() && value != null && !value.isBlank()) {
                normalized.put(key.trim(), value.trim());
            }
        });
        if (normalized.isEmpty()) {
            return null;
        }
        validateMappingTargets(tenantId, normalized.keySet());
        return JsonUtils.toJson(normalized);
    }

    private void validateMappingTargets(Long tenantId, Set<String> targets) {
        Set<String> supported = fieldCatalog.names(UpstreamAttributeFieldProvider.USAGE, tenantId);
        List<String> unmappable = targets.stream().filter(UNMAPPABLE_TARGETS::containsKey).sorted().toList();
        if (!unmappable.isEmpty()) {
            StringBuilder reasons = new StringBuilder();
            for (String target : unmappable) {
                if (!reasons.isEmpty()) {
                    reasons.append("；");
                }
                reasons.append(target).append(" —— ").append(UNMAPPABLE_TARGETS.get(target));
            }
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "上游属性映射目标不允许配置：" + reasons + "。可映射的目标 " + supported);
        }
        List<String> unknown = targets.stream()
                .filter(target -> !supported.contains(target))
                .sorted()
                .toList();
        if (!unknown.isEmpty()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "上游属性映射目标 " + unknown + " 不会被生效：登录后只会在日志里留一条 debug，"
                            + "界面上却照常显示这条映射。可映射的目标 " + supported);
        }
    }

    private static Map<String, String> unmappableTargets() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("externalId", "它是上游身份与本地账号的关联主键，映射能改它就等于把这条上游身份指到另一个人身上");
        map.put("unionId", "它与 externalId 一样是关联主键（同一上游跨应用的统一标识），改它等于换了一个人");
        map.put("emailVerified", "它是「按邮箱自动关联」唯一的信任来源，映射能把它设成已验证，"
                + "一次配置失误就能把上游身份挂到别人的本地账号上（账号接管）");
        return Collections.unmodifiableMap(map);
    }

    private String joinRoles(List<String> roles) {
        if (roles == null || roles.isEmpty()) {
            return null;
        }
        String joined = roles.stream()
                .filter(item -> item != null && !item.isBlank())
                .map(String::trim)
                .distinct()
                .reduce((left, right) -> left + "," + right)
                .orElse("");
        if (joined.isEmpty()) {
            return null;
        }
        if (joined.length() > 512) {
            throw new BizException(ErrorCode.BAD_REQUEST, "defaultRoles 过多，逗号拼接后超过列宽 512");
        }
        return joined;
    }

    /**
     * 可信邮箱域名归一化：trim、转小写、剥掉误填的 {@code @} 前缀与末尾根点、去重、逐项校验，逗号拼接落库。
     *
     * <p>与 {@link #joinRoles} 一样，在保存期就把真正要落库的那一份定死，运行期
     * {@code FederationLoginService.isTrustedEmailDomain} 只按逗号切开比对，不再做容错解析——
     * 两边规则分叉会出现「保存时通过、登录时匹配不上」的静默偏差。</p>
     *
     * <p>保留 {@code .} 前缀（如 {@code .company.com}）作为「连同子域一起信任」的约定，与运行期匹配规则一致。
     * 非法域名当场拒绝而不是静默丢弃：一个拼错的域名不会报错，只会让本该自动关联的邮箱永远匹配不上。</p>
     */
    private String joinTrustedDomains(List<String> domains) {
        if (domains == null || domains.isEmpty()) {
            return null;
        }
        List<String> normalized = new ArrayList<>();
        for (String raw : domains) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            String domain = raw.trim().toLowerCase(Locale.ROOT);
            if (domain.startsWith("@")) {
                domain = domain.substring(1).trim();
            }
            boolean includeSubdomains = domain.startsWith(".");
            String host = includeSubdomains ? domain.substring(1) : domain;
            while (host.endsWith(".")) {
                host = host.substring(0, host.length() - 1);
            }
            if (host.isEmpty() || host.length() > 253 || !DOMAIN_PATTERN.matcher(host).matches()) {
                throw new BizException(ErrorCode.BAD_REQUEST, "trustedEmailDomains 含非法域名: " + raw.trim()
                        + "；只接受形如 company.com 的域名，需要连子域一起信任请写成 .company.com");
            }
            String canonical = (includeSubdomains ? "." : "") + host;
            if (!normalized.contains(canonical)) {
                normalized.add(canonical);
            }
        }
        if (normalized.isEmpty()) {
            return null;
        }
        String joined = String.join(",", normalized);
        if (joined.length() > 1000) {
            throw new BizException(ErrorCode.BAD_REQUEST, "trustedEmailDomains 过多，逗号拼接后超过列宽 1000");
        }
        return joined;
    }

    private String policy(String requested) {
        if (!hasText(requested)) {
            return POLICY_AUTO_BY_EMAIL;
        }
        String normalized = requested.trim().toUpperCase(Locale.ROOT);
        if (!POLICIES.contains(normalized)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "accountLinkPolicy 只能是 " + POLICIES
                    + "，当前值: " + requested);
        }
        return normalized;
    }

    private void evictCaches() {
        for (String prefix : CACHE_PREFIXES) {
            int evicted = cache.evictPrefix(prefix);
            if (evicted > 0) {
                log.debug("[federation] 配置变更，清理缓存 {} 条: {}", prefix, evicted);
            }
        }
    }

    private UpstreamIdpVO toVO(UpstreamIdpEntity entity, long linkCount, String tenantCode) {
        Map<String, Object> stored = JsonUtils.toMap(entity.getConfig());
        Map<String, Object> masked = secrets.maskTree(stored);
        List<String> secretFields = new ArrayList<>();
        stored.forEach((key, value) -> {
            if (SourceConfigSecrets.isSensitiveKey(key) && value != null && !String.valueOf(value).isBlank()) {
                secretFields.add(key);
            }
        });
        ProviderCatalogVO catalog = providerRegistry.find(entity.getType())
                .map(ProviderAdapter::catalog)
                .orElse(null);
        return UpstreamIdpVO.builder()
                .id(entity.getId())
                .tenantId(entity.getTenantId())
                .code(entity.getCode())
                .name(entity.getName())
                .type(entity.getType())
                .typeLabel(catalog == null ? entity.getType() : catalog.getLabel())
                .logo(entity.getLogo())
                .icon(entity.getIcon())
                .config(masked)
                .secretFields(secretFields)
                .secretConfigured(!secretFields.isEmpty())
                .attributeMapping(attributeMappingOf(entity))
                .accountLinkPolicy(entity.getAccountLinkPolicy())
                .autoProvision(toBool(entity.getAutoProvision()))
                .targetOrgId(entity.getTargetOrgId())
                .orgLandingMode(landingModeOf(entity))
                .orgSourceId(entity.getOrgSourceId())
                .orgClaimPath(entity.getOrgClaimPath())
                .defaultRoles(splitRoles(entity.getDefaultRoles()))
                .trustedEmailDomains(splitRoles(entity.getTrustedEmailDomains()))
                .jitEnabled(toBool(entity.getJitEnabled()))
                .showOnLoginPage(toBool(entity.getShowOnLoginPage()))
                .sortNo(entity.getSortNo())
                .buttonText(entity.getButtonText())
                .buttonColor(entity.getButtonColor())
                .status(entity.getStatus())
                .lastUsedAt(entity.getLastUsedAt())
                .createdAt(entity.getCreatedAt())
                .updatedAt(entity.getUpdatedAt())
                .createdBy(entity.getCreatedBy())
                .redirectUri(samlAcsOrCallback(entity, tenantCode))
                .authorizeUrl(authorizeUrl(entity.getCode(), null))
                .spEntityId(samlSpEntityId(entity, tenantCode))
                .spMetadataUrl(samlMetadataUrl(entity, tenantCode))
                .linkCount(linkCount)
                .build();
    }

    /**
     * 本租户该条上游的 SAML 断言消费地址（ACS），形如
     * {@code https://host/sso/upstream/acme/corp-saml/callback}；非 SAML 行返回通用回调地址。
     *
     * <p>SAML 行的地址里一定带租户段，理由见 {@link SamlUpstreamEndpoints#acs}。解析不出租户编码时
     * 返回 null（界面显示「未提供」），不给出不带租户段的地址：该地址不接收断言，
     * 登记后会在对接时报 {@code Destination 不匹配}。</p>
     */
    private String samlAcsOrCallback(UpstreamIdpEntity entity, String tenantCode) {
        if (!TYPE_SAML.equalsIgnoreCase(entity.getType())) {
            return callbackUri(entity.getCode());
        }
        if (!hasText(tenantCode)) {
            log.warn("[upstream] 无法解析出租户编码，SAML 上游 {} 的 ACS 不能对外给出", entity.getCode());
            return null;
        }
        return SamlUpstreamEndpoints.acs(baseUrl, tenantCode, entity.getCode());
    }

    /**
     * 本平台的 SP entityID，仅 {@code type=SAML} 时给出。
     *
     * <p>它是断言 {@code Audience} 里要比对的精确字符串，录入错一个字符只会得到上游的
     * {@code Invalid audience}，因此回显绝对值，不由人工拼接。</p>
     */
    private String samlSpEntityId(UpstreamIdpEntity entity, String tenantCode) {
        String acs = samlAcsOrCallback(entity, tenantCode);
        return acs == null ? null : SamlUpstreamEndpoints.spEntityId(acs);
    }

    /**
     * SP 元数据的<b>绝对</b>地址，供上游 IdP 的管理台直接拉取。
     *
     * <p>租户在<b>路径</b>里而不在查询串里：上游是<b>服务端</b>来拉这份元数据的，它不会带
     * {@code X-Tenant-Code}，而单域名多租户部署里 Host 只能解析到默认租户。用 {@code ?tenant=}
     * 传租户时漏参数会拉到默认租户的元数据，而那份元数据结构合法、上游不报错，
     * 直到第一次登录才以 audience 不匹配暴露。租户放在路径里可从构造上排除漏参数。</p>
     */
    private String samlMetadataUrl(UpstreamIdpEntity entity, String tenantCode) {
        String entityId = samlSpEntityId(entity, tenantCode);
        return entityId == null ? null : entityId + SamlUpstreamEndpoints.METADATA_SUFFIX;
    }

    /**
     * 租户编码，用来把租户拼进管理员复制到上游的 ACS / SP entityID / 元数据地址。
     * 解析不到时回 null 让三个地址一起消失，不构造不带租户段的地址：那种地址不接收断言，
     * 登记后会在对接时报 {@code Destination 不匹配}。
     */
    private String tenantCodeOf(long tenantId) {
        return tenantResolver.resolveById(tenantId)
                .map(TenantResolver.TenantInfo::code)
                .orElse(null);
    }

    /** 管理员需要登记到上游应用里的回调地址（绝对地址，含协议与端口）。
     *
     * <p>只用于 OIDC/OAuth2/CAS 这一类靠 {@code redirect_uri} 精确比对的上游；
     * SAML 的 ACS 必须走 {@link SamlUpstreamEndpoints#acs} 带上租户段。</p> */
    public String callbackUri(String code) {
        return ProviderConfig.trimSlash(baseUrl) + SamlUpstreamEndpoints.BASE_PATH + "/" + code
                + SamlUpstreamEndpoints.ACS_SUFFIX;
    }

    /**
     * SAML 上游的 ACS，登录链路与元数据发布共用。
     *
     * @param tenantCode 租户编码的<b>规范值</b>（从 {@link TenantResolver} 解析出来，不是请求原文）
     * @param code       {@code nxi_upstream_idp.code}
     */
    public String samlAcsUri(String tenantCode, String code) {
        return SamlUpstreamEndpoints.acs(baseUrl, tenantCode, code);
    }

    private String authorizeUrl(String code, String tenantCode) {
        String path = SamlUpstreamEndpoints.BASE_PATH + "/" + code + "/authorize";
        return hasText(tenantCode) ? path + "?tenant=" + FederationHttpClient.urlEncode(tenantCode) : path;
    }

    private List<String> splitRoles(String joined) {
        if (!hasText(joined)) {
            return List.of();
        }
        return Arrays.stream(joined.split(","))
                .map(String::trim)
                .filter(item -> !item.isEmpty())
                .distinct()
                .toList();
    }

    private Integer flag(Boolean value, boolean defaultValue) {
        return value == null ? (defaultValue ? 1 : 0) : (value ? 1 : 0);
    }

    private Boolean toBool(Integer value) {
        return value != null && value == 1;
    }

    private String emptyToNull(String value) {
        return hasText(value) ? value.trim() : null;
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static String upper(String value) {
        return hasText(value) ? value.trim().toUpperCase(Locale.ROOT) : null;
    }

    private void audit(Long tenantId, String eventType, AuditResult result, Long targetId, String targetName,
                       Map<String, Object> detail) {
        audit(tenantId, eventType, result, targetId, targetName, detail,
                result == AuditResult.SUCCESS ? AuditSeverity.INFO : AuditSeverity.WARN,
                null, null);
    }

    private void audit(Long tenantId, String eventType, AuditResult result, Long targetId, String targetName,
                       Map<String, Object> detail, AuditSeverity severity, String errorCode, String errorMessage) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.CONFIG)
                .eventType(eventType)
                .action(eventType.substring(eventType.indexOf('.') + 1))
                .result(result)
                .severity(severity)
                .actorType("USER")
                .actorId(SecurityUtils.currentUserId() == null ? null : String.valueOf(SecurityUtils.currentUserId()))
                .actorName(SecurityUtils.currentUsername())
                .targetType("UPSTREAM_IDP")
                .targetId(targetId == null ? null : String.valueOf(targetId))
                .targetName(targetName)
                .resource("upstream-idp")
                .detail(detail)
                .errorCode(errorCode)
                .errorMessage(errorMessage)
                .build());
    }
}

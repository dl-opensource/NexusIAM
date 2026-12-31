package com.nexusiam.bootstrap;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.nexusiam.app.service.SigningKeyService;
import com.nexusiam.app.vo.SigningKeyVO;
import com.nexusiam.authz.dto.RoleSaveRequest;
import com.nexusiam.authz.entity.PermissionEntity;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AppScopes;
import com.nexusiam.authz.support.PermissionDefinition;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.dto.OrgSaveRequest;
import com.nexusiam.identity.dto.TenantSaveRequest;
import com.nexusiam.identity.dto.UserCreateRequest;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.PasswordService;
import com.nexusiam.identity.service.TenantService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.policy.service.PolicySeedProvider;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * 幂等初始化：默认租户 → 根组织 → 平台管理员 → 内置权限点 → 内置角色 → 内置策略 → 控制台 OIDC 客户端。
 * 每一步都先探测再写入，重复启动不产生重复数据，也不会覆盖运维已有的修改。
 */
@Slf4j
@Component
@Order(10)
@RequiredArgsConstructor
public class DataBootstrap implements ApplicationRunner {

    /**
     * 随仓库公开的平台管理员默认口令，同时是「该口令仍在生效」的判据：账号实际持有的口令只要还
     * 等于它，就必须补上首登改密标记。
     */
    public static final String PUBLISHED_ADMIN_PASSWORD = "Nexusiam@2026";

    private final TenantMapper tenantMapper;
    private final OrgMapper orgMapper;
    private final UserMapper userMapper;
    private final TenantService tenantService;
    private final OrgService orgService;
    private final UserService userService;
    private final PasswordService passwordService;
    private final PermissionService permissionService;
    private final RoleService roleService;
    private final ObjectProvider<SubjectRoleService> subjectRoleServiceProvider;
    private final ObjectProvider<PolicySeedProvider> policySeedProvider;
    private final ObjectProvider<RegisteredClientRepository> registeredClientRepositoryProvider;
    private final ObjectProvider<DataCryptoService> dataCryptoServiceProvider;
    private final ObjectProvider<SigningKeyService> signingKeyServiceProvider;
    private final JdbcTemplate jdbcTemplate;

    @Value("${nexusiam.bootstrap.enabled:true}")
    private boolean enabled;

    @Value("${nexusiam.bootstrap.tenant-code:default}")
    private String tenantCode;

    @Value("${nexusiam.bootstrap.tenant-name:NexusIAM 默认租户}")
    private String tenantName;

    @Value("${nexusiam.bootstrap.admin-username:admin}")
    private String adminUsername;

    @Value("${nexusiam.bootstrap.admin-password:" + PUBLISHED_ADMIN_PASSWORD + "}")
    private String adminPassword;

    @Value("${nexusiam.bootstrap.admin-email:admin@nexusiam.local}")
    private String adminEmail;

    @Value("${nexusiam.bootstrap.console-client-id:nexusiam-console}")
    private String consoleClientId;

    @Value("${nexusiam.base-url:http://localhost:8080}")
    private String baseUrl;

    @Value("${nexusiam.cors.allowed-origins:http://localhost:5173,http://localhost:5174}")
    private String allowedOrigins;

    /** 初始化时生成的平台级签名密钥规格，逗号分隔；信创环境可加上 SM2。 */
    @Value("${nexusiam.bootstrap.signing-algorithms:RSA2048}")
    private String signingAlgorithms;

    @Override
    public void run(ApplicationArguments args) {
        if (!enabled) {
            log.info("nexusiam.bootstrap.enabled=false，跳过初始化");
            return;
        }
        try {
            warmUpMasterKey();
            Long tenantId = TenantContext.runAs(TenantContext.PLATFORM_TENANT_ID, true, true, this::ensureTenant);
            Long rootOrgId = TenantContext.runAs(tenantId, true, true, () -> ensureRootOrg(tenantId));
            Long adminId = TenantContext.runAs(tenantId, true, true, () -> ensureAdmin(tenantId, rootOrgId));
            TenantContext.runAs(tenantId, true, true, () -> {
                ensurePermissions(tenantId);
                ensureRoles(tenantId);
                grantBootstrapRole(tenantId, adminId, BuiltInCatalog.TENANT_ADMIN);
                return null;
            });
            TenantContext.runAs(TenantContext.PLATFORM_TENANT_ID, true, true, () -> {
                ensurePermissions(TenantContext.PLATFORM_TENANT_ID);
                ensureRoles(TenantContext.PLATFORM_TENANT_ID);
                grantBootstrapRole(TenantContext.PLATFORM_TENANT_ID, adminId, BuiltInCatalog.PLATFORM_ADMIN);
                return null;
            });
            TenantContext.runAs(tenantId, true, true, () -> {
                seedPolicies(tenantId);
                return null;
            });
            TenantContext.runAs(TenantContext.PLATFORM_TENANT_ID, true, true, () -> {
                seedPolicies(TenantContext.PLATFORM_TENANT_ID);
                ensureSigningKeys();
                ensureOidcClients();
                return null;
            });
            log.info("NexusIAM 初始化完成：租户={}({}) 管理员={} 根组织={}",
                    tenantCode, tenantId, adminUsername, rootOrgId);
        } catch (Exception e) {
            // 不得忽略异常：compose 与 k8s 只探测 /actuator/health，DB 与 Redis 正常时探针报 UP，
            // 编排系统会将流量导入无法登录的副本。这些步骤没有事务，第 N 步失败会留下前
            // N-1 步的数据（如管理员已创建而权限目录为空）。因此进程以非 0 退出，compose 显示
            // Exited(1)、k8s 显示 CrashLoopBackOff。每一步都幂等，修正配置后重启即可恢复；
            // 需要空库启动时用 nexusiam.bootstrap.enabled=false 显式声明。
            log.error("NexusIAM 初始化失败，拒绝以不完整数据启动: {}", e.getMessage(), e);
            throw new IllegalStateException("NexusIAM 初始化失败，服务拒绝启动；原因见上方堆栈。"
                    + "修复数据库或配置后重启即可（播种是幂等的）；"
                    + "确认不需要播种时设置 BOOTSTRAP_ENABLED=false 显式跳过。", e);
        }
    }

    /** 触发 KEK 与租户 DEK 落库，避免首个业务请求承担密钥生成延迟。 */
    private void warmUpMasterKey() {
        DataCryptoService crypto = dataCryptoServiceProvider.getIfAvailable();
        if (crypto == null) {
            return;
        }
        try {
            String probe = crypto.encrypt(TenantContext.PLATFORM_TENANT_ID, "nexusiam-bootstrap-probe");
            crypto.decrypt(probe);
        } catch (Exception e) {
            log.warn("主密钥预热失败: {}", e.getMessage());
        }
    }

    /**
     * 生成并激活平台级签名密钥。全新部署跳过该步骤会使 {@code JwkSourceFactory} 回退到内存默认密钥：
     * 不落库、重启即失效，已签发的 ID Token / Access Token 全部无法验签。已存在 ACTIVE 密钥时不执行
     * 任何操作，避免每次重启轮换在用密钥。
     */
    private void ensureSigningKeys() {
        SigningKeyService keyService = signingKeyServiceProvider.getIfAvailable();
        if (keyService == null) {
            return;
        }
        for (String raw : signingAlgorithms.split(",")) {
            String algorithm = raw.trim();
            if (algorithm.isEmpty()) {
                continue;
            }
            try {
                if (keyService.activeKey(TenantContext.PLATFORM_TENANT_ID, algorithm,
                        SigningKeyService.USAGE_SIGNING) != null) {
                    continue;
                }
                SigningKeyVO key = keyService.rotate(TenantContext.PLATFORM_TENANT_ID, algorithm,
                        SigningKeyService.USAGE_SIGNING, "系统初始化生成");
                log.info("已生成平台级签名密钥: alg={}, kid={}", algorithm, key.getKid());
            } catch (Exception e) {
                // 单个算法失败（如运行环境缺少国密支持）不应中断其余初始化
                log.warn("生成平台级签名密钥失败: alg={}", algorithm, e);
            }
        }
    }

    private Long ensureTenant() {
        TenantEntity existing = tenantMapper.selectOne(new LambdaQueryWrapper<TenantEntity>()
                .eq(TenantEntity::getCode, tenantCode)
                .last("LIMIT 1"));
        if (existing != null) {
            return existing.getId();
        }
        TenantSaveRequest request = new TenantSaveRequest();
        request.setCode(tenantCode);
        request.setName(tenantName);
        request.setDisplayName(tenantName);
        request.setPlan("ENTERPRISE");
        request.setDefaultLocale("zh-CN");
        request.setIsDefault(true);
        request.setFederationEnabled(true);
        request.setMaxUsers(100000);
        // 另外三项配额显式写 0（不限），表明这是决定而非遗漏：引导租户是平台自己的运营租户，
        // 上传品牌资源、安装集成应用、运行管理控制台不应受套餐额度限制。客户租户的限额由平台管理员
        // 在「平台设置 → 租户」中逐项设置
        request.setMaxApps(0);
        request.setMaxStorageBytes(0L);
        request.setMaxApiRpm(0);
        request.setRemark("系统初始化创建");
        Long id = tenantService.create(request);
        tenantService.markDefault(id);
        log.info("创建默认租户 {} -> id={}", tenantCode, id);
        return id;
    }

    private Long ensureRootOrg(Long tenantId) {
        // 根组织落库时 parent_id 是 0 而不是 NULL，只按 isNull 查询恒不命中，
        // 第二次启动即触发租户内 code 唯一约束（组织编码已存在: ROOT）。
        OrgEntity existing = orgMapper.selectOne(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getTenantId, tenantId)
                .and(w -> w.isNull(OrgEntity::getParentId).or().eq(OrgEntity::getParentId, 0L))
                .orderByAsc(OrgEntity::getId)
                .last("LIMIT 1"));
        if (existing != null) {
            return existing.getId();
        }
        OrgSaveRequest request = new OrgSaveRequest();
        request.setCode("ROOT");
        request.setName(tenantName);
        request.setType("COMPANY");
        request.setSortNo(0);
        request.setStatus("ACTIVE");
        Long id = orgService.create(tenantId, request);
        log.info("创建根组织 -> id={}", id);
        return id;
    }

    /** 包级可见：口令强制改密的两条路径需要直接被测到（见 {@code DataBootstrapAdminPasswordTest}）。 */
    Long ensureAdmin(Long tenantId, Long rootOrgId) {
        UserEntity existing = userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getTenantId, tenantId)
                .eq(UserEntity::getUsername, adminUsername)
                .last("LIMIT 1"));
        if (existing != null) {
            markPlatformAdmin(existing.getId());
            boolean mustChange = requirePasswordChangeIfStillPublished(tenantId, existing);
            logAdminPasswordState(mustChange);
            return existing.getId();
        }
        UserCreateRequest request = new UserCreateRequest();
        request.setUsername(adminUsername);
        request.setEmail(adminEmail);
        request.setDisplayName("平台管理员");
        request.setRealName("平台管理员");
        request.setNickname("admin");
        request.setLocale("zh-CN");
        request.setStatus("ACTIVE");
        request.setUserType("EMPLOYEE");
        request.setPrimaryOrgId(rootOrgId);
        request.setOrgIds(rootOrgId == null ? List.of() : List.of(rootOrgId));
        request.setRawPassword(adminPassword);
        // 引导账号默认不强制首登改密，交付后可直接登录；但口令仍是随仓库公开的默认值时必须强制
        // 改密，否则这把公开口令一直有效。已自行改过口令的部署不受影响。
        request.setMustChangePassword(PUBLISHED_ADMIN_PASSWORD.equals(adminPassword));
        request.setRemark("系统初始化创建的平台管理员");
        Long userId = userService.create(tenantId, request);
        markPlatformAdmin(userId);
        log.info("创建平台管理员 {} -> id={}", adminUsername, userId);
        logAdminPasswordState(Boolean.TRUE.equals(request.getMustChangePassword()));
        return userId;
    }

    /**
     * 存量库中管理员仍使用公开默认口令时，补充首登改密标记。
     *
     * <p>不得只比对配置值：播种只为不存在的管理员建号，不覆盖存量账号的口令。将
     * BOOTSTRAP_ADMIN_PASSWORD 改为强口令并重启后，播种因账号已存在而跳过，库中该条仍是公开
     * 默认值。因此此处比对账号实际持有的口令：只有仍等于公开默认值才补标记，已自行修改口令的
     * 账号不会被要求改密。</p>
     *
     * @return 该账号当前是否处于「必须先改密」状态
     */
    private boolean requirePasswordChangeIfStillPublished(Long tenantId, UserEntity existing) {
        if (Integer.valueOf(1).equals(existing.getMustChangePassword())) {
            return true;
        }
        boolean stillPublished;
        try {
            stillPublished = passwordService.verifyPassword(tenantId, existing.getId(), PUBLISHED_ADMIN_PASSWORD);
        } catch (Exception e) {
            // 无法核验时按「不是默认口令」处理：漏一次强制改密优于因一次异常拒绝正常账号
            log.warn("无法核验平台管理员口令是否为公开默认值，跳过强制改密: {}", e.getMessage());
            return false;
        }
        if (!stillPublished) {
            return false;
        }
        userMapper.update(null, new LambdaUpdateWrapper<UserEntity>()
                .eq(UserEntity::getId, existing.getId())
                .set(UserEntity::getMustChangePassword, 1));
        log.warn("平台管理员 {} 仍在使用公开的默认口令，已标记为必须先改密", existing.getUsername());
        return true;
    }

    /**
     * 输出平台管理员当前的口令状态。按账号实际持有的标记说话，而不是无条件提示「首次登录后请修改
     * 默认口令」：用 BOOTSTRAP_ADMIN_PASSWORD 配了强口令时账号没有强制改密标记、登录不会被拦；
     * 而配置已换成强口令但库里仍是公开默认值时（见 {@link #requirePasswordChangeIfStillPublished}），
     * 需要指明该改哪一处。有标记就说明会被拦，没有标记就说明口令不是公开默认值。
     */
    private void logAdminPasswordState(boolean mustChange) {
        if (mustChange) {
            log.warn("平台管理员 {} 被标记为必须先改密，首次登录会被要求立即改密"
                    + "（BOOTSTRAP_ADMIN_PASSWORD 只在账号首次创建时生效，改它不会覆盖已有账号的口令）。"
                    + "网关默认绑定 0.0.0.0，在改密完成之前这把随仓库公开的口令是公网可尝试的："
                    + "先到者会占住该账号并把它改成自己的口令。", adminUsername);
        } else {
            log.info("平台管理员 {} 的口令不是公开默认值，未强制首登改密", adminUsername);
        }
    }

    private void markPlatformAdmin(Long userId) {
        jdbcTemplate.update("UPDATE nxi_user SET is_platform_admin = 1 WHERE id = ?", userId);
    }

    /** 播内置权限点目录。租户侧与平台侧各跑一趟，两份共用同一份 {@link BuiltInCatalog}。 */
    private void ensurePermissions(Long tenantId) {
        List<PermissionDefinition> definitions = BuiltInCatalog.permissions();
        int created = permissionService.ensureBuiltInPermissions(tenantId, definitions);
        if (created > 0) {
            log.info("租户 {} 初始化内置权限点 {} 个", tenantId, created);
        }
    }

    /** 播内置角色目录，可见性理由同 {@link #ensurePermissions}。 */
    private void ensureRoles(Long tenantId) {
        for (BuiltInCatalog.BuiltInRole definition : BuiltInCatalog.roles()) {
            Optional<RoleEntity> existing = roleService.findByCode(tenantId, definition.code());
            // 「找到了」不等于「本租户拥有」：RoleMapper.selectByCode 的范围是 tenant_id IN (0, ?)，含平台级下发。
            if (existing.isPresent() && !tenantId.equals(existing.get().getTenantId())) {
                // 命中的是平台级行（tenant_id = 0），既不能绑定也不能补副本，只能跳过：
                //   · RoleService.requireOwned 拒绝租户修改平台内置角色；
                //   · RoleService.create 的查重使用同一个 findByCode，平台行存在即判「角色编码已存在」。
                // 平台级内置角色的权限绑定由下面 runAs(PLATFORM_TENANT_ID) 那一次执行维护，租户直接继承
                // （角色列表按 tenant_id IN (0, ?) 查询，可见）。引导租户在空库上不进入该分支：
                // 其执行早于平台行创建，findByCode 未命中，因此创建租户自有行。
                log.debug("租户 {} 继承平台级内置角色 {}，跳过", tenantId, definition.code());
                continue;
            }
            Long roleId;
            if (existing.isPresent()) {
                // 内置标记由新建路径的 create(tenantId, request, true) 写定，重启只维护权限绑定
                roleId = existing.get().getId();
            } else {
                RoleSaveRequest request = new RoleSaveRequest();
                request.setCode(definition.code());
                request.setName(definition.name());
                request.setDescription(definition.description());
                request.setType(RoleService.TYPE_SYSTEM);
                request.setScopeType("TENANT");
                // 出厂角色属于 IAM 平台自身。RoleService 会把 null 归一成 0，这里显式写出归档档位
                request.setAppId(AppScopes.PLATFORM_APP_ID);
                request.setRiskLevel(definition.riskLevel());
                request.setStatus(RoleService.STATUS_ACTIVE);
                request.setReviewIntervalDays(90);
                request.setMutuallyExclusive(mutuallyExclusiveOf(definition.code()));
                roleId = roleService.create(tenantId, request, true);
                log.info("租户 {} 初始化内置角色 {} -> id={}", tenantId, definition.code(), roleId);
            }
            bindPermissions(tenantId, roleId, definition);
        }
    }

    private void bindPermissions(Long tenantId, Long roleId, BuiltInCatalog.BuiltInRole definition) {
        Set<String> codes = BuiltInCatalog.permissionCodesOf(definition);
        if (codes.isEmpty()) {
            return;
        }
        // 只认平台档：某个业务应用同步进来的同名权限码不属于出厂目录，
        // 拿它去绑内置角色会被 RoleService 的跨应用绑定守卫当场拒绝，启动就失败了。
        List<PermissionEntity> permissions = permissionService.findByCodes(
                tenantId, codes, AppScopes.PLATFORM_APP_ID);
        if (permissions.isEmpty()) {
            return;
        }
        Set<Long> ids = new LinkedHashSet<>();
        resolveByCode(tenantId, permissions).values().forEach(permission -> ids.add(permission.getId()));
        List<Long> current = roleService.permissionIdsOf(tenantId, roleId);
        if (new LinkedHashSet<>(current).equals(ids)) {
            return;
        }
        roleService.bindPermissions(tenantId, roleId, ids);
    }

    /**
     * 把 {@code findByCodes} 的结果按编码收敛成一行：租户副本优先，缺失才回落平台行。
     * {@code findByCodes} 的租户范围是 {@code [0, 当前租户]}，出厂权限点两边各有一份，第二次启动起
     * 同一编码返回两行；不收敛会让 id 集合变成 2N，{@code bindPermissions} 的相等判断永远不成立，
     * 每次重启都往租户角色追加一批平台权限 id。
     */
    private Map<String, PermissionEntity> resolveByCode(Long tenantId, List<PermissionEntity> permissions) {
        long owner = tenantId == null ? TenantContext.PLATFORM_TENANT_ID : tenantId;
        Map<String, PermissionEntity> byCode = new LinkedHashMap<>();
        for (PermissionEntity permission : permissions) {
            PermissionEntity kept = byCode.get(permission.getCode());
            if (kept == null || (permission.getTenantId() != null && permission.getTenantId() == owner)) {
                byCode.put(permission.getCode(), permission);
            }
        }
        return byCode;
    }

    /** 职责分离：管理员与审计员互斥，符合等保与 SOC 2 的不相容职务要求。 */
    private List<String> mutuallyExclusiveOf(String roleCode) {
        return switch (roleCode) {
            case "PLATFORM_ADMIN", "TENANT_ADMIN" -> List.of("AUDITOR", "COMPLIANCE_OFFICER");
            case "AUDITOR", "COMPLIANCE_OFFICER" -> List.of("PLATFORM_ADMIN", "TENANT_ADMIN", "USER_ADMIN");
            case "USER_ADMIN" -> List.of("AUDITOR");
            default -> List.of();
        };
    }

    /**
     * 把内置角色绑定到引导管理员。角色与权限点只是目录，授权判定读主体-角色绑定，缺少这一步
     * 管理员登录后会处处 403。
     */
    private void grantBootstrapRole(Long tenantId, Long adminId, BuiltInCatalog.BuiltInRole definition) {
        SubjectRoleService subjectRoleService = subjectRoleServiceProvider.getIfAvailable();
        if (subjectRoleService == null || adminId == null) {
            return;
        }
        Optional<RoleEntity> role = roleService.findByCode(tenantId, definition.code());
        if (role.isEmpty()) {
            log.warn("租户 {} 缺少内置角色 {}，跳过管理员授权", tenantId, definition.code());
            return;
        }
        Long roleId = role.get().getId();
        if (subjectRoleService.effectiveRoleIds(tenantId, SubjectTypes.USER, adminId).contains(roleId)) {
            return;
        }
        subjectRoleService.grant(tenantId, SubjectTypes.USER, adminId, roleId, null,
                null, null, null, null, "系统初始化授予", "system", false);
        log.info("已将内置角色 {} 授予管理员 {}（租户 {}）", definition.code(), adminId, tenantId);
    }

    private Void seedPolicies(Long tenantId) {
        PolicySeedProvider provider = policySeedProvider.getIfAvailable();
        if (provider != null) {
            provider.seedIfAbsent(tenantId);
        }
        return null;
    }

    private void ensureOidcClients() {
        RegisteredClientRepository repository = registeredClientRepositoryProvider.getIfAvailable();
        if (repository == null) {
            log.warn("RegisteredClientRepository 未就绪，跳过 OIDC 客户端初始化");
            return;
        }
        ensureConsoleClient(repository);
    }

    /** 控制台自身：公共客户端 + PKCE，令牌仅用于会话桥接。 */
    private void ensureConsoleClient(RegisteredClientRepository repository) {
        if (repository.findByClientId(consoleClientId) != null) {
            return;
        }
        RegisteredClient client = RegisteredClient.withId(CodecUtils.uuid())
                .clientId(consoleClientId)
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri(consoleRedirectUri())
                .postLogoutRedirectUri(baseUrl.replaceAll("/+$", ""))
                .scope("openid")
                .scope("profile")
                .scope("email")
                .scope("phone")
                .scope("offline_access")
                .clientSettings(ClientSettings.builder()
                        .requireAuthorizationConsent(false)
                        .requireProofKey(true)
                        .build())
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofHours(2))
                        .refreshTokenTimeToLive(Duration.ofDays(7))
                        .reuseRefreshTokens(false)
                        .build())
                .clientName("NexusIAM 控制台")
                .build();
        repository.save(client);
        log.info("注册控制台 OIDC 客户端 {}", consoleClientId);
    }

    private String consoleRedirectUri() {
        String firstOrigin = allowedOrigins.split(",")[0].trim();
        return (firstOrigin.isBlank() ? "http://localhost:5173" : firstOrigin.replaceAll("/+$", ""))
                + "/oauth2/callback";
    }
}

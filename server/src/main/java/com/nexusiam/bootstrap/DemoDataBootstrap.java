package com.nexusiam.bootstrap;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.app.dto.AppUpsertRequest;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.service.AppService;
import com.nexusiam.app.service.OidcClientRegistrar;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.dto.GroupMemberRequest;
import com.nexusiam.identity.dto.OrgSaveRequest;
import com.nexusiam.identity.dto.UserCreateRequest;
import com.nexusiam.identity.dto.UserGroupSaveRequest;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserGroupEntity;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.mapper.UserGroupMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.UserGroupService;
import com.nexusiam.identity.service.UserService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * 演示数据播种，默认关闭。空控制台的每个页面都要使用者自己造数据才看得懂，
 * 而审计链、策略分层、职责分离这些能力恰恰无法靠截图传达，因此提供这个开关：
 * 打开后立刻有组织架构、用户、用户组与应用，登录、签发令牌与哈希链校验当场可跑。
 *
 * <p>失败处理与 {@link DataBootstrap} 刻意相反。那边任何异常都要让进程以非 0 退出，
 * 否则编排系统只探测 /actuator/health，会把流量导入一个无法登录的副本；这边只是
 * 可选的展示数据，全部异常收敛为一条 WARN，绝不因为演示数据把一次正常部署拖成启动失败。</p>
 *
 * <p>幂等靠先探测再写入：组织、用户、用户组、应用各自按唯一编码查一遍，已存在即跳过，
 * 因此重复启动与升级都不会产生副本，也不会覆盖使用者后来改过的数据。</p>
 *
 * <p>不播种任何「只在创建时返回一次」的凭据。应用密钥、服务账号密钥与 API Key 的明文
 * 只在创建响应里出现一次，落进日志就等于落进数据卷并可能被日志采集带走，与演示价值不成比例；
 * 需要凭据时在控制台轮换查看即可。</p>
 */
@Slf4j
@Component
@Order(20)
@RequiredArgsConstructor
public class DemoDataBootstrap implements ApplicationRunner {

    /** 演示账号共用的口令。未配置时整段播种跳过，见 {@link #run}。 */
    @Value("${nexusiam.bootstrap.demo-data.password:}")
    private String demoPassword;

    @Value("${nexusiam.bootstrap.enabled:true}")
    private boolean bootstrapEnabled;

    @Value("${nexusiam.bootstrap.demo-data.enabled:false}")
    private boolean enabled;

    /** 演示数据挂在引导租户下，与平台自身的运营租户保持一致。 */
    @Value("${nexusiam.bootstrap.tenant-code:default}")
    private String tenantCode;

    private final TenantMapper tenantMapper;
    private final OrgMapper orgMapper;
    private final UserMapper userMapper;
    private final UserGroupMapper userGroupMapper;
    private final AppMapper appMapper;
    private final OrgService orgService;
    private final UserService userService;
    private final UserGroupService userGroupService;
    private final AppService appService;
    private final RoleService roleService;
    private final ObjectProvider<SubjectRoleService> subjectRoleServiceProvider;

    /** 组织种子：编码、名称、类型、上级编码（为空表示挂在根组织下）。 */
    private record OrgSeed(String code, String name, String type, String parentCode) {
    }

    /** 用户种子：用户名、姓名、邮箱、主组织、岗位、工号、要绑的内置角色编码。 */
    private record UserSeed(String username, String name, String email, String orgCode,
                            String jobTitle, String employeeNo, String roleCode) {
    }

    private static final List<OrgSeed> ORGS = List.of(
            new OrgSeed("DEMO_RD", "研发中心", "DEPARTMENT", null),
            new OrgSeed("DEMO_RD_BE", "后端组", "TEAM", "DEMO_RD"),
            new OrgSeed("DEMO_RD_FE", "前端组", "TEAM", "DEMO_RD"),
            new OrgSeed("DEMO_QA", "质量保障组", "DEPARTMENT", null),
            new OrgSeed("DEMO_PRODUCT", "产品部", "DEPARTMENT", null),
            new OrgSeed("DEMO_OPS", "综合管理部", "DEPARTMENT", null));

    /**
     * 邮箱一律用 RFC 2606 保留的 example.com，工号与岗位都是虚构值，保证这份数据
     * 不会被当成真实个人信息，也不会被下游系统当成可投递地址。
     */
    private static final List<UserSeed> USERS = List.of(
            new UserSeed("demo.alice", "爱丽丝", "alice@example.com", "DEMO_RD_BE",
                    "后端工程师", "EMP-10001", null),
            new UserSeed("demo.bob", "鲍伯", "bob@example.com", "DEMO_RD_FE",
                    "前端工程师", "EMP-10002", null),
            new UserSeed("demo.carol", "卡罗尔", "carol@example.com", "DEMO_QA",
                    "测试工程师", "EMP-10003", null),
            new UserSeed("demo.dave", "戴夫", "dave@example.com", "DEMO_PRODUCT",
                    "产品经理", "EMP-10004", null),
            // USER_ADMIN 与 AUDITOR 刻意分给两个人：同一主体同时持有会被职责分离矩阵拒绝，
            // 拆开既是正确用法，也让「管理员与审计员互斥」在控制台里看得见摸得着。
            new UserSeed("demo.erin", "艾琳", "erin@example.com", "DEMO_OPS",
                    "身份管理员", "EMP-10005", BuiltInCatalog.USER_ADMIN.code()),
            new UserSeed("demo.auditor", "审计员", "auditor@example.com", "DEMO_OPS",
                    "安全审计员", "EMP-10006", BuiltInCatalog.AUDITOR.code()));

    private static final String GROUP_STATIC = "DEMO_CORE";
    private static final String GROUP_DYNAMIC = "DEMO_ENGINEERING";
    /** 动态组规则：按主组织的编码取人，字段名来自 UserGroupService 的求值上下文。 */
    private static final String GROUP_DYNAMIC_RULE = "department_code in [\"DEMO_RD\", \"DEMO_RD_BE\", \"DEMO_RD_FE\", \"DEMO_QA\"]";

    private static final String APP_OIDC = "demo-webapp";
    private static final String APP_API = "demo-batch-api";

    @Override
    public void run(ApplicationArguments args) {
        if (!bootstrapEnabled || !enabled) {
            return;
        }
        if (demoPassword == null || demoPassword.isBlank()) {
            log.warn("nexusiam.bootstrap.demo-data.enabled=true 但没有配置 "
                    + "nexusiam.bootstrap.demo-data.password，跳过演示数据播种。"
                    + "演示口令必须由部署方指定：随仓库公开一个固定口令，等于给每个忘记关掉开关的实例留一把万能钥匙。");
            return;
        }
        try {
            Long tenantId = TenantContext.runAs(TenantContext.PLATFORM_TENANT_ID, true, true, this::locateTenant);
            if (tenantId == null) {
                log.warn("未找到引导租户 {}，跳过演示数据播种", tenantCode);
                return;
            }
            Long rootOrgId = TenantContext.runAs(tenantId, true, true, () -> rootOrgId());
            if (rootOrgId == null) {
                log.warn("引导租户 {} 还没有根组织，跳过演示数据播种", tenantCode);
                return;
            }
            int[] counts = TenantContext.runAs(tenantId, true, true, () -> seedAll(tenantId));
            log.info("演示数据播种完成：组织 +{}、用户 +{}、用户组 +{}、应用 +{}。"
                            + "演示账号口令见部署方配置的 BOOTSTRAP_DEMO_PASSWORD；"
                            + "OIDC 客户端 {} 可直接对接，审计链可在「审计日志」页校验。",
                    counts[0], counts[1], counts[2], counts[3], APP_OIDC);
        } catch (Exception e) {
            // 有意不向外抛，理由见类注释。
            log.warn("演示数据播种未完成，不影响平台启动与既有功能：{}", e.toString());
            log.debug("演示数据播种异常明细", e);
        }
    }

    private Long locateTenant() {
        TenantEntity tenant = tenantMapper.selectOne(new LambdaQueryWrapper<TenantEntity>()
                .eq(TenantEntity::getCode, tenantCode)
                .last("LIMIT 1"));
        return tenant == null ? null : tenant.getId();
    }

    /** 根组织的 parent_id 落库时是 0 而不是 NULL，两个条件都要认，否则恒不命中。 */
    private Long rootOrgId() {
        OrgEntity root = orgMapper.selectOne(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getTenantId, TenantContext.actingTenantId())
                .and(w -> w.isNull(OrgEntity::getParentId).or().eq(OrgEntity::getParentId, 0L))
                .orderByAsc(OrgEntity::getId)
                .last("LIMIT 1"));
        return root == null ? null : root.getId();
    }

    /** @return 各类对象的实际新增数，仅用于日志汇总。 */
    private int[] seedAll(Long tenantId) {
        int orgs = seedOrgs(tenantId);
        Map<String, Long> orgIds = orgIndex(tenantId);
        int users = seedUsers(tenantId, orgIds);
        int groups = seedGroups(tenantId);
        int apps = seedApps(tenantId);
        return new int[]{orgs, users, groups, apps};
    }

    private int seedOrgs(Long tenantId) {
        Long root = rootOrgId();
        Map<String, Long> known = orgIndex(tenantId);
        int created = 0;
        for (OrgSeed seed : ORGS) {
            if (known.containsKey(seed.code())) {
                continue;
            }
            Long parentId = seed.parentCode() == null ? root : known.getOrDefault(seed.parentCode(), root);
            OrgSaveRequest request = new OrgSaveRequest();
            request.setCode(seed.code());
            request.setName(seed.name());
            request.setType(seed.type());
            request.setParentId(parentId);
            request.setSortNo(known.size() + 1);
            request.setStatus("ACTIVE");
            known.put(seed.code(), orgService.create(tenantId, request));
            created++;
        }
        return created;
    }

    /** 按编码索引本租户的组织，用于「先探测再写入」与父子挂接。 */
    private Map<String, Long> orgIndex(Long tenantId) {
        Map<String, Long> map = new LinkedHashMap<>();
        orgMapper.selectList(new LambdaQueryWrapper<OrgEntity>()
                        .eq(OrgEntity::getTenantId, tenantId))
                .forEach(org -> map.put(org.getCode(), org.getId()));
        return map;
    }

    private int seedUsers(Long tenantId, Map<String, Long> orgIds) {
        int created = 0;
        for (UserSeed seed : USERS) {
            if (userExists(tenantId, seed.username())) {
                continue;
            }
            Long orgId = orgIds.get(seed.orgCode());
            UserCreateRequest request = new UserCreateRequest();
            request.setUsername(seed.username());
            request.setDisplayName(seed.name());
            request.setRealName(seed.name());
            request.setNickname(seed.username().replace("demo.", ""));
            request.setEmail(seed.email());
            request.setLocale("zh-CN");
            request.setStatus("ACTIVE");
            request.setUserType("EMPLOYEE");
            request.setJobTitle(seed.jobTitle());
            request.setEmployeeNo(seed.employeeNo());
            request.setHireDate(LocalDate.now().minusMonths(14));
            request.setPrimaryOrgId(orgId);
            request.setOrgIds(orgId == null ? List.of() : List.of(orgId));
            request.setRawPassword(demoPassword);
            // 演示账号不强制首登改密：强制改密会把「登录进去看看」这条路拦断，
            // 而演示数据本身只应在受控环境启用。
            request.setMustChangePassword(false);
            request.setRemark("演示数据，可安全删除");
            Long userId = userService.create(tenantId, request);
            grantRole(tenantId, userId, seed.roleCode());
            created++;
        }
        return created;
    }

    private boolean userExists(Long tenantId, String username) {
        return userMapper.selectCount(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getTenantId, tenantId)
                .eq(UserEntity::getUsername, username)) > 0;
    }

    /** 绑定内置角色。角色行不存在时只跳过：内置目录由 DataBootstrap 负责，不该在这里补。 */
    private void grantRole(Long tenantId, Long userId, String roleCode) {
        if (roleCode == null || userId == null) {
            return;
        }
        SubjectRoleService subjectRoleService = subjectRoleServiceProvider.getIfAvailable();
        if (subjectRoleService == null) {
            return;
        }
        Optional<RoleEntity> role = roleService.findByCode(tenantId, roleCode);
        if (role.isEmpty()) {
            log.warn("租户 {} 缺少内置角色 {}，跳过演示账号的角色绑定", tenantId, roleCode);
            return;
        }
        Long roleId = role.get().getId();
        if (subjectRoleService.effectiveRoleIds(tenantId, SubjectTypes.USER, userId).contains(roleId)) {
            return;
        }
        subjectRoleService.grant(tenantId, SubjectTypes.USER, userId, roleId, null,
                null, null, null, null, "演示数据授予", "system", false);
    }

    private int seedGroups(Long tenantId) {
        int created = 0;
        if (!groupExists(tenantId, GROUP_STATIC)) {
            UserGroupSaveRequest request = new UserGroupSaveRequest();
            request.setCode(GROUP_STATIC);
            request.setName("核心成员");
            request.setDescription("演示用静态组：人工维护成员，用于展示按组授权");
            request.setType(UserGroupService.TYPE_STATIC);
            request.setStatus("ACTIVE");
            Long groupId = userGroupService.create(tenantId, request);
            List<Long> members = userIds(tenantId, List.of("demo.alice", "demo.bob", "demo.dave"));
            if (!members.isEmpty()) {
                GroupMemberRequest memberRequest = new GroupMemberRequest();
                memberRequest.setUserIds(members);
                userGroupService.addMembers(tenantId, groupId, memberRequest);
            }
            created++;
        }
        if (!groupExists(tenantId, GROUP_DYNAMIC)) {
            UserGroupSaveRequest request = new UserGroupSaveRequest();
            request.setCode(GROUP_DYNAMIC);
            request.setName("工程与质量");
            request.setDescription("演示用动态组：按主组织编码自动取人，周期重算");
            request.setType(UserGroupService.TYPE_DYNAMIC);
            request.setRuleExpression(GROUP_DYNAMIC_RULE);
            request.setRefreshIntervalMinutes(60);
            request.setStatus("ACTIVE");
            userGroupService.create(tenantId, request);
            created++;
        }
        return created;
    }

    private boolean groupExists(Long tenantId, String code) {
        return userGroupMapper.selectCount(new LambdaQueryWrapper<UserGroupEntity>()
                .eq(UserGroupEntity::getTenantId, tenantId)
                .eq(UserGroupEntity::getCode, code)) > 0;
    }

    private List<Long> userIds(Long tenantId, List<String> usernames) {
        List<Long> ids = new ArrayList<>();
        for (String username : usernames) {
            UserEntity user = userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                    .eq(UserEntity::getTenantId, tenantId)
                    .eq(UserEntity::getUsername, username)
                    .last("LIMIT 1"));
            if (user != null) {
                ids.add(user.getId());
            }
        }
        return ids;
    }

    private int seedApps(Long tenantId) {
        int created = 0;
        if (!appExists(tenantId, APP_OIDC)) {
            AppUpsertRequest request = new AppUpsertRequest();
            request.setCode(APP_OIDC);
            request.setName("演示 Web 应用");
            request.setDescription("公共客户端 + PKCE，可直接用授权码流程联调");
            request.setProtocol("OIDC");
            request.setCategory("演示");
            request.setVisibleInPortal(true);
            request.setRedirectUris(List.of("http://localhost:8081/callback"));
            Map<String, Object> config = new LinkedHashMap<>();
            config.put(OidcClientRegistrar.CFG_GRANT_TYPES,
                    List.of("authorization_code", "refresh_token"));
            config.put(OidcClientRegistrar.CFG_SCOPES,
                    List.of("openid", "profile", "email", "offline_access"));
            // 选公共客户端而不是机密客户端：机密客户端的口令只在创建响应里出现一次，
            // 播种阶段没有安全的地方可以交接它。
            config.put(OidcClientRegistrar.CFG_CLIENT_AUTH_METHODS, List.of("none"));
            config.put(OidcClientRegistrar.CFG_REQUIRE_PROOF_KEY, true);
            config.put(OidcClientRegistrar.CFG_REQUIRE_CONSENT, false);
            request.setConfig(config);
            appService.create(request);
            created++;
        }
        if (!appExists(tenantId, APP_API)) {
            AppUpsertRequest request = new AppUpsertRequest();
            request.setCode(APP_API);
            request.setName("演示批处理接口");
            request.setDescription("API 协议应用，默认走 client_credentials；"
                    + "凭据只在创建时返回一次，需要时在控制台轮换查看");
            request.setProtocol("API");
            request.setCategory("演示");
            request.setVisibleInPortal(false);
            Map<String, Object> config = new LinkedHashMap<>();
            config.put(OidcClientRegistrar.CFG_GRANT_TYPES, List.of("client_credentials"));
            config.put(OidcClientRegistrar.CFG_SCOPES, List.of("demo:batch"));
            request.setConfig(config);
            appService.create(request);
            created++;
        }
        return created;
    }

    private boolean appExists(Long tenantId, String code) {
        return appMapper.selectCount(new LambdaQueryWrapper<AppEntity>()
                .eq(AppEntity::getTenantId, tenantId)
                .eq(AppEntity::getCode, code)) > 0;
    }
}

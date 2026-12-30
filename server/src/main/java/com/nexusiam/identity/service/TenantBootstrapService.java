package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.dto.OrgSaveRequest;
import com.nexusiam.identity.dto.TenantAdminBootstrapRequest;
import com.nexusiam.identity.dto.TenantAdminBootstrapVO;
import com.nexusiam.identity.dto.UserCreateRequest;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.support.UserStatusFlow;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

/**
 * 为<b>启动之后创建的租户</b>补充第一个管理员。
 *
 * <p>{@link TenantService#create} 只插入一行 {@code nxi_tenant}：不建根组织、不建用户、不建角色。
 * 因此新建租户无法登录：用户列表为空，
 * 平台管理员也无法为其建号（{@code UserController} 的建号端点将租户固定为
 * {@code SecurityUtils.currentTenantId()}，不接受 tenantId 参数），
 * 自助注册即使开启也不授予任何角色，只能通过直接修改数据库完成。</p>
 *
 * <p>本类提供该缺失路径。<b>刻意不写成 {@code TenantService} 的一个方法：</b>
 * {@code UserService.create} 会调用 {@code tenantService.checkUserQuota}，即 {@code UserService → TenantService}；
 * 若 {@code TenantService} 反向依赖 {@code UserService}，在 {@code @RequiredArgsConstructor} 下
 * 即构成构造器注入环，Spring 启动失败。独立成类则无环：本类只被其它类注入，不注入同层服务。</p>
 *
 * <p>与 {@code DataBootstrap} 的关系是<b>平行</b>而非复用：引导流程运行在没有 SecurityContext 的启动期，
 * 需播种 166 个权限点与 10 个内置角色，并将管理员标记为平台管理员；本类运行在已认证的平台管理员请求中，
 * 出厂权限与角色目录<b>已经存在</b>（{@code RoleMapper.selectByCode} 的 {@code tenant_id IN (0, #{tenantId})}
 * 会将平台目录行下发给任何租户），因此只执行「建根组织 → 建号 → 绑 TENANT_ADMIN」三步，
 * 不重复播种，也<b>绝不</b>将新租户的管理员标记为 {@code is_platform_admin}，否则其可管理所有租户。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class TenantBootstrapService {

    /**
     * 与 {@code BuiltInCatalog.TENANT_ADMIN.code()} 同值，由
     * {@code TenantBootstrapServiceTest#tenantAdminRoleCodeMatchesBuiltInCatalog} 固定。
     *
     * <p>不直接引用 {@code BuiltInCatalog}：它位于 {@code bootstrap} 包，而 {@code bootstrap} 已依赖
     * {@code identity.service}，反向引用会构成包环。同包下的 {@code UserDirectoryPortImpl} 采用同一方式。</p>
     */
    private static final String ROLE_TENANT_ADMIN = "TENANT_ADMIN";

    /**
     * 口令重试次数。
     *
     * <p>{@code generateStrongPassword()} 每次生成 16 个新随机字符，短用户名偶然出现在其中
     * 的概率极低，重试一次通常即可通过。无法通过重试解决的情形是用户名恰为固定后缀 {@code A1@} 的子串
     * （例如 {@code a1}、{@code 1@}），此时 {@code disallowUsername} 每次都会命中，
     * 增加次数无效，因此直接返回违规项，由管理员更换用户名。</p>
     */
    private static final int PASSWORD_ATTEMPTS = 3;

    private final TenantService tenantService;
    private final UserService userService;
    private final OrgService orgService;
    private final OrgMapper orgMapper;
    private final PasswordService passwordService;
    private final PasswordPolicyService policyService;
    private final RoleService roleService;
    private final SubjectRoleService subjectRoleService;
    private final AuditService auditService;

    /**
     * 创建租户的首个管理员，返回一次性明文口令。
     *
     * <p>全程一个事务：绑角色失败时一并回滚建号，不留下可登录但所有请求返回 403 的部分完成管理员。</p>
     *
     * <p>租户中已有用户时同样允许调用（首位管理员离职、口令遗失且邮箱不可用等场景），
     * 用户名重复由 {@code UserService.create} 的 {@code USER_EXISTS} 拒绝。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public TenantAdminBootstrapVO bootstrapAdmin(Long tenantId, TenantAdminBootstrapRequest request) {
        tenantService.requirePlatformAdmin();
        TenantEntity tenant = tenantService.requireTenant(tenantId);
        if (!TenantService.STATUS_ACTIVE.equals(tenant.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "租户当前状态为 " + tenant.getStatus() + "，只有启用中的租户才能初始化管理员");
        }
        String username = request.getUsername().trim();
        // 口令在切换上下文之前生成：策略按目标租户读取，与上下文无关，
        // 先生成再落库可保证校验与写入使用同一份策略。
        String password = generateCompliantPassword(tenantId, username);

        Long userId = TenantContext.runAs(tenantId, true,
                () -> doBootstrap(tenant, username, request, password));
        audit(tenant, username, userId, request.getReason().trim());

        return TenantAdminBootstrapVO.builder()
                .tenantId(tenant.getId())
                .tenantCode(tenant.getCode())
                .tenantName(tenant.getName())
                .userId(userId)
                .username(username)
                .displayName(request.getDisplayName() == null || request.getDisplayName().isBlank()
                        ? username : request.getDisplayName().trim())
                .email(request.getEmail())
                .password(password)
                .mustChangePassword(true)
                .roleCode(ROLE_TENANT_ADMIN)
                .build();
    }

    private Long doBootstrap(TenantEntity tenant, String username,
                             TenantAdminBootstrapRequest request, String password) {
        Long tenantId = tenant.getId();
        Long rootOrgId = ensureRootOrg(tenantId, tenant.getName());

        UserCreateRequest create = new UserCreateRequest();
        create.setUsername(username);
        create.setEmail(request.getEmail());
        create.setDisplayName(request.getDisplayName() == null || request.getDisplayName().isBlank()
                ? username : request.getDisplayName().trim());
        create.setNickname(username);
        create.setLocale(tenant.getDefaultLocale());
        create.setStatus(UserStatusFlow.ACTIVE);
        create.setUserType("EMPLOYEE");
        create.setPrimaryOrgId(rootOrgId);
        create.setOrgIds(rootOrgId == null ? List.of() : List.of(rootOrgId));
        create.setRawPassword(password);
        // 系统生成的口令没有经过任何人的脑子，必须逼着首登改掉
        create.setMustChangePassword(true);
        create.setRemark("租户首个管理员，由平台管理员初始化");
        Long userId = userService.create(tenantId, create);
        grantTenantAdmin(tenantId, userId);
        return userId;
    }

    /**
     * 租户没有根组织就补一个，返回根组织 ID。
     *
     * <p>探测口径与 {@code DataBootstrap.ensureRootOrg} 逐字一致：根组织的 {@code parent_id} 落库是
     * <b>0 而不是 NULL</b>，只按 {@code isNull} 查询恒不命中，第二次调用即触发租户内组织编码唯一约束
     * （组织编码已存在: ROOT），使幂等操作变为一次性操作。</p>
     */
    private Long ensureRootOrg(Long tenantId, String tenantName) {
        OrgEntity existing = orgMapper.selectOne(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getTenantId, tenantId)
                .and(w -> w.isNull(OrgEntity::getParentId).or().eq(OrgEntity::getParentId, OrgService.ROOT_PARENT_ID))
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
        log.info("租户 {} 初始化根组织 -> id={}", tenantId, id);
        return id;
    }

    /**
     * 绑定内置的租户管理员角色。
     *
     * <p>找不到角色<b>即抛出异常</b>，不返回已创建但无权限的结果：此类账号可登录，
     * 界面为空或所有请求返回 403，排查成本高于直接失败。进入该分支只有一种情况：
     * 出厂角色目录未播种（{@code BOOTSTRAP_ENABLED=false} 且 DBA 预建的库中未插入平台目录行），
     * 该情形属于必须先修正的配置问题。</p>
     */
    private void grantTenantAdmin(Long tenantId, Long userId) {
        Optional<RoleEntity> role = roleService.findByCode(tenantId, ROLE_TENANT_ADMIN);
        if (role.isEmpty()) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "未找到内置角色 " + ROLE_TENANT_ADMIN + "，无法授予租户管理员权限；"
                            + "请确认出厂角色目录已播种（以 BOOTSTRAP_ENABLED=true 启动一次）");
        }
        Long roleId = role.get().getId();
        if (subjectRoleService.effectiveRoleIds(tenantId, SubjectTypes.USER, userId).contains(roleId)) {
            return;
        }
        subjectRoleService.grant(tenantId, SubjectTypes.USER, userId, roleId, null,
                null, null, null, null, "租户首个管理员初始化", SecurityUtils.currentUsername(), false);
        log.info("租户 {} 已将 {} 授予用户 {}", tenantId, ROLE_TENANT_ADMIN, userId);
    }

    /**
     * 生成一个<b>确实满足生效策略</b>的口令。
     *
     * <p>不能跳过校验：{@code UserService.create} 走的是 {@code setInitialPassword}，
     * 它内部就会拿策略校一遍，所以「绕过」既不可能也不该——生成口令不等于可以不受策略约束。
     * 这里只是把失败从「建号建到一半抛异常」提前成「还没写库就知道不行」。</p>
     */
    private String generateCompliantPassword(Long tenantId, String username) {
        List<String> violations = List.of();
        for (int attempt = 0; attempt < PASSWORD_ATTEMPTS; attempt++) {
            String candidate = passwordService.generateStrongPassword();
            violations = policyService.validate(tenantId, candidate, username);
            if (violations.isEmpty()) {
                return candidate;
            }
        }
        // 违规项里只有策略描述，不含口令本身；仍然刻意不拼 candidate 进去
        throw new BizException(ErrorCode.PASSWORD_POLICY_VIOLATION,
                "系统生成的口令不满足当前生效的密码策略（" + String.join("；", violations)
                        + "）；请调整密码策略，或换一个不会出现在口令中的用户名");
    }

    /**
     * 平台级审计：与其它租户管理事件（{@code tenant.created} 等）同一条链。
     *
     * <p>明细<b>只记录口令是否由系统生成</b>，不记录口令本身：该记录进入哈希链、
     * 被审计导出并在控制台列表展开，明文口令出现在任何一处即构成长期泄露。
     * 口径与 {@code PasswordService.adminResetPassword} 的 {@code addDetail("generated", …)} 一致。</p>
     */
    private void audit(TenantEntity tenant, String username, Long userId, String reason) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(TenantContext.PLATFORM_TENANT_ID)
                .category(AuditCategory.CONFIG)
                .eventType("tenant.admin_bootstrapped")
                .result(AuditResult.SUCCESS)
                .targetType("TENANT")
                .targetId(String.valueOf(tenant.getId()))
                .targetName(tenant.getName())
                .build();
        event.addDetail("tenantCode", tenant.getCode())
                .addDetail("adminUserId", userId)
                .addDetail("adminUsername", username)
                .addDetail("roleCode", ROLE_TENANT_ADMIN)
                .addDetail("passwordGenerated", true)
                .addDetail("mustChangePassword", true)
                .addDetail("reason", reason);
        auditService.record(event);
    }
}

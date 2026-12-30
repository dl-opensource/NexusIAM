package com.nexusiam.openapi.catalog;

import com.nexusiam.app.dto.AppQuery;
import com.nexusiam.app.service.AppService;
import com.nexusiam.authz.dto.PermissionQuery;
import com.nexusiam.authz.dto.PermissionSaveRequest;
import com.nexusiam.authz.dto.RolePermissionBindRequest;
import com.nexusiam.authz.dto.RoleQuery;
import com.nexusiam.authz.dto.RoleSaveRequest;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.identity.dto.GroupMemberRequest;
import com.nexusiam.identity.dto.OrgSaveRequest;
import com.nexusiam.identity.dto.StatusChangeRequest;
import com.nexusiam.identity.dto.TenantVO;
import com.nexusiam.identity.dto.UserCreateRequest;
import com.nexusiam.identity.dto.UserGroupSaveRequest;
import com.nexusiam.identity.dto.UserOrgBindRequest;
import com.nexusiam.identity.dto.UserQuery;
import com.nexusiam.identity.dto.UserUpdateRequest;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.TenantService;
import com.nexusiam.identity.service.UserGroupService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.openapi.dto.DirectoryQuery;
import com.nexusiam.openapi.dto.OpenApiDeleteOptions;
import com.nexusiam.openapi.dto.OpenApiGroupQuery;
import com.nexusiam.openapi.dto.OpenApiOrgTreeQuery;
import com.nexusiam.openapi.dto.OpenApiTenantQuery;
import com.nexusiam.openapi.service.DirectorySyncService;
import com.nexusiam.openapi.support.OpenApiInvocation;
import com.nexusiam.openapi.support.OpenApiOperation;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpMethod;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 出厂开放接口目录：既是执行入口，也是文档的唯一事实源。
 *
 * <p>每条操作直接调用平台自身的 Service，不经过控制器的 {@code SecurityUtils.requirePermission}：
 * 调用主体是应用而非用户，用户的角色授权在此不适用。授权由
 * {@link com.nexusiam.openapi.service.OpenApiGrantService} 按 {@code app_id + permission_code} 判定，
 * 两者不能互相替代：应用被授予 {@code user:read}，不代表任何持有该应用令牌的人能读用户。</p>
 *
 * <p>操作中出现的每个 {@code permission} 都必须是 {@code BuiltInCatalog} 已播种的编码。
 * 不存在的编码在界面上被勾选后不会生效，且该失效无任何报错，难以定位。</p>
 *
 * <p><b>唯一例外是目录同步的数据集码</b>（{@code directory:<数据集>:read}）。它们不在 IAM 权限点表中，
 * 只存在于应用授权表 {@code nxi_open_api_grant}：角色归用户、开放 API 归应用，将对
 * {@code /open/v1} 无作用的码置入权限点树会使管理员误认为已授权。</p>
 */
@Component
@RequiredArgsConstructor
public class FactoryApiCatalog {

    /** 授权表中的通配码：表示该应用可用本租户的全部开放接口。 */
    public static final String WILDCARD = "*";

    private static final String GROUP_ACCESS = "接入与自检";
    private static final String GROUP_USER = "用户管理";
    private static final String GROUP_ORG = "组织管理";
    private static final String GROUP_GROUP = "用户组管理";
    private static final String GROUP_ROLE = "角色管理";
    private static final String GROUP_PERMISSION = "权限点管理";
    private static final String GROUP_TENANT = "租户管理";
    private static final String GROUP_APP = "应用管理";
    private static final String GROUP_DIRECTORY = "目录同步";

    /**
     * 目录同步的数据集。每个数据集一条权限码 {@code directory:<数据集>:read}，
     * 与操作编码 {@code directory.<数据集>.<动作>} 一一对应（见 {@link #datasetOf}）。
     *
     * <p>按数据集拆分而非共用一个 {@code directory:read}：同步侧往往只需要其中几张表
     * （例如仅导出用户与关系表），共用一个码会将读用户与读权限树绑定在一起，
     * 而权限树暴露整个平台的授权结构。</p>
     */
    private static final List<String> DIRECTORY_DATASETS = List.of(
            "tenant", "user", "org", "group", "role", "permission", "app",
            "user-org", "group-member", "role-permission");

    /**
     * 只能由平台管理员授予的开放 API 权限码。
     *
     * <p>它们同时授予跨租户导出能力，因此比普通权限码多两道限制：平台租户的应用默认持有，
     * 其它应用必须由<b>平台管理员</b>显式授予。通配 {@code *} <b>不</b>包含它们：{@code *}
     * 是租户管理员也可保存的值，使其带上跨租户能力等价于将租户管理员提升为平台管理员。
     * 授予侧的限制见 {@code OpenApiGrantService}。</p>
     */
    public static final Set<String> PLATFORM_ONLY_PERMISSIONS = directoryPermissions();

    private static final Pattern PATH_VARIABLE = Pattern.compile("\\{([^/}]+)}");

    private final UserService userService;
    private final OrgService orgService;
    private final UserGroupService userGroupService;
    private final RoleService roleService;
    private final PermissionService permissionService;
    private final TenantService tenantService;
    private final AppService appService;
    private final DirectorySyncService directorySyncService;

    private final Map<String, OpenApiOperation> byCode = new LinkedHashMap<>();

    /** 匹配顺序：路径变量少的在前，段数多的在前，保证 {@code /permissions/tree} 不被 {@code /permissions/{id}} 抢先匹配。 */
    private final List<OpenApiOperation> ordered = new ArrayList<>();

    private final AntPathMatcher matcher = new AntPathMatcher();

    @PostConstruct
    void init() {
        registerAccess();
        registerUsers();
        registerOrgs();
        registerGroups();
        registerRoles();
        registerPermissions();
        registerTenants();
        registerApps();
        registerDirectory();
        ordered.sort(Comparator
                .comparingInt((OpenApiOperation operation) -> operation.pathVariables().size())
                .thenComparing(operation -> -operation.path().length()));
        // 启动期对账：byCode 与 ordered 必须同源同量。add() 只写 byCode 时，
        // 表现为文档页空白、授权码清单空白、所有出厂接口返回接口不存在，
        // 而编译、启动、页面加载三处均不报错，该静默残缺只能在启动时拦截。
        if (ordered.size() != byCode.size()) {
            throw new IllegalStateException("开放 API 目录与执行入口不一致: ordered="
                    + ordered.size() + ", byCode=" + byCode.size());
        }
        // 目录同步的权限码由数据集常量生成，而实际登记使用由操作编码推出的那一份。
        // 两侧漂移的后果是静默的：多出的码在授权页勾选后不被识别，漏掉的码既不会被作为跨租户能力
        // 拦截、也不会出现在授权页上，两个方向均无报错，仅调用方收到 403。
        Set<String> derived = new LinkedHashSet<>();
        ordered.stream().filter(operation -> GROUP_DIRECTORY.equals(operation.group()))
                .forEach(operation -> derived.add(directoryPermission(datasetOf(operation.code()))));
        if (!derived.equals(PLATFORM_ONLY_PERMISSIONS)) {
            throw new IllegalStateException("目录同步权限码与数据集常量不一致: derived="
                    + derived + ", declared=" + PLATFORM_ONLY_PERMISSIONS);
        }
    }

    // ============================== 对外查询接口 ==============================

    /** 全部操作，文档与运维接口共用。 */
    public List<OpenApiOperation> operations() {
        return List.copyOf(ordered);
    }

    public Optional<OpenApiOperation> findByCode(String code) {
        return Optional.ofNullable(code == null ? null : byCode.get(code.trim()));
    }

    public OpenApiOperation requireByCode(String code) {
        return findByCode(code).orElseThrow(() ->
                new BizException(ErrorCode.NOT_FOUND, "出厂操作不存在: " + code));
    }

    /**
     * 按方法与路径匹配操作。路径是相对 {@code /open/v1} 的部分，如 {@code /users/12}。
     */
    public Optional<Match> match(HttpMethod method, String path) {
        if (method == null || path == null) {
            return Optional.empty();
        }
        String normalized = path.startsWith("/") ? path : "/" + path;
        for (OpenApiOperation operation : ordered) {
            if (operation.method() != method || !matcher.match(operation.path(), normalized)) {
                continue;
            }
            return Optional.of(new Match(operation, matcher.extractUriTemplateVariables(
                    operation.path(), normalized)));
        }
        return Optional.empty();
    }

    /**
     * 授权界面可勾选的权限码清单。取自操作目录本身，而非权限点表的全量：
     * 纳入 {@code audit:verify} 这类与开放接口无关的码，会使管理员选出永不生效的授权。
     */
    public List<PermissionView> permissionViews() {
        Map<String, PermissionView> views = new LinkedHashMap<>();
        for (OpenApiOperation operation : ordered) {
            if (operation.permission() == null) {
                continue;
            }
            boolean platformOnly = PLATFORM_ONLY_PERMISSIONS.contains(operation.permission());
            views.merge(operation.permission(),
                    new PermissionView(operation.permission(), operation.group(), 1, platformOnly,
                            platformOnly ? operation.name() : null),
                    (left, right) -> new PermissionView(left.code(), left.group(),
                            left.operations() + 1, left.platformOnly(), left.name()));
        }
        return List.copyOf(views.values());
    }

    /** 已登记的全部权限码（不含通配）。 */
    public Set<String> permissionCodes() {
        Set<String> codes = new LinkedHashSet<>();
        ordered.forEach(operation -> {
            if (operation.permission() != null) {
                codes.add(operation.permission());
            }
        });
        return codes;
    }

    // ============================== 定义 ==============================

    private void registerAccess() {
        get("me", "当前应用自检", "返回令牌背后应用的身份与所属租户，用于联调时确认令牌是否正确",
                GROUP_ACCESS, "/me", null, null,
                invocation -> {
                    var principal = invocation.principal();
                    Map<String, Object> info = new LinkedHashMap<>();
                    info.put("tenantId", principal.tenantId());
                    info.put("tenantCode", principal.tenantCode());
                    info.put("appId", principal.appId());
                    info.put("appCode", principal.appCode());
                    info.put("appName", principal.appName());
                    info.put("clientId", principal.clientId());
                    info.put("protocol", principal.protocol());
                    info.put("scopes", principal.scopes());
                    return info;
                });
    }

    private void registerUsers() {
        get("user.list", "查询用户分页", "按关键字、状态、用户类型、组织过滤；始终返回脱敏后的联系方式",
                GROUP_USER, "/users", "user:read", UserQuery.class,
                invocation -> {
                    UserQuery query = invocation.query(UserQuery.class);
                    // 开放接口不接受 unmasked：脱敏字段原文仅供控制台内带审计留痕的人工查看
                    query.setUnmasked(false);
                    return userService.page(invocation.tenantId(), query);
                });

        get("user.get", "查询用户详情", "返回单个用户的资料、组织与自定义属性（联系方式脱敏）",
                GROUP_USER, "/users/{id}", "user:read", null,
                invocation -> userService.get(invocation.tenantId(), invocation.pathLong("id"), false));

        post("user.create", "创建用户", "用户名在租户内唯一；可选初始口令与组织归属",
                GROUP_USER, "/users", "user:write", UserCreateRequest.class,
                invocation -> {
                    Long userId = userService.create(invocation.tenantId(),
                            invocation.requireBody(UserCreateRequest.class));
                    return Map.of("id", userId);
                });

        put("user.update", "更新用户", "语义接近 PUT：请求里留空的字段会被清空，未提交的字段保持原值",
                GROUP_USER, "/users/{id}", "user:write", UserUpdateRequest.class,
                invocation -> {
                    Long userId = invocation.pathLong("id");
                    userService.update(invocation.tenantId(), userId,
                            invocation.requireBody(UserUpdateRequest.class));
                    return Map.of("id", userId);
                });

        delete("user.delete", "删除用户", "默认拒绝删除仍处于有效状态的用户，force=true 可强制删除",
                GROUP_USER, "/users/{id}", "user:delete", OpenApiDeleteOptions.class,
                invocation -> {
                    Long userId = invocation.pathLong("id");
                    OpenApiDeleteOptions options = invocation.body(OpenApiDeleteOptions.class);
                    userService.delete(invocation.tenantId(), userId,
                            options != null && Boolean.TRUE.equals(options.getForce()),
                            options == null ? null : options.getReason());
                    return Map.of("id", userId, "deleted", true);
                });

        post("user.status", "变更用户状态", "启用/停用/锁定等状态迁移，流转规则由平台统一校验",
                GROUP_USER, "/users/{id}/status", "user:write", StatusChangeRequest.class,
                invocation -> {
                    Long userId = invocation.pathLong("id");
                    StatusChangeRequest request = invocation.requireBody(StatusChangeRequest.class);
                    userService.changeStatus(invocation.tenantId(), userId, request.getStatus(),
                            request.getReason(), invocation.principal().username());
                    return Map.of("id", userId, "status", request.getStatus());
                });

        get("user.orgs.get", "查询用户所属组织", "返回用户绑定的全部组织 ID（含主组织）",
                GROUP_USER, "/users/{id}/orgs", "user:read", null,
                invocation -> {
                    Long userId = invocation.pathLong("id");
                    return Map.of("userId", userId,
                            "orgIds", userService.orgIdsOf(invocation.tenantId(), userId));
                });

        put("user.orgs.put", "覆盖用户所属组织", "全量替换用户的多组织关系，primaryOrgId 必须包含在 orgIds 中",
                GROUP_USER, "/users/{id}/orgs", "user:write", UserOrgBindRequest.class,
                invocation -> {
                    Long userId = invocation.pathLong("id");
                    UserOrgBindRequest request = invocation.requireBody(UserOrgBindRequest.class);
                    userService.replaceOrgs(invocation.tenantId(), userId, request.getOrgIds(),
                            request.getPrimaryOrgId());
                    return Map.of("userId", userId,
                            "orgIds", userService.orgIdsOf(invocation.tenantId(), userId));
                });
    }

    private void registerOrgs() {
        get("org.tree", "查询组织树", "返回租户内组织树；rootId 不传表示从根节点开始",
                GROUP_ORG, "/orgs", "org:read", OpenApiOrgTreeQuery.class,
                invocation -> {
                    OpenApiOrgTreeQuery query = invocation.query(OpenApiOrgTreeQuery.class);
                    return orgService.tree(invocation.tenantId(), query.getRootId(), query.getKeyword());
                });

        get("org.get", "查询组织详情", "返回单个组织节点及其属性",
                GROUP_ORG, "/orgs/{id}", "org:read", null,
                invocation -> orgService.get(invocation.tenantId(), invocation.pathLong("id")));

        post("org.create", "创建组织", "parentId 为 0 或空表示根节点，组织编码在租户内唯一",
                GROUP_ORG, "/orgs", "org:write", OrgSaveRequest.class,
                invocation -> Map.of("id", orgService.create(invocation.tenantId(),
                        invocation.requireBody(OrgSaveRequest.class))));

        put("org.update", "更新组织", "整节点覆盖更新，编码与父节点一同生效",
                GROUP_ORG, "/orgs/{id}", "org:write", OrgSaveRequest.class,
                invocation -> {
                    Long orgId = invocation.pathLong("id");
                    orgService.update(invocation.tenantId(), orgId,
                            invocation.requireBody(OrgSaveRequest.class));
                    return Map.of("id", orgId);
                });

        delete("org.delete", "删除组织", "存在子组织或在册成员时会被拒绝，需先迁移",
                GROUP_ORG, "/orgs/{id}", "org:delete", null,
                invocation -> {
                    Long orgId = invocation.pathLong("id");
                    orgService.delete(invocation.tenantId(), orgId);
                    return Map.of("id", orgId, "deleted", true);
                });
    }

    private void registerGroups() {
        get("group.list", "查询用户组分页", "type 可选 STATIC/DYNAMIC，留空表示全部",
                GROUP_GROUP, "/groups", "group:read", OpenApiGroupQuery.class,
                invocation -> {
                    OpenApiGroupQuery query = invocation.query(OpenApiGroupQuery.class);
                    return userGroupService.page(invocation.tenantId(), query, query.getType());
                });

        get("group.get", "查询用户组详情", "返回组定义与动态组的规则表达式",
                GROUP_GROUP, "/groups/{id}", "group:read", null,
                invocation -> userGroupService.get(invocation.tenantId(), invocation.pathLong("id")));

        post("group.create", "创建用户组", "STATIC 组需手工维护成员，DYNAMIC 组按规则自动收敛",
                GROUP_GROUP, "/groups", "group:write", UserGroupSaveRequest.class,
                invocation -> Map.of("id", userGroupService.create(invocation.tenantId(),
                        invocation.requireBody(UserGroupSaveRequest.class))));

        put("group.update", "更新用户组", "整组覆盖更新，规则变化后自动触发一次重算",
                GROUP_GROUP, "/groups/{id}", "group:write", UserGroupSaveRequest.class,
                invocation -> {
                    Long groupId = invocation.pathLong("id");
                    userGroupService.update(invocation.tenantId(), groupId,
                            invocation.requireBody(UserGroupSaveRequest.class));
                    return Map.of("id", groupId);
                });

        delete("group.delete", "删除用户组", "删除组定义与成员关系，不会删除用户本身",
                GROUP_GROUP, "/groups/{id}", "group:delete", null,
                invocation -> {
                    Long groupId = invocation.pathLong("id");
                    userGroupService.delete(invocation.tenantId(), groupId);
                    return Map.of("id", groupId, "deleted", true);
                });

        get("group.members.get", "查询用户组成员", "分页返回组成员，含过期时间",
                GROUP_GROUP, "/groups/{id}/members", "group:read", PageQuery.class,
                invocation -> userGroupService.pageMembers(invocation.tenantId(),
                        invocation.pathLong("id"), invocation.query(PageQuery.class)));

        post("group.members.add", "添加用户组成员", "已存在的成员会被覆盖过期时间，不会重复插入",
                GROUP_GROUP, "/groups/{id}/members", "group:write", GroupMemberRequest.class,
                invocation -> {
                    Long groupId = invocation.pathLong("id");
                    int added = userGroupService.addMembers(invocation.tenantId(), groupId,
                            invocation.requireBody(GroupMemberRequest.class));
                    return Map.of("groupId", groupId, "added", added);
                });

        // DELETE 带请求体不受 URL 长度限制，但部分 HTTP 客户端会丢弃请求体，文档页需写明该前提
        delete("group.members.remove", "移除用户组成员", "请求体与添加成员相同；部分客户端会丢弃 DELETE 的请求体，届时请改用控制台",
                GROUP_GROUP, "/groups/{id}/members", "group:write", GroupMemberRequest.class,
                invocation -> {
                    Long groupId = invocation.pathLong("id");
                    int removed = userGroupService.removeMembers(invocation.tenantId(), groupId,
                            invocation.requireBody(GroupMemberRequest.class));
                    return Map.of("groupId", groupId, "removed", removed);
                });
    }

    private void registerRoles() {
        get("role.list", "查询角色分页", "按关键字、状态、类型过滤本租户角色",
                GROUP_ROLE, "/roles", "role:read", RoleQuery.class,
                invocation -> roleService.page(invocation.tenantId(),
                        invocation.query(RoleQuery.class)));

        get("role.get", "查询角色详情", "返回角色定义与风险等级",
                GROUP_ROLE, "/roles/{id}", "role:read", null,
                invocation -> roleService.get(invocation.tenantId(), invocation.pathLong("id")));

        post("role.create", "创建角色", "角色编码在租户内唯一；内置角色编码不可占用",
                GROUP_ROLE, "/roles", "role:create", RoleSaveRequest.class,
                invocation -> Map.of("id", roleService.create(invocation.tenantId(),
                        invocation.requireBody(RoleSaveRequest.class))));

        put("role.update", "更新角色", "内置角色不可改码、不可停用",
                GROUP_ROLE, "/roles/{id}", "role:update", RoleSaveRequest.class,
                invocation -> {
                    Long roleId = invocation.pathLong("id");
                    roleService.update(invocation.tenantId(), roleId,
                            invocation.requireBody(RoleSaveRequest.class));
                    return Map.of("id", roleId);
                });

        delete("role.delete", "删除角色", "角色仍被主体引用时会被拒绝，force=true 可强制删除",
                GROUP_ROLE, "/roles/{id}", "role:delete", OpenApiDeleteOptions.class,
                invocation -> {
                    Long roleId = invocation.pathLong("id");
                    OpenApiDeleteOptions options = invocation.body(OpenApiDeleteOptions.class);
                    roleService.delete(invocation.tenantId(), roleId,
                            options != null && Boolean.TRUE.equals(options.getForce()));
                    return Map.of("id", roleId, "deleted", true);
                });

        get("role.permissions.get", "查询角色权限", "返回角色当前生效的权限点全集",
                GROUP_ROLE, "/roles/{id}/permissions", "role:read", null,
                invocation -> {
                    Long roleId = invocation.pathLong("id");
                    return Map.of("roleId", roleId,
                            "permissions", roleService.effectivePermissions(invocation.tenantId(), roleId));
                });

        put("role.permissions.put", "覆盖角色权限", "全量替换角色绑定，返回本次新增与回收的权限码",
                GROUP_ROLE, "/roles/{id}/permissions", "role:bind", RolePermissionBindRequest.class,
                invocation -> {
                    Long roleId = invocation.pathLong("id");
                    RolePermissionBindRequest request = invocation.requireBody(RolePermissionBindRequest.class);
                    return roleService.bindPermissions(invocation.tenantId(), roleId,
                            request.getPermissionIds());
                });
    }

    private void registerPermissions() {
        get("permission.list", "查询权限点分页", "按资源类型、动作、关键字过滤",
                GROUP_PERMISSION, "/permissions", "permission:read", PermissionQuery.class,
                invocation -> permissionService.page(invocation.tenantId(),
                        invocation.query(PermissionQuery.class)));

        get("permission.tree", "查询权限点树", "按资源分组返回权限点树，适合渲染授权勾选器",
                GROUP_PERMISSION, "/permissions/tree", "permission:read", null,
                invocation -> permissionService.tree(invocation.tenantId()));

        get("permission.get", "查询权限点详情", "返回单个权限点定义",
                GROUP_PERMISSION, "/permissions/{id}", "permission:read", null,
                invocation -> permissionService.get(invocation.tenantId(), invocation.pathLong("id")));

        post("permission.create", "创建权限点", "编码格式为 资源:动作，租户内唯一",
                GROUP_PERMISSION, "/permissions", "permission:create", PermissionSaveRequest.class,
                invocation -> Map.of("id", permissionService.create(invocation.tenantId(),
                        invocation.requireBody(PermissionSaveRequest.class))));

        put("permission.update", "更新权限点", "内置权限点仅允许改名称与描述",
                GROUP_PERMISSION, "/permissions/{id}", "permission:update", PermissionSaveRequest.class,
                invocation -> {
                    Long permissionId = invocation.pathLong("id");
                    permissionService.update(invocation.tenantId(), permissionId,
                            invocation.requireBody(PermissionSaveRequest.class));
                    return Map.of("id", permissionId);
                });

        delete("permission.delete", "删除权限点", "内置权限点不可删除；仍被角色引用时会被拒绝",
                GROUP_PERMISSION, "/permissions/{id}", "permission:delete", null,
                invocation -> {
                    Long permissionId = invocation.pathLong("id");
                    permissionService.delete(invocation.tenantId(), permissionId);
                    return Map.of("id", permissionId, "deleted", true);
                });
    }

    private void registerTenants() {
        get("tenant.list", "查询租户列表", "平台租户（tenant_id=0）的应用可见全部租户；其余应用只能看到自己",
                GROUP_TENANT, "/tenants", "tenant:read", OpenApiTenantQuery.class,
                invocation -> {
                    OpenApiTenantQuery query = invocation.query(OpenApiTenantQuery.class);
                    if (invocation.principal().platformTenant()) {
                        return tenantService.page(query, query.getStatus(), query.getType());
                    }
                    // 普通租户仅返回自身一条：分页收敛为 1/1，调用方无法读出其余租户数量
                    TenantVO self = tenantService.get(invocation.tenantId());
                    return self == null
                            ? PageResult.empty(1, 1)
                            : PageResult.of(List.of(self), 1, 1, 1);
                });

        get("tenant.get", "查询租户详情", "非平台租户应用只能查询自己所属的租户",
                GROUP_TENANT, "/tenants/{id}", "tenant:read", null,
                invocation -> {
                    Long tenantId = invocation.pathLong("id");
                    if (!invocation.principal().platformTenant() && tenantId != invocation.tenantId()) {
                        throw new BizException(ErrorCode.TENANT_FORBIDDEN);
                    }
                    return tenantService.get(tenantId);
                });
    }

    private void registerApps() {
        get("app.list", "查询应用分页", "租户由令牌决定，不接受请求方声明其它租户",
                GROUP_APP, "/apps", "app:read", AppQuery.class,
                invocation -> {
                    AppQuery query = invocation.query(AppQuery.class);
                    // AppService.resolveTenantScope 允许平台管理员指定租户；应用令牌不是平台管理员，
                    // 此处显式清空，避免调用方据此探测 403 与 200 的差异
                    query.setTenantId(null);
                    return appService.page(query);
                });
    }

    /**
     * 目录同步：本平台唯一允许跨租户读取的开放接口。
     *
     * <p>与上述各组的区别不是读取范围更大，而是不再以调用方租户为边界。因此路径不使用
     * {@code /users} 或 {@code /roles}，而是单独挂在 {@code /directory} 下：路径本身即声明
     * 这是一次全平台导出，运维在网关层按前缀限流或拦截时无需逐条对照清单。</p>
     *
     * <p>十个接口全部为只读 GET，全部一次性返回全部数据（不分页），且每条记录都带
     * {@code tenantCode}，由编排层回填，业务层只处理 {@code tenantId}。</p>
     */
    private void registerDirectory() {
        directoryGet("directory.tenant.list", "导出租户清单",
                "返回 nxi_tenant 里的全部真实租户；平台级（tenant_id = 0）没有租户行，因此不出现在这里，"
                        + "但其用户 / 角色 / 权限点仍会被导出（该批行的 tenantCode 为 platform）；"
                        + "tenantCode 可收窄到单个租户，编码不存在时返回 TENANT_NOT_FOUND",
                "/directory/tenants",
                invocation -> directorySyncService.tenants(directoryQuery(invocation)));

        directoryGet("directory.user.list", "导出用户全量",
                "跨租户返回全部用户；联系方式恒为脱敏值，开放接口没有「谁在看」可以留痕",
                "/directory/users",
                invocation -> directorySyncService.users(directoryQuery(invocation)));

        directoryGet("directory.org.list", "导出组织全量",
                "跨租户返回全部组织，扁平结构；父子关系用 parentId 还原，树形由调用方自行组装",
                "/directory/orgs",
                invocation -> directorySyncService.orgs(directoryQuery(invocation)));

        directoryGet("directory.group.list", "导出用户组全量",
                "跨租户返回全部用户组，含静态组的成员数与动态组的规则表达式",
                "/directory/groups",
                invocation -> directorySyncService.groups(directoryQuery(invocation)));

        directoryGet("directory.role.list", "导出角色全量",
                "跨租户返回全部角色；每个租户分组不合并平台角色，平台角色只在自己的分组里出现一次",
                "/directory/roles",
                invocation -> directorySyncService.roles(directoryQuery(invocation)));

        directoryGet("directory.permission.tree", "导出权限树",
                "按租户分组返回生效权限树；平台目录行只要没被本租户同码副本遮蔽就会出现，其 tenantCode 为 platform",
                "/directory/permissions",
                invocation -> directorySyncService.permissions(directoryQuery(invocation)));

        directoryGet("directory.app.list", "导出应用全量",
                "跨租户返回全部应用（不含 client_secret）；密钥原文只在创建时显示一次，任何读取路径都拿不到",
                "/directory/apps",
                invocation -> directorySyncService.apps(directoryQuery(invocation)));

        directoryGet("directory.user-org.list", "导出用户组织关系",
                "跨租户返回 nxi_user_org 全量，含主组织标记与岗位；按 id 游标分页，不会因并发绑定漏行",
                "/directory/user-orgs",
                invocation -> directorySyncService.userOrgs(directoryQuery(invocation)));

        directoryGet("directory.group-member.list", "导出用户组成员关系",
                "跨租户返回 nxi_group_member 全量，含来源（MANUAL/RULE）与过期时间",
                "/directory/group-members",
                invocation -> directorySyncService.groupMembers(directoryQuery(invocation)));

        directoryGet("directory.role-permission.list", "导出角色权限绑定",
                "跨租户返回 nxi_role_permission 全量，含 effect（DENY 是显式收权）与 ABAC 条件表达式",
                "/directory/role-permissions",
                invocation -> directorySyncService.rolePermissions(directoryQuery(invocation)));
    }

    /** 目录同步的入参只有一个租户编码，空对象同样传入，避免每个处理器各写一次 null 判断。 */
    private DirectoryQuery directoryQuery(OpenApiInvocation invocation) {
        DirectoryQuery query = invocation.query(DirectoryQuery.class);
        return query == null ? new DirectoryQuery() : query;
    }

    // ============================== 登记辅助 ==============================

    private void directoryGet(String code, String name, String description, String path,
                              OpenApiOperation.Handler handler) {
        // 权限码由操作编码推出：directory.user-org.list → directory:user-org:read。
        // 一个数据集一个码，导出用户无需连带取得权限树的权限码
        String permission = directoryPermission(datasetOf(code));
        get(code, name, description, GROUP_DIRECTORY, path, permission, DirectoryQuery.class,
                invocation -> {
                    // 两道判定，缺一不可：
                    // 1) 权限码（上方 get 声明，调度器先校验）证明被允许读取该数据集；
                    // 2) 此处证明允许跨租户：平台应用默认满足，其它应用必须取得显式授予的该码。
                    //    不能只依赖第 1 道，因为通配 "*" 对任何应用都成立，
                    //    而 "*" 是租户管理员也可保存的授权值；缺少这一道时，租户管理员一条 PUT
                    //    即可使其应用导出全平台目录，且该请求返回合法的 200。
                    if (!invocation.principal().platformTenant()
                            && !invocation.hasExplicitGrant(permission)) {
                        throw new BizException(ErrorCode.TENANT_FORBIDDEN,
                                "目录同步是跨租户导出：应用需属于平台租户（tenant_id = 0），"
                                        + "或由平台管理员在「开放 API 授权」中显式勾选 " + permission
                                        + "（通配 * 不包含它）");
                    }
                    return handler.handle(invocation);
                });
    }

    /**
     * 数据集权限码：{@code directory:<数据集>:read}。
     *
     * <p>数据集是权限码与操作编码的唯一连接点，两侧均从此处取值，不各自维护一份。</p>
     */
    public static String directoryPermission(String dataset) {
        return "directory:" + dataset + ":read";
    }

    /**
     * 从操作编码推出数据集：{@code directory.user-org.list} → {@code user-org}。
     *
     * <p>形式不符时启动失败，不输出不完整的字符串：错误的权限码会成为
     * 无法勾选的授权项，而调用方只会看到 403。</p>
     */
    private static String datasetOf(String code) {
        int start = "directory.".length();
        int end = code.lastIndexOf('.');
        if (end <= start) {
            throw new IllegalStateException("目录同步操作编码不符合 directory.<数据集>.<动作>: " + code);
        }
        return code.substring(start, end);
    }

    private static Set<String> directoryPermissions() {
        Set<String> codes = new LinkedHashSet<>();
        DIRECTORY_DATASETS.forEach(dataset -> codes.add(directoryPermission(dataset)));
        return java.util.Collections.unmodifiableSet(codes);
    }

    private void get(String code, String name, String description, String group, String path,
                     String permission, Class<?> queryType, OpenApiOperation.Handler handler) {
        add(new OpenApiOperation(code, name, description, group, HttpMethod.GET, path, permission,
                queryType, null, pathVariables(path), handler));
    }

    private void post(String code, String name, String description, String group, String path,
                      String permission, Class<?> bodyType, OpenApiOperation.Handler handler) {
        add(new OpenApiOperation(code, name, description, group, HttpMethod.POST, path, permission,
                null, bodyType, pathVariables(path), handler));
    }

    private void put(String code, String name, String description, String group, String path,
                     String permission, Class<?> bodyType, OpenApiOperation.Handler handler) {
        add(new OpenApiOperation(code, name, description, group, HttpMethod.PUT, path, permission,
                null, bodyType, pathVariables(path), handler));
    }

    private void delete(String code, String name, String description, String group, String path,
                        String permission, Class<?> bodyType, OpenApiOperation.Handler handler) {
        add(new OpenApiOperation(code, name, description, group, HttpMethod.DELETE, path, permission,
                null, bodyType, pathVariables(path), handler));
    }

    private void add(OpenApiOperation operation) {
        if (byCode.putIfAbsent(operation.code(), operation) != null) {
            // 编码是自定义接口的绑定键，重复会使运维界面上的绑定指向不确定的记录
            throw new IllegalStateException("重复的开放 API 操作编码: " + operation.code());
        }
        // ordered 是执行入口：match() 按其逐条比对路径，文档目录、授权码清单、
        // 自定义接口的操作下拉均从其派生。只登记进 byCode 时，按编码可查到、
        // 按路径无法匹配任何操作，表现为文档页空白且全部调用返回 404，
        // 两处均易被误判为调用方使用错误。
        ordered.add(operation);
    }

    private List<String> pathVariables(String path) {
        List<String> names = new ArrayList<>();
        Matcher matcher = PATH_VARIABLE.matcher(path);
        while (matcher.find()) {
            names.add(matcher.group(1));
        }
        return names;
    }

    /** 一次路径匹配结果。 */
    public record Match(OpenApiOperation operation, Map<String, String> variables) {
    }

    /**
     * 授权界面展示用的一条权限码。
     *
     * @param operations   该权限码覆盖的接口数量，管理员据此判断授权范围
     * @param platformOnly 是否只能由平台管理员授予（跨租户能力），界面据此禁用租户管理员的勾选
     * @param name         可读名称；仅跨租户项需要（其在界面上脱离原本的分组标题）
     */
    public record PermissionView(String code, String group, long operations, boolean platformOnly,
                                 String name) {
    }

}

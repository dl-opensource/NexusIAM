package com.nexusiam.openapi.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.app.dto.AppQuery;
import com.nexusiam.app.service.AppService;
import com.nexusiam.app.vo.AppListVO;
import com.nexusiam.authz.dto.RoleQuery;
import com.nexusiam.authz.entity.RolePermissionEntity;
import com.nexusiam.authz.mapper.RolePermissionMapper;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.vo.PermissionTreeVO;
import com.nexusiam.authz.vo.RoleVO;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.dto.OrgVO;
import com.nexusiam.identity.dto.TenantVO;
import com.nexusiam.identity.dto.UserGroupVO;
import com.nexusiam.identity.dto.UserQuery;
import com.nexusiam.identity.dto.UserVO;
import com.nexusiam.identity.entity.GroupMemberEntity;
import com.nexusiam.identity.entity.UserOrgEntity;
import com.nexusiam.identity.mapper.GroupMemberMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.TenantService;
import com.nexusiam.identity.service.UserGroupService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.openapi.dto.DirectoryQuery;
import com.nexusiam.openapi.vo.DirectoryGroupMemberVO;
import com.nexusiam.openapi.vo.DirectoryPermissionTreeVO;
import com.nexusiam.openapi.vo.DirectoryRolePermissionVO;
import com.nexusiam.openapi.vo.DirectoryUserOrgVO;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.ToLongFunction;

/**
 * 目录同步：跨租户一次性导出全平台身份与授权目录。
 *
 * <p>调用方使用一个 client（平台租户的应用令牌）即可获取所有租户的用户、组织、用户组、角色、
 * 权限树、应用以及三张关系表，按 {@code tenantCode} 写入本地库实现数据隔离。这是本平台唯一
 * 允许跨租户读取的对外开放面，因此有三条约束：</p>
 *
 * <ul>
 *   <li><b>租户边界由调用方声明，但跨租户能力必须显式授权。</b>目标租户是显式参数
 *       （{@link DirectoryQuery#getTenantCode()}），不从请求头或路径推断。越权防护位于
 *       {@code FactoryApiCatalog} 的登记辅助：平台租户的应用默认放行，其它应用必须取得
 *       对应数据集的显式授予（{@code directory:<数据集>:read}），通配 {@code *} 不计入。</li>
 *   <li><b>复用各 Service 的既有查询，不另写跨租户 SQL。</b>租户副本遮蔽平台行、联系方式脱敏、
 *       组织子树这些口径只在 Service 中维护一份。此处另写一条不带 {@code tenant_id} 的
 *       {@code selectList} 会产生两套不一致的口径。</li>
 *   <li><b>一次性返回全量，因此必须有上限。</b>无上限的全量导出可由单个请求耗尽数据库资源；
 *       超过 {@code nexusiam.openapi.directory.max-rows} 直接报错而非截断，
 *       截断后的响应与正常响应无差异，调用方会将其当成完整快照写入本地库。</li>
 * </ul>
 */
@Component
@RequiredArgsConstructor
public class DirectorySyncService {

    /**
     * 内部翻页大小。
     *
     * <p>{@code PageQuery.getPageSize()} 会将任何更大的值收敛到 500，因此传 1000 不会更快，
     * 只会使本页取得 500 条被判定为已取完。终止条件因此必须读
     * {@code PageResult.getPageSize()}（本条查询实际请求的条数），不能用此处常量比较。</p>
     */
    private static final int PAGE_SIZE = 500;

    private final TenantService tenantService;
    private final UserService userService;
    private final OrgService orgService;
    private final UserGroupService userGroupService;
    private final RoleService roleService;
    private final PermissionService permissionService;
    private final AppService appService;
    private final UserOrgMapper userOrgMapper;
    private final GroupMemberMapper groupMemberMapper;
    private final RolePermissionMapper rolePermissionMapper;

    /** 单类数据单次导出（跨全部选定租户的总和）的行数上限。 */
    @Value("${nexusiam.openapi.directory.max-rows:50000}")
    private int maxRows = 50000;

    // ============================== 租户 ==============================

    /**
     * 租户清单：仅返回 {@code nxi_tenant} 中的真实行，<b>不含</b> {@code tenant_id = 0} 的平台级。
     *
     * <p>平台级在 {@code nxi_tenant} 中没有行，此处不合成占位对象。合成
     * {@code {id: 0, code: "platform", status: "ACTIVE"}} 会使同一次响应中 {@code tenantType} 这类
     * 真实行非空的列出现两种可空性，而 {@code tenantCode} 已标注在每一条数据行上，
     * 合成行不提供额外信息。</p>
     *
     * <p>不返回平台级租户行不等于丢失平台级数据：其余九个数据集仍遍历 {@code tenant_id = 0}
     * （见 {@link #scopeOf}），这些是真实数据行。本地库为这批行建立归属记录时，使用
     * {@code id = 0} 与 {@code code = "platform"} 两个常量自行创建，不得将外键指向不存在的租户。</p>
     *
     * <p>因此 {@code tenantCode = platform} 在本方法返回<b>空集合</b>而不是 404：该档没有租户行，
     * 而同一编码调用 {@code users} / {@code roles} 仍可取得平台级数据。</p>
     */
    public List<TenantVO> tenants(DirectoryQuery query) {
        return scopeOf(query).stream()
                .map(TenantRef::tenant)
                .filter(Objects::nonNull)
                .toList();
    }

    // ============================== 主体 ==============================

    /**
     * 用户全量。联系方式恒为脱敏值。
     *
     * <p>脱敏不是配置项：开放接口的主体是应用而非人，无法记录查看者身份
     * （{@code SecurityUtils.isPlatformAdmin()} 在此恒为 false）。目录同步若导出原文，
     * 会将全平台的联系方式交给一个长期有效的 client_credentials 令牌，且该路径无任何审计。
     * 需要联系方式原文的业务使用控制台或专门的数据出口。</p>
     */
    public List<UserVO> users(DirectoryQuery query) {
        List<UserVO> result = new ArrayList<>();
        for (TenantRef tenant : scopeOf(query)) {
            result.addAll(collectPaged((pageNum, pageSize) -> {
                UserQuery condition = new UserQuery();
                condition.setPageNum(pageNum);
                condition.setPageSize(pageSize);
                condition.setUnmasked(false);
                return userService.page(tenant.id(), condition);
            }, "用户"));
            guard(result.size(), "用户");
        }
        return result;
    }

    /** 组织全量，<b>扁平</b> 返回：树形由 {@code parentId} 还原，见 {@link #flatten}。 */
    public List<OrgVO> orgs(DirectoryQuery query) {
        List<OrgVO> flat = new ArrayList<>();
        for (TenantRef tenant : scopeOf(query)) {
            flatten(orgService.tree(tenant.id(), null, null), flat);
            guard(flat.size(), "组织");
        }
        return flat;
    }

    public List<UserGroupVO> groups(DirectoryQuery query) {
        List<UserGroupVO> result = new ArrayList<>();
        for (TenantRef tenant : scopeOf(query)) {
            result.addAll(collectPaged((pageNum, pageSize) ->
                    userGroupService.page(tenant.id(), newPage(pageNum, pageSize), null), "用户组"));
            guard(result.size(), "用户组");
        }
        return result;
    }

    public List<RoleVO> roles(DirectoryQuery query) {
        List<RoleVO> result = new ArrayList<>();
        for (TenantRef tenant : scopeOf(query)) {
            result.addAll(collectPaged((pageNum, pageSize) -> {
                RoleQuery condition = new RoleQuery();
                condition.setPageNum(pageNum);
                condition.setPageSize(pageSize);
                // 关闭平台合并：{@code includePlatform} 默认 true，不关闭时每个租户都会将平台级
                // 角色再导出一份，N 个租户即 N 份重复。平台角色有独立分组（tenantCode=platform）
                condition.setIncludePlatform(false);
                return roleService.page(tenant.id(), condition);
            }, "角色"));
            guard(result.size(), "角色");
        }
        return result;
    }

    public List<AppListVO> apps(DirectoryQuery query) {
        List<AppListVO> result = new ArrayList<>();
        for (TenantRef tenant : scopeOf(query)) {
            // 切换租户上下文，因为 AppService.page 的租户范围取自上下文：
            // query.tenantId 置空后 resolveTenantScope(null) 直接返回当前上下文租户。
            // 不切换时每个租户都会取得同一档（平台级应用的上下文是 0）。
            // 此处<b>不</b>需要平台管理员身份：租户已由上下文指定，不会进入跨租户需要管理员的分支
            result.addAll(TenantContext.runAs(tenant.id(), false, false,
                    () -> collectPaged((pageNum, pageSize) -> {
                        AppQuery condition = new AppQuery();
                        condition.setPageNum(pageNum);
                        condition.setPageSize(pageSize);
                        condition.setTenantId(null);
                        return appService.page(condition);
                    }, "应用")));
            guard(result.size(), "应用");
        }
        return result;
    }

    // ============================== 权限树 ==============================

    /**
     * 每个租户一棵生效权限树。
     *
     * <p>分组本身带 {@code tenantCode}，叶子权限点上还有各自记录的 {@code tenantCode}：
     * 平台目录行未被本租户同码副本遮蔽时会出现在租户分组中，但其编码始终为
     * {@code platform}。两者都需要，因为单行归属与租户可见范围是两个不同的问题。</p>
     */
    public List<DirectoryPermissionTreeVO> permissions(DirectoryQuery query) {
        List<DirectoryPermissionTreeVO> result = new ArrayList<>();
        int total = 0;
        for (TenantRef tenant : scopeOf(query)) {
            List<PermissionTreeVO> tree = permissionService.tree(tenant.id());
            DirectoryPermissionTreeVO group = DirectoryPermissionTreeVO.of(tenant.id(), tenant.code(), tree);
            total += group.getTotal();
            guard(total, "权限点");
            result.add(group);
        }
        return result;
    }

    // ============================== 关系表 ==============================

    public List<DirectoryUserOrgVO> userOrgs(DirectoryQuery query) {
        List<DirectoryUserOrgVO> result = new ArrayList<>();
        for (TenantRef tenant : scopeOf(query)) {
            scanByKeyset("用户组织关系", after -> userOrgMapper.selectList(
                                    new LambdaQueryWrapper<UserOrgEntity>()
                                            .eq(UserOrgEntity::getTenantId, tenant.id())
                                            .gt(UserOrgEntity::getId, after)
                                            .orderByAsc(UserOrgEntity::getId)
                                            .last("LIMIT " + PAGE_SIZE)), UserOrgEntity::getId)
                    .forEach(row -> result.add(DirectoryUserOrgVO.from(row)));
            guard(result.size(), "用户组织关系");
        }
        return result;
    }

    public List<DirectoryGroupMemberVO> groupMembers(DirectoryQuery query) {
        List<DirectoryGroupMemberVO> result = new ArrayList<>();
        for (TenantRef tenant : scopeOf(query)) {
            scanByKeyset("用户组成员", after -> groupMemberMapper.selectList(
                                    new LambdaQueryWrapper<GroupMemberEntity>()
                                            .eq(GroupMemberEntity::getTenantId, tenant.id())
                                            .gt(GroupMemberEntity::getId, after)
                                            .orderByAsc(GroupMemberEntity::getId)
                                            .last("LIMIT " + PAGE_SIZE)), GroupMemberEntity::getId)
                    .forEach(row -> result.add(DirectoryGroupMemberVO.from(row)));
            guard(result.size(), "用户组成员");
        }
        return result;
    }

    public List<DirectoryRolePermissionVO> rolePermissions(DirectoryQuery query) {
        List<DirectoryRolePermissionVO> result = new ArrayList<>();
        for (TenantRef tenant : scopeOf(query)) {
            scanByKeyset("角色权限绑定", after -> rolePermissionMapper.selectList(
                                    new LambdaQueryWrapper<RolePermissionEntity>()
                                            .eq(RolePermissionEntity::getTenantId, tenant.id())
                                            .gt(RolePermissionEntity::getId, after)
                                            .orderByAsc(RolePermissionEntity::getId)
                                            .last("LIMIT " + PAGE_SIZE)), RolePermissionEntity::getId)
                    .forEach(row -> result.add(DirectoryRolePermissionVO.from(row)));
            guard(result.size(), "角色权限绑定");
        }
        return result;
    }

    // ============================== 租户范围 ==============================

    /**
     * 本次要遍历的租户：平台级（{@code tenant_id = 0}）在前，真实租户按 ID 升序在后。
     *
     * <p>平台级必须计入范围。它不是一个租户，但平台自身的用户、角色、权限点、应用都是
     * 真实数据行，缺少这一档会使同步到本地的目录缺失所有 {@code tenant_id = 0} 的授权，
     * 即平台管理员与出厂权限点。遍历只需 {@code id} 与 {@code code}，
     * 因此这一档不带租户行（{@code tenant} 为 null），租户清单仅从有行的档产出。</p>
     *
     * @throws BizException 指定了不存在的租户编码时返回 {@code TENANT_NOT_FOUND}：
     *                      静默返回空集合会使调用方误判为该租户没有数据
     */
    private List<TenantRef> scopeOf(DirectoryQuery query) {
        String code = query == null ? null : query.getTenantCode();
        List<TenantRef> all = new ArrayList<>();
        all.add(new TenantRef(TenantContext.PLATFORM_TENANT_ID, platformCode(), null));
        collectTenants().forEach(tenant -> all.add(new TenantRef(tenant.getId(), tenant.getCode(), tenant)));
        if (code == null) {
            return all;
        }
        return all.stream()
                .filter(tenant -> tenant.code() != null && tenant.code().equalsIgnoreCase(code))
                .findFirst()
                .map(List::of)
                .orElseThrow(() -> new BizException(ErrorCode.TENANT_NOT_FOUND,
                        "租户编码不存在: " + code));
    }

    private List<TenantVO> collectTenants() {
        // 后两个 null 是全量导出的定义：不按状态筛选、不按类型筛选，不遗漏任何记录
        return collectPaged((pageNum, pageSize) -> tenantService.page(newPage(pageNum, pageSize), null, null),
                "租户");
    }

    private String platformCode() {
        String code = tenantService.codeOf(TenantContext.PLATFORM_TENANT_ID);
        return code == null || code.isBlank() ? TenantService.PLATFORM_TENANT_CODE : code;
    }

    /**
     * 一个本次要遍历的数据归属方。
     *
     * <p>{@code tenant} 为 {@code null} 只有一种情况：平台级（{@code tenant_id = 0}），
     * 它在 {@code nxi_tenant} 中没有行，因此无租户对象可提供，见 {@link #tenants}。</p>
     */
    private record TenantRef(Long id, String code, TenantVO tenant) {
    }

    // ============================== 取数原语 ==============================

    /**
     * 循环翻页直至取完。
     *
     * <p>终止条件必须读 {@code PageResult.getPageSize()}（本条查询实际请求的条数），
     * 不能用调用方传入的 {@link #PAGE_SIZE} 比较：{@link PageQuery} 会将 pageSize 收敛到 500，
     * 两者不相等时会把本页已满误判为已取完，表现为导出结果静默缺失尾部记录。</p>
     */
    private <T> List<T> collectPaged(BiFunction<Integer, Integer, PageResult<T>> loader, String label) {
        List<T> all = new ArrayList<>();
        int pageNum = 1;
        while (true) {
            PageResult<T> page = loader.apply(pageNum, PAGE_SIZE);
            List<T> records = page == null || page.getRecords() == null ? List.of() : page.getRecords();
            all.addAll(records);
            guard(all.size(), label);
            long requested = page == null ? 0L : page.getPageSize();
            if (records.size() < Math.max(1L, requested)) {
                return all;
            }
            pageNum++;
        }
    }

    /**
     * 关系表按自增主键做 keyset 翻页。
     *
     * <p>这三张表使用 keyset 条件而非 {@code OFFSET}：{@code id > 上一批最大值}。
     * {@code OFFSET} 在翻页期间发生写入时会使行移入已翻过的页（漏行），而全量导出
     * 正是并发写入概率最高的场景，漏掉的可能是刚绑定组织的新用户。</p>
     */
    private <E> List<E> scanByKeyset(String label, Function<Long, List<E>> loader,
                                     ToLongFunction<E> idOf) {
        List<E> all = new ArrayList<>();
        long after = 0L;
        while (true) {
            List<E> batch = loader.apply(after);
            if (batch == null || batch.isEmpty()) {
                return all;
            }
            all.addAll(batch);
            guard(all.size(), label);
            if (batch.size() < PAGE_SIZE) {
                return all;
            }
            after = idOf.applyAsLong(batch.get(batch.size() - 1));
        }
    }

    private PageQuery newPage(int pageNum, int pageSize) {
        PageQuery query = new PageQuery();
        query.setPageNum(pageNum);
        query.setPageSize(pageSize);
        return query;
    }

    /**
     * 组织树扁平化。
     *
     * <p>{@code children} 必须清空后再收集：不清空时同一行会随其每一层祖先各出现一次，
     * 500 个节点的树会膨胀为几万行组织记录，调用方按 {@code id} 去重后仍会判定为数据重复。</p>
     */
    private void flatten(List<OrgVO> nodes, List<OrgVO> out) {
        if (nodes == null) {
            return;
        }
        for (OrgVO node : nodes) {
            if (node == null) {
                continue;
            }
            List<OrgVO> children = node.getChildren();
            node.setChildren(new ArrayList<>());
            out.add(node);
            flatten(children, out);
        }
    }

    /**
     * 上限保护。
     *
     * <p>口径是<b>整次请求</b>而非单个租户：{@code max-rows} 限定该类数据一次导出的行数，
     * 若在每个租户内部计数，N 个租户的总和无界（N × max-rows），
     * 单条请求即可耗尽内存与数据库资源。因此每个循环体结束都要再校验累计值。</p>
     *
     * <p>超限直接报错，<b>不截断</b>：截断后的响应与正常响应无差异，调用方会将其当成
     * 完整快照写入本地库，且记录缺失难以定位。报错同时给出处理方式（按
     * {@code tenantCode} 分批）。</p>
     */
    private void guard(int size, String label) {
        if (size > maxRows) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "目录同步单次导出 " + label + " 超过 " + maxRows + " 行上限，请用 tenantCode 按租户分批拉取");
        }
    }
}

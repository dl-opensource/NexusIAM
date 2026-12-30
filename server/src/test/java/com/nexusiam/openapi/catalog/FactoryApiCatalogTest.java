package com.nexusiam.openapi.catalog;

import com.nexusiam.app.service.AppService;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.bootstrap.BuiltInCatalog;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.TenantService;
import com.nexusiam.identity.service.UserGroupService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.openapi.dto.DirectoryQuery;
import com.nexusiam.openapi.service.DirectorySyncService;
import com.nexusiam.openapi.support.OpenApiInvocation;
import com.nexusiam.openapi.support.OpenApiOperation;
import com.nexusiam.openapi.support.OpenApiPrincipal;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * 出厂目录的两条一致性：目录中的操作必须能按路径匹配，授权页可勾选的码必须与目录声明的码一致。
 *
 * <p>{@code FactoryApiCatalog} 维护 {@code byCode} 与 {@code ordered} 两个集合，
 * 前者供自定义接口按编码绑定，后者是 {@code match()} 的唯一数据源。{@code add()}
 * 只写 {@code byCode} 时，文档页的接口清单为空、授权抽屉没有可勾选的权限码、
 * 自定义接口的操作下拉为空，且所有 {@code /open/v1} 调用统一返回接口不存在。
 * 这三处现象均易被误判为调用方使用错误，而编译、启动、页面加载均不报错。</p>
 *
 * <p>本类用纯 Mockito 构造目录（不启 Spring），固化目录非空、每条都能命中、
 * 授权码与目录同源三项约束，防止该类静默残缺。</p>
 */
class FactoryApiCatalogTest {

    @Test
    @DisplayName("目录不能为空：它同时是文档清单、授权码清单与执行入口的数据源")
    void catalogueIsNotEmpty() {
        FactoryApiCatalog catalog = catalog();

        assertFalse(catalog.operations().isEmpty(),
                "目录为空意味着文档页为空、授权抽屉没有可勾选的码、所有出厂接口返回 404");
    }

    @Test
    @DisplayName("目录中的每一条都必须能被 match 按路径命中，且能按编码反查")
    void everyCataloguedOperationIsReachable() {
        FactoryApiCatalog catalog = catalog();

        for (OpenApiOperation operation : catalog.operations()) {
            assertTrue(catalog.findByCode(operation.code()).isPresent(),
                    operation.code() + " 在目录中但按编码查不到");
            assertTrue(catalog.match(operation.method(), concretePath(operation)).isPresent(),
                    operation.code() + " 在目录中但按路径匹配不到：" + operation.method() + " " + operation.path());
        }
    }

    @Test
    @DisplayName("授权页可勾选的权限码必须与出厂操作声明的码完全相等")
    void permissionViewsCoverExactlyTheDeclaredCodes() {
        FactoryApiCatalog catalog = catalog();

        Set<String> views = new HashSet<>();
        catalog.permissionViews().forEach(view -> views.add(view.code()));

        assertEquals(catalog.permissionCodes(), views,
                "少一个即管理员无法配置的授权，多一个即永不生效的勾选");
    }

    @Test
    @DisplayName("免授权码的自检接口（/me）也在目录中，且其权限码为 null")
    void selfCheckEndpointNeedsNoPermission() {
        FactoryApiCatalog catalog = catalog();

        OpenApiOperation me = catalog.requireByCode("me");

        assertNull(me.permission(), "自检接口若要求权限码，调用方在拿到授权之前就无法确认令牌是否有效");
        assertTrue(catalog.match(HttpMethod.GET, "/me").isPresent());
    }

    @Test
    @DisplayName("目录同步是一组独立的只读接口：全部 GET、一个数据集一个权限码、挂在 /directory 下")
    void directoryGroupIsReadOnlyAndSelfContained() {
        FactoryApiCatalog catalog = catalog();

        List<OpenApiOperation> directory = catalog.operations().stream()
                .filter(operation -> "目录同步".equals(operation.group()))
                .toList();

        assertEquals(10, directory.size(), "目录同步的接口数量变了，文档页的说明需同步修改");
        Set<String> declared = new LinkedHashSet<>();
        for (OpenApiOperation operation : directory) {
            assertTrue(operation.path().startsWith("/directory/"),
                    operation.code() + " 必须挂在 /directory 下：网关按前缀限流依赖该路径形式");
            assertEquals(HttpMethod.GET, operation.method(),
                    operation.code() + " 是目录同步接口，写操作会使只读契约失效");
            // 一个数据集一个码：directory.user-org.list → directory:user-org:read。
            // 共用一个码会将读用户与读权限树绑定在一起
            String dataset = operation.code()
                    .substring("directory.".length(), operation.code().lastIndexOf('.'));
            assertEquals(FactoryApiCatalog.directoryPermission(dataset), operation.permission(),
                    operation.code());
            declared.add(operation.permission());
            // 入参不能是分页条件：这组接口按契约一次性返回全量
            assertEquals(com.nexusiam.openapi.dto.DirectoryQuery.class, operation.queryType(),
                    operation.code() + " 的入参只能是 DirectoryQuery，带上 pageNum 就会被静默忽略");
        }
        assertEquals(directory.size(), declared.size(),
                "有数据集共用了同一个权限码，按数据集拆分未生效");
        assertEquals(FactoryApiCatalog.PLATFORM_ONLY_PERMISSIONS, declared,
                "受限码集合与目录中的目录同步码必须完全相等：多一个即无法勾选的码，少一个即遗漏跨租户门禁");
    }

    @Test
    @DisplayName("普通权限码都已播种；目录同步的数据集码仅存在于授权表，不进 IAM 权限点")
    void everyDeclaredPermissionIsSeeded() {
        Set<String> seeded = new LinkedHashSet<>();
        BuiltInCatalog.permissions().forEach(definition -> seeded.add(definition.code()));

        for (String code : catalog().permissionCodes()) {
            if (FactoryApiCatalog.PLATFORM_ONLY_PERMISSIONS.contains(code)) {
                continue;
            }
            assertTrue(seeded.contains(code),
                    code + " 在开放 API 目录中但 BuiltInCatalog 未播种，管理员界面勾选后不会生效");
        }

        // 目录同步的码不播种到 IAM：角色归用户、开放 API 归应用，
        // 将其置入权限点树会使管理员勾选出一个对 /open/v1 无作用的授权
        for (String code : FactoryApiCatalog.PLATFORM_ONLY_PERMISSIONS) {
            assertFalse(seeded.contains(code),
                    code + " 不应出现在 IAM 权限点表：其判定只读 nxi_open_api_grant");
        }

        // IAM 侧不保留任何行。为 {@code directory} 模块派生的 {@code directory:read}
        // 在拆成数据集码后没有任何消费方，勾选它不授予任何能力，
        // 留在权限点树中即形成无效授权项
        assertTrue(seeded.stream().noneMatch(code -> code.startsWith("directory:")),
                "目录同步不应在 IAM 权限点表留下任何一行：其判定只读 nxi_open_api_grant");
    }

    @Test
    @DisplayName("目录同步的跨租户门槛按数据集判定：仅持有用户码的应用无法导出权限树")
    void directoryCrossTenantGateNeedsAnExplicitGrant() {
        FactoryApiCatalog catalog = catalog();
        OpenApiOperation users = catalog.requireByCode("directory.user.list");

        // 平台应用：已属于平台租户，不需要额外授权
        users.handler().handle(invocation(0L, Set.of()));
        // 普通应用 + 平台管理员显式签发的数据集码
        users.handler().handle(invocation(7L, Set.of("directory:user:read")));

        // 通配 * 是租户管理员也可保存的授权值，不得据此成为跨租户主体
        BizException wildcard = assertThrows(BizException.class,
                () -> users.handler().handle(invocation(7L, Set.of(FactoryApiCatalog.WILDCARD))));
        assertEquals(ErrorCode.TENANT_FORBIDDEN.getCode(), wildcard.getCode(),
                "通配放行意味着任何租户管理员都能通过一条 PUT 将应用提升为跨租户主体");

        BizException plain = assertThrows(BizException.class,
                () -> users.handler().handle(invocation(7L, Set.of("user:read"))));
        assertEquals(ErrorCode.TENANT_FORBIDDEN.getCode(), plain.getCode());

        // 数据集之间不互相继承：被授予读用户权限不等于可读整个平台的授权结构
        BizException otherDataset = assertThrows(BizException.class,
                () -> catalog.requireByCode("directory.permission.tree")
                        .handler().handle(invocation(7L, Set.of("directory:user:read"))));
        assertEquals(ErrorCode.TENANT_FORBIDDEN.getCode(), otherDataset.getCode(),
                "以一个数据集的码访问另一个数据集时，按数据集拆分未生效");
    }

    @Test
    @DisplayName("授权页将每个数据集码标为仅平台管理员可授予，并为其提供可读名称")
    void theCrossTenantPermissionIsMarkedPlatformOnly() {
        Map<String, FactoryApiCatalog.PermissionView> views = new LinkedHashMap<>();
        catalog().permissionViews().forEach(view -> views.put(view.code(), view));

        for (String code : FactoryApiCatalog.PLATFORM_ONLY_PERMISSIONS) {
            FactoryApiCatalog.PermissionView view = views.get(code);
            assertTrue(view != null, code + " 在受限集合中，授权页却没有对应行：管理员无法勾选");
            assertTrue(view.platformOnly(), code);
            // 这些码在界面上脱离目录同步分组标题，缺少名称时只剩一串冒号分隔的码
            assertTrue(view.name() != null && !view.name().isBlank(), code + " 缺少可读名称");
        }
        // 除目录同步之外的码都必须可由租户管理员勾选，否则仅平台可授予不再是例外
        assertTrue(views.values().stream()
                .filter(item -> !FactoryApiCatalog.PLATFORM_ONLY_PERMISSIONS.contains(item.code()))
                .noneMatch(FactoryApiCatalog.PermissionView::platformOnly));
    }

    private static FactoryApiCatalog catalog() {
        FactoryApiCatalog catalog = new FactoryApiCatalog(
                mock(UserService.class),
                mock(OrgService.class),
                mock(UserGroupService.class),
                mock(RoleService.class),
                mock(PermissionService.class),
                mock(TenantService.class),
                mock(AppService.class),
                mock(DirectorySyncService.class));
        catalog.init();
        return catalog;
    }

    /** 将 {@code /users/{id}} 替换为 {@code /users/1}：match 使用 AntPathMatcher，具体值不影响命中。 */
    private static String concretePath(OpenApiOperation operation) {
        return operation.path().replaceAll("\\{[^/}]+}", "1");
    }

    private static OpenApiInvocation invocation(long tenantId, Set<String> grants) {
        OpenApiPrincipal principal = new OpenApiPrincipal(tenantId,
                tenantId == TenantContext.PLATFORM_TENANT_ID ? "platform" : "t" + tenantId,
                1L, "app", "app", "client", "API", Set.of("openid"));
        return new OpenApiInvocation(principal, Map.of(), Map.of(),
                new DirectoryQuery(), null, grants);
    }
}

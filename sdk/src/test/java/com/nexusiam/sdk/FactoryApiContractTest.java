package com.nexusiam.sdk;

import com.nexusiam.sdk.model.AppQuery;
import com.nexusiam.sdk.model.DeleteOptions;
import com.nexusiam.sdk.model.DirectoryQuery;
import com.nexusiam.sdk.model.GroupMemberRequest;
import com.nexusiam.sdk.model.OrgSaveRequest;
import com.nexusiam.sdk.model.OrgTreeQuery;
import com.nexusiam.sdk.model.PageQuery;
import com.nexusiam.sdk.model.PermissionQuery;
import com.nexusiam.sdk.model.PermissionSaveRequest;
import com.nexusiam.sdk.model.RoleQuery;
import com.nexusiam.sdk.model.RoleSaveRequest;
import com.nexusiam.sdk.model.StatusChangeRequest;
import com.nexusiam.sdk.model.TenantQuery;
import com.nexusiam.sdk.model.UserCreateRequest;
import com.nexusiam.sdk.model.UserGroupQuery;
import com.nexusiam.sdk.model.UserGroupSaveRequest;
import com.nexusiam.sdk.model.UserOrgBindRequest;
import com.nexusiam.sdk.model.UserQuery;
import com.nexusiam.sdk.model.UserUpdateRequest;
import com.nexusiam.sdk.testing.FakeNexusIam;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 逐个调用出厂接口，断言方法与路径同服务端 {@code FactoryApiCatalog} 登记的一致。
 *
 * <p>路径由字符串拼接而成，错误不会导致编译失败，也不会在其他单测中暴露，
 * 仅在集成时表现为「接口不存在: GET /open/v1/organisation」。本测试使该类错误在本地即可发现。</p>
 */
class FactoryApiContractTest {

    private static FakeNexusIam server;
    private static NexusIamClient client;

    @BeforeAll
    static void start() throws IOException {
        server = new FakeNexusIam();
        client = NexusIamClient.of(server.baseUrl(), "sample-client", "sample-secret");
    }

    @AfterAll
    static void stop() {
        client.close();
        server.close();
    }

    @Test
    void 覆盖全部四十九个出厂操作且路径与方法与目录一致() {
        server.reset();

        // 接入与自检（2）
        client.access().me();
        client.access().grants();

        // 用户管理（8 个操作）
        client.users().list(new UserQuery());
        client.users().get(11);
        client.users().create(new UserCreateRequest().setUsername("zhang.san"));
        client.users().update(11, new UserUpdateRequest());
        client.users().delete(11);
        client.users().delete(11, DeleteOptions.force().setReason("离职"));
        client.users().changeStatus(11, new StatusChangeRequest("DISABLED"));
        client.users().orgIds(11);
        client.users().bindOrgs(11, new UserOrgBindRequest(List.of(1L, 2L), 1L));

        // 组织管理（5）
        client.orgs().tree(new OrgTreeQuery());
        client.orgs().get(21);
        client.orgs().create(new OrgSaveRequest().setCode("hq").setName("总部"));
        client.orgs().update(21, new OrgSaveRequest().setCode("hq").setName("总部"));
        client.orgs().delete(21);

        // 用户组管理（8）
        client.groups().list(new UserGroupQuery());
        client.groups().get(31);
        client.groups().create(new UserGroupSaveRequest().setCode("g1").setName("组一"));
        client.groups().update(31, new UserGroupSaveRequest().setCode("g1").setName("组一"));
        client.groups().delete(31);
        client.groups().listMembers(31, new PageQuery());
        client.groups().addMembers(31, new GroupMemberRequest(List.of(1L)));
        client.groups().removeMembers(31, new GroupMemberRequest(List.of(1L)));

        // 角色管理（7）
        client.roles().list(new RoleQuery());
        client.roles().get(41);
        client.roles().create(new RoleSaveRequest().setCode("r1").setName("角色一"));
        client.roles().update(41, new RoleSaveRequest().setCode("r1").setName("角色一"));
        client.roles().delete(41);
        client.roles().delete(41, DeleteOptions.force());
        client.roles().effectivePermissions(41);
        client.roles().bindPermissions(41, List.of(1L));

        // 权限点管理（6）
        client.permissions().list(new PermissionQuery());
        client.permissions().tree();
        client.permissions().get(51);
        client.permissions().create(new PermissionSaveRequest().setCode("order:approve"));
        client.permissions().update(51, new PermissionSaveRequest().setCode("order:approve"));
        client.permissions().delete(51);

        // 租户管理（2）
        client.tenants().list(new TenantQuery());
        client.tenants().get(61);

        // 应用管理（1）
        client.apps().list(new AppQuery());

        // 目录同步（10）：唯一的跨租户分组，一次性返回全量而不是分页
        client.directory().tenants();
        client.directory().users(DirectoryQuery.all());
        client.directory().orgs();
        client.directory().groups();
        client.directory().roles();
        client.directory().permissions();
        client.directory().apps();
        client.directory().userOrgs();
        client.directory().groupMembers(DirectoryQuery.tenant("acme"));
        client.directory().rolePermissions();

        List<String> signatures = server.openApiRequests().stream()
                .map(FakeNexusIam.Request::signature)
                .toList();

        assertThat(signatures).containsExactly(
                "GET /open/v1/me",
                "GET /open/v1/me/grants",

                "GET /open/v1/users",
                "GET /open/v1/users/11",
                "POST /open/v1/users",
                "PUT /open/v1/users/11",
                "DELETE /open/v1/users/11",
                "DELETE /open/v1/users/11",
                "POST /open/v1/users/11/status",
                "GET /open/v1/users/11/orgs",
                "PUT /open/v1/users/11/orgs",

                "GET /open/v1/orgs",
                "GET /open/v1/orgs/21",
                "POST /open/v1/orgs",
                "PUT /open/v1/orgs/21",
                "DELETE /open/v1/orgs/21",

                "GET /open/v1/groups",
                "GET /open/v1/groups/31",
                "POST /open/v1/groups",
                "PUT /open/v1/groups/31",
                "DELETE /open/v1/groups/31",
                "GET /open/v1/groups/31/members",
                "POST /open/v1/groups/31/members",
                "DELETE /open/v1/groups/31/members",

                "GET /open/v1/roles",
                "GET /open/v1/roles/41",
                "POST /open/v1/roles",
                "PUT /open/v1/roles/41",
                "DELETE /open/v1/roles/41",
                "DELETE /open/v1/roles/41",
                "GET /open/v1/roles/41/permissions",
                "PUT /open/v1/roles/41/permissions",

                "GET /open/v1/permissions",
                "GET /open/v1/permissions/tree",
                "GET /open/v1/permissions/51",
                "POST /open/v1/permissions",
                "PUT /open/v1/permissions/51",
                "DELETE /open/v1/permissions/51",

                "GET /open/v1/tenants",
                "GET /open/v1/tenants/61",

                "GET /open/v1/apps",

                "GET /open/v1/directory/tenants",
                "GET /open/v1/directory/users",
                "GET /open/v1/directory/orgs",
                "GET /open/v1/directory/groups",
                "GET /open/v1/directory/roles",
                "GET /open/v1/directory/permissions",
                "GET /open/v1/directory/apps",
                "GET /open/v1/directory/user-orgs",
                "GET /open/v1/directory/group-members",
                "GET /open/v1/directory/role-permissions");
    }

    @Test
    void 四十一次调用只换一次令牌() {
        server.reset();
        // 使用新实例：类级别实例已缓存令牌，无法统计首次换令牌
        try (NexusIamClient fresh = NexusIamClient.of(server.baseUrl(), "sample-client", "sample-secret")) {
            fresh.access().me();
            fresh.users().list(new UserQuery());
            fresh.permissions().tree();
            fresh.apps().list(new AppQuery());
        }

        assertThat(server.tokenRequestCount())
                .as("令牌必须在实例内缓存，否则每个请求增加一次往返")
                .isEqualTo(1);
    }

    @Test
    void 每个请求都带Bearer令牌且从不自称租户() {
        server.reset();
        client.access().me();

        FakeNexusIam.Request request = server.lastOpenApiRequest();
        assertThat(request.header("Authorization")).isEqualTo("Bearer fake-access-token");
        // 租户由令牌反查，SDK 无该配置项也不发送该头。保留此断言以防止后续重新引入
        assertThat(request.header("X-Tenant-Code"))
                .as("调用方无权声明租户，租户只来自令牌")
                .isNull();
    }

    @Test
    void 路径变量被URL编码避免拆出错路径() {
        server.reset();
        // 真实 ID 为数字，此处传入含斜杠的值，验证不会将请求拆成两段路径
        try {
            client.invoke("GET", "users/" + com.nexusiam.sdk.http.HttpTransport.segment("1/2"), null, null,
                    com.fasterxml.jackson.databind.JsonNode.class);
        } catch (RuntimeException ignored) {
            // 编码正确时服务端找不到该路径；本用例仅校验发出的路径
        }

        assertThat(server.lastOpenApiRequest().path()).isEqualTo("/open/v1/users/1%2F2");
    }
}

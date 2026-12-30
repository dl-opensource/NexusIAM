package com.nexusiam.openapi.support;

import com.nexusiam.authz.vo.PermissionTreeVO;
import com.nexusiam.authz.vo.PermissionVO;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.identity.dto.OrgVO;
import com.nexusiam.identity.dto.UserGroupVO;
import com.nexusiam.identity.dto.UserVO;
import com.nexusiam.identity.service.TenantService;
import com.nexusiam.openapi.vo.DirectoryPermissionTreeVO;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 开放 API 的响应回填：每条记录用自身的 tenantId 解析编码，写回执才回落到调用方租户。
 *
 * <p>需避免的实现是统一填调用方租户编码：权限点列表默认同时返回平台目录
 * （{@code tenant_id = 0}）与本租户副本，一页中存在两种编码，统一填会将平台层
 * 标为调用方租户，调用方据此删除或改写权限点时会作用于错误的行。</p>
 */
class TenantCodeStamperTest {

    private static final OpenApiPrincipal PRINCIPAL = new OpenApiPrincipal(
            7L, "hzy", 100L, "hzy-app", "HZY 应用", "hzy-client", "OIDC", Set.of("user:read"));

    private final TenantService tenantService = mock(TenantService.class);
    private final TenantCodeStamper stamper = new TenantCodeStamper(tenantService);

    @Test
    @DisplayName("分页中每一行按自身租户回填，而非统一填调用方租户")
    void stampsEachRowWithItsOwnTenant() {
        when(tenantService.codeOf(7L)).thenReturn("hzy");
        when(tenantService.codeOf(0L)).thenReturn(TenantService.PLATFORM_TENANT_CODE);

        UserVO mine = user(7L);
        UserVO platformCatalog = user(0L);
        PageResult<UserVO> page = PageResult.of(List.of(mine, platformCatalog), 2, 1, 20);

        Object stamped = stamper.stamp(page, PRINCIPAL);

        assertThat(stamped).isSameAs(page);
        assertThat(mine.getTenantCode()).isEqualTo("hzy");
        assertThat(platformCatalog.getTenantCode()).isEqualTo("platform");
    }

    @Test
    @DisplayName("组织树逐层遍历至子节点，叶子节点也带上编码")
    void stampsOrgTreeRecursively() {
        when(tenantService.codeOf(7L)).thenReturn("hzy");

        OrgVO root = org(7L);
        OrgVO child = org(7L);
        OrgVO grandChild = org(7L);
        child.getChildren().add(grandChild);
        root.getChildren().add(child);

        stamper.stamp(List.of(root), PRINCIPAL);

        assertThat(root.getTenantCode()).isEqualTo("hzy");
        assertThat(child.getTenantCode()).isEqualTo("hzy");
        assertThat(grandChild.getTenantCode())
                .as("子节点只挂在 children 上，迭代根节点不会访问它们")
                .isEqualTo("hzy");
    }

    @Test
    @DisplayName("权限树的编码落在叶子权限点上，模块与资源节点本身没有租户")
    void stampsPermissionTreeLeaves() {
        when(tenantService.codeOf(7L)).thenReturn("hzy");
        when(tenantService.codeOf(0L)).thenReturn(TenantService.PLATFORM_TENANT_CODE);

        PermissionVO platformLeaf = permission(0L);
        PermissionVO tenantLeaf = permission(7L);
        PermissionTreeVO.ResourceNode node = new PermissionTreeVO.ResourceNode();
        node.setResource("USER");
        node.setPermissions(List.of(platformLeaf, tenantLeaf));
        PermissionTreeVO tree = new PermissionTreeVO();
        tree.setModule("identity");
        tree.setResources(List.of(node));

        stamper.stamp(tree, PRINCIPAL);

        assertThat(platformLeaf.getTenantCode()).isEqualTo("platform");
        assertThat(tenantLeaf.getTenantCode()).isEqualTo("hzy");
    }

    @Test
    @DisplayName("目录同步的权限树多包一层租户分组：分组与其中的叶子都回填")
    void stampsDirectoryPermissionTreeGroup() {
        when(tenantService.codeOf(7L)).thenReturn("hzy");
        when(tenantService.codeOf(0L)).thenReturn(TenantService.PLATFORM_TENANT_CODE);

        PermissionVO platformLeaf = permission(0L);
        PermissionVO tenantLeaf = permission(7L);
        PermissionTreeVO.ResourceNode node = new PermissionTreeVO.ResourceNode();
        node.setResource("USER");
        node.setPermissions(List.of(platformLeaf, tenantLeaf));
        PermissionTreeVO tree = new PermissionTreeVO();
        tree.setModule("identity");
        tree.setResources(List.of(node));

        DirectoryPermissionTreeVO group = DirectoryPermissionTreeVO.of(7L, null, List.of(tree));

        stamper.stamp(List.of(group), PRINCIPAL);

        assertThat(group.getTenantCode()).isEqualTo("hzy");
        assertThat(platformLeaf.getTenantCode()).isEqualTo("platform");
        assertThat(tenantLeaf.getTenantCode())
                .as("仅回填分组即停止时，树中的叶子权限点会全部保留 null")
                .isEqualTo("hzy");
    }

    @Test
    @DisplayName("写回执使用不可变 Map，回填时替换为副本而非抛 UnsupportedOperationException")
    void stampsImmutableAckMap() {
        Object ack = Map.of("id", 12L, "deleted", true);

        Object stamped = stamper.stamp(ack, PRINCIPAL);

        assertThat(stamped).isInstanceOf(Map.class);
        assertThat(valueOf(stamped, "tenantCode")).isEqualTo("hzy");
        assertThat(valueOf(stamped, "id")).isEqualTo(12L);
        assertThat(valueOf(stamped, "deleted")).isEqualTo(true);
    }

    @Test
    @DisplayName("响应中已有 tenantCode 时不覆盖（/me 与 grants 已自行计算）")
    void keepsExistingTenantCode() {
        Object info = Map.of("tenantCode", "acme", "appCode", "acme-app");

        Object stamped = stamper.stamp(info, PRINCIPAL);

        assertThat(valueOf(stamped, "tenantCode")).isEqualTo("acme");
    }

    @Test
    @DisplayName("租户行已被删除时保留 null，不使整页数据失败")
    void leavesNullWhenTenantMissing() {
        when(tenantService.codeOf(99L)).thenReturn(null);

        UserVO orphan = user(99L);

        stamper.stamp(List.of(orphan), PRINCIPAL);

        assertThat(orphan.getTenantCode()).isNull();
    }

    @Test
    @DisplayName("一页数据同属一个租户时只解析一次编码")
    void resolvesEachTenantOnlyOnce() {
        when(tenantService.codeOf(7L)).thenReturn("hzy");

        UserGroupVO group = new UserGroupVO();
        group.setId(1L);
        group.setTenantId(7L);
        UserGroupVO.MemberVO member = new UserGroupVO.MemberVO();
        member.setUserId(2L);
        member.setTenantId(7L);

        stamper.stamp(List.of(group, member), PRINCIPAL);

        assertThat(group.getTenantCode()).isEqualTo("hzy");
        assertThat(member.getTenantCode()).isEqualTo("hzy");
        verify(tenantService, times(1)).codeOf(7L);
    }

    @Test
    @DisplayName("装在 Map 中的权限点列表也要回填，不得因外层是 Map 就作为回执跳过")
    void stampsListNestedInMap() {
        when(tenantService.codeOf(7L)).thenReturn("hzy");

        PermissionVO leaf = permission(7L);
        Object view = Map.of("roleId", 41L, "permissions", List.of(leaf));

        Object stamped = stamper.stamp(view, PRINCIPAL);

        assertThat(leaf.getTenantCode()).isEqualTo("hzy");
        assertThat(valueOf(stamped, "roleId")).isEqualTo(41L);
        assertThat(valueOf(stamped, "tenantCode")).isEqualTo("hzy");
    }

    private static Object valueOf(Object map, String key) {
        return ((Map<?, ?>) map).get(key);
    }

    private static UserVO user(Long tenantId) {
        UserVO vo = new UserVO();
        vo.setId(1L);
        vo.setTenantId(tenantId);
        return vo;
    }

    private static OrgVO org(Long tenantId) {
        OrgVO vo = new OrgVO();
        vo.setTenantId(tenantId);
        return vo;
    }

    private static PermissionVO permission(Long tenantId) {
        PermissionVO vo = new PermissionVO();
        vo.setTenantId(tenantId);
        return vo;
    }
}

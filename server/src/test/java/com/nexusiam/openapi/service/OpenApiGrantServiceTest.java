package com.nexusiam.openapi.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.openapi.entity.OpenApiGrantEntity;
import com.nexusiam.openapi.mapper.OpenApiGrantMapper;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 授权写入侧的两条约束：跨租户能力只能由平台管理员签发，通配 {@code *} 不覆盖它。
 *
 * <p>跨租户能力指目录同步的 {@code directory:<数据集>:read} 一组码，按数据集逐项签发：
 * 仅授予用户表即只能导出用户表，权限树的码不会随之获得。
 * 调用侧的判定在 {@code FactoryApiCatalog.directoryGet}，本类约束授予侧。
 * 缺少该约束时，租户管理员用一条 {@code PUT /api/v1/open-apis/apps/{id}/grants}
 * 即可将本租户的应用提升为跨租户主体，其角色确实持有 {@code openapi:write}
 * （{@code TENANT_ADMIN} 的前缀集合为除 tenant/system/storage 之外全部），
 * 因此该风险实际存在。</p>
 */
class OpenApiGrantServiceTest {

    private static final long TENANT = 7L;
    private static final long APP = 100L;

    private OpenApiGrantMapper grantMapper;
    private OpenApiGrantService service;

    /** LambdaQueryWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, OpenApiGrantEntity.class);
    }

    @BeforeEach
    void setUp() {
        grantMapper = mock(OpenApiGrantMapper.class);
        service = new OpenApiGrantService(grantMapper);
        when(grantMapper.selectList(any())).thenReturn(new ArrayList<>());
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("租户管理员不能授予 directory:user:read：该操作是从租户管理员到平台管理员的提权")
    void aTenantAdminCannotGrantTheCrossTenantCode() {
        asTenantAdmin();

        BizException error = assertThrows(BizException.class,
                () -> service.replace(TENANT, APP, List.of("directory:user:read"), "alice"));

        assertEquals(ErrorCode.FORBIDDEN.getCode(), error.getCode());
        verify(grantMapper, never()).insert(any(OpenApiGrantEntity.class));
    }

    @Test
    @DisplayName("平台管理员可按数据集授予 directory:user:read：普通租户应用仅能导出用户")
    void aPlatformAdminCanGrantTheCrossTenantCode() {
        asPlatformAdmin();

        assertEquals(List.of("directory:user:read"),
                service.replace(TenantContext.PLATFORM_TENANT_ID, APP,
                        List.of("directory:user:read"), "root"));
        verify(grantMapper).insert(any(OpenApiGrantEntity.class));
    }

    @Test
    @DisplayName("通配授权不覆盖数据集码：* 覆盖普通码，但不覆盖跨租户能力")
    void theWildcardDoesNotSwallowTheCrossTenantCode() {
        asPlatformAdmin();

        List<String> saved = service.replace(TenantContext.PLATFORM_TENANT_ID, APP,
                List.of("*", "directory:user:read", "directory:user-org:read"), "root");

        assertEquals(List.of("*", "directory:user:read", "directory:user-org:read"), saved,
                "被 * 覆盖时，下一次保存会静默收回跨租户能力，而调用方只会在同步时收到 403");
        verify(grantMapper, times(3)).insert(any(OpenApiGrantEntity.class));
    }

    @Test
    @DisplayName("已签发的数据集码不妨碍租户管理员保存其它授权")
    void anExistingCrossTenantGrantDoesNotBlockOtherCodes() {
        List<OpenApiGrantEntity> existing = new ArrayList<>(List.of(OpenApiGrantEntity.builder()
                .id(1L).tenantId(TENANT).appId(APP).permissionCode("directory:user:read").build()));
        when(grantMapper.selectList(any())).thenReturn(existing);
        asTenantAdmin();

        List<String> saved = service.replace(TENANT, APP,
                List.of("directory:user:read", "user:read"), "alice");

        // 表单保存时会带回原有的全部授权码，将已存在当作新授予会使租户管理员
        // 无法为应用新增一个 user:read
        assertEquals(List.of("directory:user:read", "user:read"), saved);
        verify(grantMapper).insert(any(OpenApiGrantEntity.class));
    }

    @Test
    @DisplayName("数据集之间不互相继承：已持有用户码的租户管理员仍不能附加权限树码")
    void anExistingCrossTenantGrantDoesNotUnlockAnotherDataset() {
        List<OpenApiGrantEntity> existing = new ArrayList<>(List.of(OpenApiGrantEntity.builder()
                .id(1L).tenantId(TENANT).appId(APP).permissionCode("directory:user:read").build()));
        when(grantMapper.selectList(any())).thenReturn(existing);
        asTenantAdmin();

        BizException error = assertThrows(BizException.class, () -> service.replace(TENANT, APP,
                List.of("directory:user:read", "directory:permission:read"), "alice"));

        assertEquals(ErrorCode.FORBIDDEN.getCode(), error.getCode());
        assertTrue(error.getMessage().contains("directory:permission:read"),
                "错误消息需指明被拒的具体项，否则管理员需在十几个码中逐项排查");
        assertFalse(error.getMessage().contains("directory:user:read"),
                "已存在的项不应出现在被拒清单中");
        verify(grantMapper, never()).insert(any(OpenApiGrantEntity.class));
    }

    @Test
    @DisplayName("租户管理员可收回数据集码：收权的风险低于授权")
    void aTenantAdminCanRevokeTheCrossTenantCode() {
        List<OpenApiGrantEntity> existing = new ArrayList<>(List.of(OpenApiGrantEntity.builder()
                .id(1L).tenantId(TENANT).appId(APP).permissionCode("directory:user:read").build()));
        when(grantMapper.selectList(any())).thenReturn(existing);
        asTenantAdmin();

        assertEquals(List.of(), service.replace(TENANT, APP, List.of(), "alice"));
        verify(grantMapper).deleteById(1L);
    }

    private static void asTenantAdmin() {
        TenantContext.set(TenantContext.Ctx.builder().tenantId(TENANT).platformAdmin(false).build());
    }

    private static void asPlatformAdmin() {
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(TenantContext.PLATFORM_TENANT_ID).platformAdmin(true).build());
    }
}

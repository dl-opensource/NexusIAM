package com.nexusiam.device;

import com.nexusiam.common.api.R;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.device.entity.DeviceEntity;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 设备接口中我的设备与设备管理两个入口的租户口径。
 *
 * <p>同一个 id 既可从个人中心的我的设备进入（列表按归属租户取），也可从安全中心的
 * 设备管理进入（列表按生效租户取）。平台管理员切换租户期间这两个租户不同，
 * 行内操作只认其中一个时，另一侧表现为列表可见但操作返回设备不存在。</p>
 */
class DeviceControllerTenantScopeTest {

    /** 主体自己的租户 */
    private static final long HOME = 7L;
    /** 切换目标 */
    private static final long TARGET = 42L;
    private static final long OPERATOR = 9L;
    private static final long DEVICE_ID = 500L;

    private final DeviceService deviceService = mock(DeviceService.class);
    private final TrustedDeviceService trustedDeviceService = mock(TrustedDeviceService.class);
    private final DeviceSecurityProperties deviceProperties = mock(DeviceSecurityProperties.class);
    private final DeviceController controller =
            new DeviceController(deviceService, trustedDeviceService, deviceProperties);

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("切换租户期间：我的设备中的行仍可操作——先按生效租户，再按归属租户")
    void selfServiceRowFallsBackToHomeTenant() {
        actingAsPlatformAdmin();
        DeviceEntity mine = device(HOME);
        when(deviceService.findById(TARGET, DEVICE_ID)).thenReturn(null);
        when(deviceService.findById(HOME, DEVICE_ID)).thenReturn(mine);

        R<DeviceEntity> result = controller.detail(DEVICE_ID);

        assertEquals(mine, result.getData(),
                "列表按归属租户取、行内操作只认生效租户时，表现为列表可见但操作返回 404");
    }

    @Test
    @DisplayName("切换租户期间：管理侧看到的设备按生效租户操作，不写回自身归属租户")
    void managementRowStaysOnEffectiveTenant() {
        actingAsPlatformAdmin();
        when(deviceService.findById(TARGET, DEVICE_ID)).thenReturn(device(TARGET));

        controller.untrust(DEVICE_ID);

        verify(deviceService).untrust(TARGET, DEVICE_ID);
        verify(deviceService, never()).untrust(HOME, DEVICE_ID);
    }

    @Test
    @DisplayName("未切换时不额外查询：两个租户相同则只走单条查询路径")
    void noExtraLookupWithoutActAs() {
        authenticate(false);
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(HOME)
                .userId(OPERATOR)
                .build());
        when(deviceService.findById(HOME, DEVICE_ID)).thenReturn(null);

        try {
            controller.detail(DEVICE_ID);
        } catch (RuntimeException expected) {
            // 查不到即 NOT_FOUND，本用例只校验查询了哪些租户
        }

        verify(deviceService).findById(HOME, DEVICE_ID);
        verify(deviceService, never()).findById(TARGET, DEVICE_ID);
    }

    private void actingAsPlatformAdmin() {
        authenticate(true);
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(HOME)
                .actingTenantId(TARGET)
                .actingTenantCode("acme")
                .userId(OPERATOR)
                .build());
    }

    private void authenticate(boolean platformAdmin) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(OPERATOR)
                .tenantId(HOME)
                .tenantCode("default")
                .username("root")
                .status("ACTIVE")
                .platformAdmin(platformAdmin)
                .tenantAdmin(true)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
    }

    private DeviceEntity device(long tenantId) {
        DeviceEntity entity = new DeviceEntity();
        entity.setId(DEVICE_ID);
        entity.setTenantId(tenantId);
        entity.setUserId(OPERATOR);
        return entity;
    }
}

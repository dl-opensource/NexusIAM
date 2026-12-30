package com.nexusiam.identity.service;

import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.web.TenantPortalUrls;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.dto.TenantVO;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.mapper.TenantFederationMapper;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 切换租户的服务端确认与留痕（{@link TenantService#actAs}，纯 Mockito，无 Spring / 无 DB）。
 *
 * <p>切换本身只是一个请求头，服务端不持有状态；该端点存在的理由有两个：</p>
 * <ol>
 *   <li><b>在下发状态之前拒绝不合格的目标。</b>租户已挂起或调用方不再是平台管理员时，
 *       前端不应将「正在以 B 操作」写入存储，否则横幅显示 B 而请求仍写入自身租户。</li>
 *   <li><b>留痕必须落在平台链上。</b>切换是平台级权限的使用，平台审计员须能在一条链上查看全部切换；
 *       随后的具体操作才落入目标租户的审计链。</li>
 * </ol>
 *
 * <p>另外固定一项约束：<b>本方法不写入任何数据</b>。
 * 一旦修改租户表，切换即由读视角变为写操作，而其调用代价应仅为一次点击。</p>
 *
 * <p>另有两种不应记录的输入：目标是<b>自身所属租户</b>（等同于未切换），
 * 以及调用方携带指向其它租户的 {@code X-Tenant-Code}（此时物理租户不是其归属租户）。</p>
 */
class TenantServiceActAsTest {

    private static final Long HOME = 1L;
    private static final String HOME_CODE = "default";
    private static final Long TARGET = 42L;
    private static final String TARGET_CODE = "acme";

    private TenantMapper tenantMapper;
    private AuditService auditService;
    private TenantService service;

    @BeforeEach
    void setUp() {
        tenantMapper = mock(TenantMapper.class);
        TenantFederationMapper federationMapper = mock(TenantFederationMapper.class);
        UserMapper userMapper = mock(UserMapper.class);
        DataCryptoService dataCryptoService = mock(DataCryptoService.class);
        auditService = mock(AuditService.class);
        IdentityEventPublisher eventPublisher = mock(IdentityEventPublisher.class);
        TenantResolverImpl tenantResolver = mock(TenantResolverImpl.class);

        service = new TenantService(tenantMapper, federationMapper, userMapper,
                dataCryptoService, auditService, eventPublisher, tenantResolver,
                new TenantPortalUrls(Optional.empty(), "https://idp.example.com/"),
                mock(TenantQuotaService.class));

        when(tenantMapper.selectById(TARGET)).thenReturn(tenant(TARGET, TARGET_CODE, "Acme 客户", TenantService.STATUS_ACTIVE));

        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(HOME)
                .tenantCode(HOME_CODE)
                .username("root")
                .platformAdmin(true)
                .build());
        authenticate(true);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("成功切换：审计落在平台租户链上，detail 记下「谁从哪个租户切到哪个租户」")
    void actAsIsAuditedOnThePlatformChain() {
        TenantVO vo = service.actAs(TARGET);

        assertEquals(TARGET_CODE, vo.getCode());
        assertEquals(TARGET, vo.getId());
        // 门户入口由后端下发：控制台直接展示 / 复制这个值，不再自己拼 "/t/" + code，
        // 否则基址与路径前缀就有了两份定义，邮件链接与页面复制出来的地址随时会分叉
        assertEquals("https://idp.example.com/t/acme", vo.getPortalUrl());

        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        AuditEvent event = captor.getValue();

        assertEquals(TenantContext.PLATFORM_TENANT_ID, event.getTenantId(),
                "切换记录要落平台链：目标租户的管理员不该在自家审计里看到平台跨租户操作的全貌，"
                        + "而平台审计员必须能一条链看全");
        assertEquals("tenant.act_as", event.getEventType());
        assertEquals("TENANT", event.getTargetType());
        assertEquals(String.valueOf(TARGET), event.getTargetId());
        assertEquals(TARGET, event.getDetail().get("targetTenantId"));
        assertEquals(TARGET_CODE, event.getDetail().get("targetTenantCode"));
        assertEquals(HOME, event.getDetail().get("actorHomeTenantId"),
                () -> "必须记物理租户而不是生效租户，否则这条记录回答不了「他从哪来」，"
                        + "实际：" + event.getDetail().get("actorHomeTenantId"));
    }

    @Test
    @DisplayName("切换不写库：它只是把目标租户确认一遍，不该在租户表上留下任何痕迹")
    void actAsWritesNothing() {
        service.actAs(TARGET);

        // 实参类型必须显式指定 TenantEntity：BaseMapper 同名方法上还有集合重载，any() 会产生歧义
        verify(tenantMapper, never()).updateById(any(TenantEntity.class));
        verify(tenantMapper, never()).insert(any(TenantEntity.class));
    }

    @Test
    @DisplayName("目标等于自己所属的租户：等同未切换，不落「切换」审计")
    void actingAsOwnTenantIsNotAudited() {
        when(tenantMapper.selectById(HOME))
                .thenReturn(tenant(HOME, HOME_CODE, "默认租户", TenantService.STATUS_ACTIVE));

        TenantVO vo = service.actAs(HOME);

        assertEquals(HOME, vo.getId());
        // 「谁从自己的租户切到了自己的租户」没有任何信息量，只会把真正的跨租户切换淹没掉
        verifyNoInteractions(auditService);
    }

    @Test
    @DisplayName("actorHomeTenantId 取自主体而非物理租户：带着别人的 X-Tenant-Code 也不能记错来源")
    void actorHomeTenantIdIgnoresThePhysicalTenant() {
        // 平台管理员在等值断言上被豁免，物理租户因此可以被请求头带到别人的租户上
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(TARGET)
                .tenantCode(TARGET_CODE)
                .username("root")
                .platformAdmin(true)
                .build());

        service.actAs(TARGET);

        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        assertEquals(HOME, captor.getValue().getDetail().get("actorHomeTenantId"),
                "审计要回答「他从哪个租户来」，取物理租户就等于给哈希链留下一个假的身份来源");
    }

    @Test
    @DisplayName("非平台管理员：在任何查询与留痕之前拒绝")
    void nonPlatformAdminIsRejected() {
        authenticate(false);

        BizException ex = assertThrows(BizException.class, () -> service.actAs(TARGET));

        assertEquals(ErrorCode.FORBIDDEN.getCode(), ex.getCode());
        verifyNoInteractions(tenantMapper, auditService);
    }

    @Test
    @DisplayName("目标租户不是 ACTIVE：拒绝，并把真实状态说出来")
    void nonActiveTenantIsRejected() {
        when(tenantMapper.selectById(TARGET))
                .thenReturn(tenant(TARGET, TARGET_CODE, "Acme 客户", TenantService.STATUS_SUSPENDED));

        BizException ex = assertThrows(BizException.class, () -> service.actAs(TARGET));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains(TenantService.STATUS_SUSPENDED),
                () -> "错误信息要带上真实状态，否则管理员分不清是自己点错了还是租户被停了。实际：" + ex.getMessage());
        verifyNoInteractions(auditService);
    }

    @Test
    @DisplayName("目标租户不存在：原样抛出 TENANT_NOT_FOUND，不吞成 500")
    void unknownTenantIsNotFound() {
        BizException ex = assertThrows(BizException.class, () -> service.actAs(999L));

        assertEquals(ErrorCode.TENANT_NOT_FOUND.getCode(), ex.getCode());
        verifyNoInteractions(auditService);
    }

    private void authenticate(boolean platformAdmin) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(9L)
                .tenantId(HOME)
                .tenantCode(HOME_CODE)
                .username("root")
                .status("ACTIVE")
                .platformAdmin(platformAdmin)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
    }

    private static TenantEntity tenant(Long id, String code, String name, String status) {
        TenantEntity entity = new TenantEntity();
        entity.setId(id);
        entity.setCode(code);
        entity.setName(name);
        entity.setStatus(status);
        return entity;
    }
}

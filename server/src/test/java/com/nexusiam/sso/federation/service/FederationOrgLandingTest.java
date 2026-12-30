package com.nexusiam.sso.federation.service;

import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.device.DeviceService;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.PasswordService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.identity.spi.UserWritePort;
import com.nexusiam.sso.federation.entity.UpstreamIdpEntity;
import com.nexusiam.sso.federation.provider.ProviderRegistry;
import com.nexusiam.sso.federation.provider.ProviderUserInfo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 上游 IdP 登录后的组织落地（纯 Mockito，无 Spring / 无 DB）。
 *
 * <p>被测对象是 {@code applyOrgLanding} 这一个方法：四种模式各自在什么条件下写、写哪个来源域、
 * 以及<b>解析不出结果时是否修改现有归属</b>。这三件事在界面上全都表现为「人还在原来的部门」，
 * 差别只在数据与审计里，因此必须固定。</p>
 *
 * <p>读法：每种模式都配一个「上游声明了什么」的输入，断言落在最终那次写入调用的参数上——
 * 而不是断言内部方法被调用了几次，那会使重构无法进行。</p>
 */
class FederationOrgLandingTest {

    private static final long TENANT = 7L;
    private static final Long USER = 100L;
    private static final Long IDP_ID = 31L;
    private static final Long ORG_SOURCE_ID = 11L;
    private static final Long TARGET_ORG = 900L;
    /** 登录链路写的归属域：与控制台的 MANUAL、同步的 SYNC:* 隔开，谁也不能整批删对方的行 */
    private static final String DOMAIN = UserWritePort.originOfFederation(IDP_ID);

    private UserService userService;
    private OrgService orgService;
    private AuditService auditService;
    private FederationLoginService service;

    @BeforeEach
    void setUp() {
        UpstreamIdpService idpService = mock(UpstreamIdpService.class);
        UserLinkService userLinkService = mock(UserLinkService.class);
        FederationStateService stateService = mock(FederationStateService.class);
        FederationRedirectGuard redirectGuard = mock(FederationRedirectGuard.class);
        ProviderRegistry providerRegistry = mock(ProviderRegistry.class);
        TenantResolver tenantResolver = mock(TenantResolver.class);
        UserDirectoryPort userDirectory = mock(UserDirectoryPort.class);
        userService = mock(UserService.class);
        orgService = mock(OrgService.class);
        PasswordService passwordService = mock(PasswordService.class);
        DeviceService deviceService = mock(DeviceService.class);
        LoginOrchestrator loginOrchestrator = mock(LoginOrchestrator.class);
        AuthorizationQueryPort authorizationQueryPort = mock(AuthorizationQueryPort.class);
        auditService = mock(AuditService.class);
        FederationAnonymousRateLimiter anonymousRateLimiter = mock(FederationAnonymousRateLimiter.class);
        service = new FederationLoginService(idpService, userLinkService, stateService, redirectGuard,
                providerRegistry, tenantResolver, userDirectory, userService, orgService, passwordService,
                deviceService, loginOrchestrator, authorizationQueryPort, auditService,
                mock(IdentityEventPublisher.class), anonymousRateLimiter);

        // 审计里要带用户名，这一步会回查用户；不桩的话 requireUser 返回 null 引发的 NPE 会被
        // applyOrgLanding 的兜底 catch 捕获，把「写入已成功」表现为「整段都未执行」
        UserEntity user = new UserEntity();
        user.setId(USER);
        user.setUsername("alice");
        when(userService.requireUser(any(), any())).thenReturn(user);
    }

    // ============================== 不动任何归属的模式 ==============================

    @Test
    @DisplayName("OFF（存量默认，列值为空也算）：一行都不动，连反查组织都不发起")
    void offWritesNothingAtAll() {
        // 存量 nxi_upstream_idp 行没有这一列，读出来就是 null；默认行为必须与未配置落地模式时一致
        service.applyOrgLanding(TENANT, USER, idp(null), info(List.of("D-1")), false, "1.1.1.1", "UA");

        verify(orgService, never()).findIdByExternal(any(), any(), any());
        assertNothingWritten();
        verify(auditService, never()).record(any());
    }

    @Test
    @DisplayName("FIRST_ONLY 在后续登录上不再碰归属：管理员可能已经在控制台调过")
    void firstOnlyDoesNotReTouchOnLaterLogins() {
        service.applyOrgLanding(TENANT, USER, idp(UpstreamIdpService.LANDING_FIRST_ONLY),
                info(List.of("D-1")), false, "1.1.1.1", "UA");

        assertNothingWritten();
        verify(auditService, never()).record(any());
    }

    @Test
    @DisplayName("FOLLOW 在刚建完号那一趟不重复写：建号时已经把同一批行写进去了")
    void followDoesNotRewriteRightAfterProvisioning() {
        service.applyOrgLanding(TENANT, USER, idp(UpstreamIdpService.LANDING_FOLLOW),
                info(List.of("D-1")), true, "1.1.1.1", "UA");

        assertNothingWritten();
    }

    // ============================== FOLLOW ==============================

    @Test
    @DisplayName("FOLLOW 解出部门：按 FEDERATION 域对齐，第一个当主组织候选但不主张主组织")
    void followAlignsInsideItsOwnOriginDomain() {
        when(orgService.findIdByExternal(TENANT, ORG_SOURCE_ID, "D-1")).thenReturn(Optional.of(901L));
        when(orgService.findIdByExternal(TENANT, ORG_SOURCE_ID, "D-2")).thenReturn(Optional.of(902L));

        service.applyOrgLanding(TENANT, USER, idp(UpstreamIdpService.LANDING_FOLLOW),
                info(List.of("D-1", "D-2")), false, "1.1.1.1", "UA");

        verify(userService).alignOrgsOfOrigin(TENANT, USER, List.of(901L, 902L), 901L, DOMAIN, false);
        AuditEvent event = capturedAudit();
        assertEquals(AuditSeverity.INFO, event.getSeverity(),
                "按上游标识写进去了组织，这是一次正常落地，不该在审计里刺眼");
        assertEquals(List.of(901L, 902L), event.getDetail().get("landedOrgIds"));
        assertFalse(event.getDetail().containsKey("unresolvedKeys"), "没有解不出的标识就不该留一个空数组噪音");
    }

    @Test
    @DisplayName("FOLLOW 上游给了标识但本地一个都认不出：回落到 targetOrgId 并记 WARN")
    void followFallsBackWithAWarnWhenNothingResolves() {
        when(orgService.findIdByExternal(TENANT, ORG_SOURCE_ID, "D-9")).thenReturn(Optional.empty());

        service.applyOrgLanding(TENANT, USER, idp(UpstreamIdpService.LANDING_FOLLOW),
                info(List.of("D-9")), false, "1.1.1.1", "UA");

        verify(userService).alignOrgsOfOrigin(TENANT, USER, List.of(TARGET_ORG), TARGET_ORG, DOMAIN, false);
        AuditEvent event = capturedAudit();
        assertEquals(AuditSeverity.WARN, event.getSeverity(),
                "配置在起作用、数据却一直在用兼容默认值 —— 这是最容易被读成「同步没生效」的静默失效，"
                        + "只写日志等于没写");
        assertEquals(List.of("D-9"), event.getDetail().get("unresolvedKeys"));
        assertEquals(TARGET_ORG, event.getDetail().get("appliedOrgId"));
    }

    @Test
    @DisplayName("FOLLOW 本轮没带部门 claim：没有任何证据，什么都不动")
    void followWithoutAnyClaimLeavesMembershipUntouched() {
        service.applyOrgLanding(TENANT, USER, idp(UpstreamIdpService.LANDING_FOLLOW),
                info(null), false, "1.1.1.1", "UA");

        assertNothingWritten();
        // 「本次上游没给部门」是常态（很多 IdP 不返回部门），记 INFO 而不是 WARN
        assertEquals(AuditSeverity.INFO, capturedAudit().getSeverity());
    }

    @Test
    @DisplayName("FOLLOW 解不出且未配 targetOrgId：不写入，也不把用户归入推断出的部门")
    void followWithoutFallbackTargetWritesNothingButStillWarns() {
        UpstreamIdpEntity idp = idp(UpstreamIdpService.LANDING_FOLLOW);
        idp.setTargetOrgId(null);
        when(orgService.findIdByExternal(TENANT, ORG_SOURCE_ID, "D-9")).thenReturn(Optional.empty());

        service.applyOrgLanding(TENANT, USER, idp, info(List.of("D-9")), false, "1.1.1.1", "UA");

        assertNothingWritten();
        assertEquals(AuditSeverity.WARN, capturedAudit().getSeverity());
    }

    // ============================== PRIMARY_ONLY ==============================

    @Test
    @DisplayName("PRIMARY_ONLY 只改主指针：解出的组织必须已经是他的归属才动")
    void primaryOnlyMovesThePointerOnlyWhenHeAlreadyBelongs() {
        when(orgService.findIdByExternal(TENANT, ORG_SOURCE_ID, "D-1")).thenReturn(Optional.of(901L));
        when(orgService.findIdByExternal(TENANT, ORG_SOURCE_ID, "D-2")).thenReturn(Optional.of(902L));
        when(userService.setPrimaryOrgIfMember(TENANT, USER, 901L)).thenReturn(false);
        when(userService.setPrimaryOrgIfMember(TENANT, USER, 902L)).thenReturn(true);

        service.applyOrgLanding(TENANT, USER, idp(UpstreamIdpService.LANDING_PRIMARY_ONLY),
                info(List.of("D-1", "D-2")), false, "1.1.1.1", "UA");

        assertEquals(902L, capturedAudit().getDetail().get("appliedOrgId"));
        // 命中的是第二个标识：逐个试到他是其中成员为止，不能拿第一个硬推上去
        verify(userService).setPrimaryOrgIfMember(TENANT, USER, 901L);
        assertNoMembershipRowsTouched();
    }

    @Test
    @DisplayName("PRIMARY_ONLY 无权新增归属：解出的组织都不是他的部门时只记审计")
    void primaryNeverAddsAMembershipItWasNotAllowedTo() {
        when(orgService.findIdByExternal(TENANT, ORG_SOURCE_ID, "D-1")).thenReturn(Optional.of(901L));
        when(userService.setPrimaryOrgIfMember(anyLong(), anyLong(), anyLong())).thenReturn(false);

        service.applyOrgLanding(TENANT, USER, idp(UpstreamIdpService.LANDING_PRIMARY_ONLY),
                info(List.of("D-1")), false, "1.1.1.1", "UA");

        assertNoMembershipRowsTouched();
        assertEquals(AuditSeverity.WARN, capturedAudit().getSeverity(),
                "配了模式却一次都没生效，界面上永远只显示「已配置」");
    }

    // ============================== 读取规则 ==============================

    @Test
    @DisplayName("scalarText：数组取第一个标量，绝不把 List 拍成 \"[a, b]\"")
    void anArrayIsNotFlattenedIntoItsToString() {
        assertEquals("alice", FederationLoginService.scalarText(List.of("alice", "alt")));
        assertEquals("alice", FederationLoginService.scalarText(new Object[]{" alice ", "x"}), "值需同时 trim");
        assertEquals("alice", FederationLoginService.scalarText("  alice "), "标量走 trim");
        assertNull(FederationLoginService.scalarText(List.of()), "空数组没有值，不能给出空串");
        assertNull(FederationLoginService.scalarText(Map.of("id", 1)),
                "对象不是一个标识：拍成 \"{id=1}\" 写进邮箱列就是一条永远收不到信的非法邮箱");
    }

    @Test
    @DisplayName("claimValues：数组、嵌套数组、逗号分隔串都认，去空去重并封顶")
    void multipleDepartmentsAreReadOutOfWhateverShapeTheUpstreamUsed() {
        assertEquals(List.of("1", "2", "3"), FederationLoginService.claimValues("1, 2 ,,3,2"));
        assertEquals(List.of("D-1", "D-2", "D-3"),
                FederationLoginService.claimValues(List.of("D-1", List.of("D-2", "D-3"))));
        assertEquals(List.of("a", "b"), FederationLoginService.claimValues(new Object[]{"a", List.of("b")}));

        // 上限用于防御「整棵部门树写进一个 claim」：每个标识都要查库一次，而该操作同步执行在回调里
        String flood = String.join(",", Collections.nCopies(200, "D-1"));
        assertTrue(FederationLoginService.claimValues(flood).size() <= 64,
                "一次登录不该发起几百次组织反查");
    }

    @Test
    @DisplayName("写入抛异常不打断登录：身份已经在上游验过了")
    void aWriteFailureNeverBreaksTheLogin() {
        when(orgService.findIdByExternal(TENANT, ORG_SOURCE_ID, "D-1")).thenReturn(Optional.of(901L));
        doThrow(new IllegalStateException("db down"))
                .when(userService).alignOrgsOfOrigin(any(), any(), anyCollection(), any(), anyString(), anyBoolean());

        assertDoesNotThrow(() -> service.applyOrgLanding(TENANT, USER,
                idp(UpstreamIdpService.LANDING_FOLLOW), info(List.of("D-1")), false, "1.1.1.1", "UA"));
    }

    @Test
    @DisplayName("反查组织抛异常同样不打断登录，且不留下不完整写入")
    void aResolveFailureNeverBreaksTheLogin() {
        when(orgService.findIdByExternal(any(), any(), anyString())).thenThrow(new IllegalStateException("db down"));

        assertDoesNotThrow(() -> service.applyOrgLanding(TENANT, USER,
                idp(UpstreamIdpService.LANDING_FOLLOW), info(List.of("D-1")), false, "1.1.1.1", "UA"));
        assertNothingWritten();
    }

    // ============================== 桩与断言辅助 ==============================

    private static UpstreamIdpEntity idp(String mode) {
        return UpstreamIdpEntity.builder()
                .id(IDP_ID)
                .tenantId(TENANT)
                .code("corp")
                .name("企业上游")
                .type("OIDC")
                .targetOrgId(TARGET_ORG)
                .orgLandingMode(mode)
                .orgSourceId(ORG_SOURCE_ID)
                .orgClaimPath("department")
                .build();
    }

    /** 部门标识以数组形状给（上游最常见），为 null 时模拟「没有这个 claim」。 */
    private static ProviderUserInfo info(List<String> departments) {
        Map<String, Object> claims = departments == null
                ? Map.of("sub", "u-1")
                : Map.of("sub", "u-1", "department", departments);
        return ProviderUserInfo.builder().externalId("u-1").rawClaims(new LinkedHashMap<>(claims)).build();
    }

    /** 一个组织都没动：既不增删归属行，也不改主指针。 */
    private void assertNothingWritten() {
        assertNoMembershipRowsTouched();
        verify(userService, never()).setPrimaryOrgIfMember(any(), any(), any());
    }

    /** 只要求不增删归属行：{@code PRIMARY_ONLY} 本来就该动主指针，但不能新增归属。 */
    private void assertNoMembershipRowsTouched() {
        verify(userService, never())
                .alignOrgsOfOrigin(any(), any(), anyCollection(), any(), anyString(), anyBoolean());
    }

    private AuditEvent capturedAudit() {
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        assertEquals("sso.upstream_org_landing", captor.getValue().getEventType());
        return captor.getValue();
    }
}

package com.nexusiam.auth.oidc;

import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.auth.oidc.entity.OidcTokenRecordEntity;
import com.nexusiam.auth.oidc.mapper.OidcTokenEventMapper;
import com.nexusiam.auth.oidc.mapper.OidcTokenRecordMapper;
import com.nexusiam.auth.oidc.vo.OidcTokenRecordVO;
import com.nexusiam.auth.oidc.vo.OidcTokenRevealVO;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2DeviceCode;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.OAuth2UserCode;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 令牌吊销、撤回同意与明文回显（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>四件事必须断言：</p>
 * <ol>
 *   <li><b>作废要覆盖全部六种令牌。</b>SAS 自身的级联只在吊销 refresh token 时一并作废
 *       access token 与授权码；只作废被指定的那一个时，管理员判定已全部回收，
 *       而 id_token 与设备码仍然有效。</li>
 *   <li><b>台账先写、再调 save。</b>反过来装饰器会先看到一次「无主的作废」，
 *       而管控服务那次 save 的请求路径是 {@code /api/v1/oidc-tokens/…}、不是
 *       {@code /oauth2/revoke}，形态又与毒码保护完全相同，顺序错误时
 *       一次管理员吊销在链路上会变成一条 {@code CODE_POISONED}。</li>
 *   <li><b>台账有、SAS 侧没有时不能返回 500。</b>清理任务或应用删除都可能先删除授权行，
 *       此时如实标成 {@code REMOVED} 并说明原因，优于抛出异常。</li>
 *   <li><b>明文回显必须留痕、且痕迹里不能带明文。</b>这是全平台唯一把有效凭据交给操作者的操作：
 *       审计要写进哈希链、理由必填、明细里只有类型与指纹。反之，
 *       取不到明文时（授权行已被 7 天清理窗口删除）也要如实说明而不是返回 500，
 *       台账留 180 天，历史上大部分行本来就无法恢复明文。</li>
 * </ol>
 */
class OidcTokenGovernanceTest {

    private static final Long TENANT = 7L;
    private static final Long USER_ID = 42L;
    private static final Long APP_ID = 900L;
    private static final Long RECORD_ID = 11L;
    private static final String AUTHORIZATION_ID = "auth-1";
    private static final String CLIENT_ID = "sample-oidc-app";

    // 回显用例专用的令牌明文。必须取得足够独特：fullAuthorization() 用的是 "at"/"rt" 这种两字符值，
    // 它们会撞进审计明细的键名与普通英文单词里，「明细中不出现明文」这条断言就恒红、也就等于没测。
    // 六个值彼此也不能互为子串，否则按 contains 断言时会假红。
    private static final String PLAIN_ACCESS = "PLAINTEXT-ACCESS-9f3c1d7a";
    private static final String PLAIN_REFRESH = "PLAINTEXT-REFRESH-7c1a2b4e";
    private static final String PLAIN_ID_TOKEN = "PLAINTEXT-IDTOKEN-5d4e6f8c";
    private static final String PLAIN_CODE = "PLAINTEXT-CODE-3b8a9c2d";
    private static final String PLAIN_DEVICE = "PLAINTEXT-DEVICE-1e2f3a9b";
    private static final String PLAIN_USER = "PLAINTEXT-USERCODE-8h7g6f5e";

    private OidcTokenRecordMapper recordMapper;
    private OidcTokenRecordService recordService;
    private OAuth2AuthorizationService authorizationService;
    private OidcTokenProperties properties;
    private OidcTokenGovernanceService service;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        recordMapper = mock(OidcTokenRecordMapper.class);
        recordService = mock(OidcTokenRecordService.class);
        authorizationService = mock(OAuth2AuthorizationService.class);
        // 真实 POJO 而不是 mock：它的默认值就是 yml 里没配这一项时的行为。
        // mock 出来 isTokenRevealEnabled() 恒为 false，所有回显用例都会一起变成「被总闸拒绝」
        properties = new OidcTokenProperties();
        ObjectProvider<RegisteredClientRepository> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(mock(RegisteredClientRepository.class));
        service = new OidcTokenGovernanceService(recordMapper, mock(OidcTokenEventMapper.class),
                recordService, properties, mock(AppMapper.class), authorizationService,
                mock(OAuth2AuthorizationConsentService.class), provider);
    }

    // ============================== 作废范围 ==============================

    @Test
    @DisplayName("六种令牌逐项作废，不只是被点名的那一个")
    void everyTokenKindIsInvalidated() {
        OAuth2Authorization invalidated = OidcTokenGovernanceService.invalidateAll(fullAuthorization());

        assertTrue(invalidated.getAccessToken().isInvalidated());
        assertTrue(invalidated.getRefreshToken().isInvalidated());
        assertTrue(invalidated.getToken(OidcIdToken.class).isInvalidated());
        assertTrue(invalidated.getToken(OAuth2AuthorizationCode.class).isInvalidated());
        assertTrue(invalidated.getToken(OAuth2DeviceCode.class).isInvalidated());
        assertTrue(invalidated.getToken(OAuth2UserCode.class).isInvalidated());
    }

    @Test
    @DisplayName("作废后的授权保留原 id：SAS 按 id 决定 INSERT 还是 UPDATE，更换 id 会额外插入一行")
    void invalidatedCopyKeepsTheSameId() {
        OAuth2Authorization original = fullAuthorization();

        assertEquals(original.getId(), OidcTokenGovernanceService.invalidateAll(original).getId());
        assertEquals(original.getRegisteredClientId(),
                OidcTokenGovernanceService.invalidateAll(original).getRegisteredClientId());
    }

    @Test
    @DisplayName("只有部分令牌的授权也能作废，缺哪一类都不抛")
    void partialTokenSetsAreSurvivable() {
        OAuth2Authorization accessTokenOnly = OAuth2Authorization.withRegisteredClient(client())
                .id(AUTHORIZATION_ID).principalName("zhangsan")
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .accessToken(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "at",
                        Instant.parse("2026-09-17T02:00:00Z"), Instant.parse("2026-09-17T03:00:00Z")))
                .build();

        assertTrue(OidcTokenGovernanceService.invalidateAll(accessTokenOnly).getAccessToken().isInvalidated());
    }

    // ============================== 吊销顺序与来源 ==============================

    @Test
    @DisplayName("台账先写、再调 save，且来源是 CONSOLE 不是 RFC7009")
    void ledgerIsWrittenBeforeTheAuthorizationServer() {
        OidcTokenRecordEntity record = liveRecord();
        when(recordMapper.selectById(RECORD_ID)).thenReturn(record);
        when(authorizationService.findById(AUTHORIZATION_ID)).thenReturn(fullAuthorization());

        service.revoke(TENANT, RECORD_ID, "账号失陷，立即切断", "admin");

        InOrder order = inOrder(recordMapper, authorizationService);
        order.verify(recordMapper).updateById(any(OidcTokenRecordEntity.class));
        order.verify(authorizationService).save(any(OAuth2Authorization.class));

        OidcTokenRecordEntity marked = capturedLedgerWrite();
        assertEquals(OidcTokenStatus.REVOKED, marked.getStatus());
        assertEquals(OidcRevokeSource.CONSOLE, marked.getRevokeSource());
        assertEquals("账号失陷，立即切断", marked.getRevokedReason());
        assertEquals("admin", marked.getRevokedBy());
    }

    @Test
    @DisplayName("save 期间线程上带着主动吊销标记，装饰器因此不会把这一跳推导成 SAS 自我保护")
    void revocationScopeIsSetDuringTheSaveAndClearedAfter() {
        when(recordMapper.selectById(RECORD_ID)).thenReturn(liveRecord());
        when(authorizationService.findById(AUTHORIZATION_ID)).thenReturn(fullAuthorization());
        AtomicReference<String> seenDuringSave = new AtomicReference<>("(没进 save)");
        doAnswer(call -> {
            seenDuringSave.set(OidcRevocationScope.currentSource());
            return null;
        }).when(authorizationService).save(any(OAuth2Authorization.class));

        service.revoke(TENANT, RECORD_ID, "处置", "admin");

        assertEquals(OidcRevokeSource.CONSOLE, seenDuringSave.get());
        // 线程池里的线程是复用的，标记漏出去会污染后续无关的 save
        assertNull(OidcRevocationScope.current(), "标记必须在结束时清掉");
    }

    @Test
    @DisplayName("台账有、授权服务器上已经没有：标成 REMOVED，不抛异常")
    void missingAuthorizationIsReportedNotThrown() {
        when(recordMapper.selectById(RECORD_ID)).thenReturn(liveRecord());
        when(authorizationService.findById(AUTHORIZATION_ID)).thenReturn(null);

        OidcTokenGovernanceService.RevokeResult result = service.revoke(TENANT, RECORD_ID, "清理", "admin");

        assertEquals(0, result.revoked());
        assertEquals(1, result.missing());
        verify(authorizationService, never()).save(any());
        assertEquals(OidcTokenStatus.REMOVED, capturedLedgerWrite().getStatus(),
                "留着一条 ACTIVE 指向不存在的授权，下次点吊销还是同样的死循环");
    }

    @Test
    @DisplayName("批量吊销：N 条授权只写一条审计")
    void bulkRevocationAuditsOnce() {
        when(recordMapper.selectList(any())).thenReturn(List.of(liveRecord(), liveRecord(), liveRecord()));
        when(authorizationService.findById(AUTHORIZATION_ID)).thenReturn(fullAuthorization());

        OidcTokenGovernanceService.RevokeResult result =
                service.revokeByUser(TENANT, USER_ID, "全员下线", "admin");

        assertEquals(3, result.requested());
        assertEquals(3, result.revoked());
        verify(authorizationService, times(3)).save(any(OAuth2Authorization.class));
        ArgumentCaptor<OidcTokenRecordService.GovernanceAudit> captor =
                ArgumentCaptor.forClass(OidcTokenRecordService.GovernanceAudit.class);
        verify(recordService, times(1)).auditGovernance(captor.capture());
        assertEquals(OidcTokenGovernanceService.EVENT_REVOKED_BULK, captor.getValue().eventType());
        assertEquals(TENANT, captor.getValue().tenantId(), "协议端点上租户不可信，必须显式给");
    }

    // ============================== 入参与越权 ==============================

    @Test
    @DisplayName("理由是必填的：它是事后追责的唯一线索")
    void reasonIsMandatory() {
        when(recordMapper.selectById(RECORD_ID)).thenReturn(liveRecord());

        BizException blank = assertThrows(BizException.class, () -> service.revoke(TENANT, RECORD_ID, "  ", "admin"));
        assertEquals(ErrorCode.BAD_REQUEST, blank.getErrorCode());
        BizException missing = assertThrows(BizException.class,
                () -> service.revokeByUser(TENANT, USER_ID, null, "admin"));
        assertEquals(ErrorCode.BAD_REQUEST, missing.getErrorCode());
        verify(authorizationService, never()).save(any());
    }

    @Test
    @DisplayName("已终结的授权不给吊销按钮：点下去什么也不会发生，那就是个假按钮")
    void terminatedAuthorizationsCannotBeRevoked() {
        OidcTokenRecordEntity record = liveRecord();
        record.setStatus(OidcTokenStatus.REVOKED);
        when(recordMapper.selectById(RECORD_ID)).thenReturn(record);

        BizException e = assertThrows(BizException.class, () -> service.revoke(TENANT, RECORD_ID, "再吊一次", "admin"));
        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, e.getErrorCode());
    }

    @Test
    @DisplayName("跨租户读不到：报「不存在」而不是「无权」，后者等于承认这条记录确实存在")
    void crossTenantAccessLooksLikeNotFound() {
        when(recordMapper.selectById(RECORD_ID)).thenReturn(liveRecord());

        BizException e = assertThrows(BizException.class, () -> service.revoke(999L, RECORD_ID, "越权", "admin"));
        assertEquals(ErrorCode.NOT_FOUND, e.getErrorCode());
        verify(authorizationService, never()).save(any());
    }

    @Test
    @DisplayName("按令牌定位命中了别的租户的记录时，一律当成没查到")
    void locateDoesNotLeakOtherTenants() {
        OidcTokenRecordEntity record = liveRecord();
        record.setTenantId(999L);
        when(recordMapper.selectByAccessTokenHash(anyString())).thenReturn(record);

        assertNull(service.locate(TENANT, "some-token-value"));
    }

    @Test
    @DisplayName("按令牌定位：空值直接拒，不去查库")
    void locateRejectsBlankInput() {
        assertEquals(ErrorCode.BAD_REQUEST,
                assertThrows(BizException.class, () -> service.locate(TENANT, " ")).getErrorCode());
        verify(recordMapper, never()).selectByAccessTokenHash(anyString());
    }

    // ============================== 明文回显 ==============================

    @Test
    @DisplayName("六种令牌逐项回显，值与指纹都对得上")
    void revealReturnsEveryTokenKind() {
        when(recordMapper.selectById(RECORD_ID)).thenReturn(liveRecord());
        when(authorizationService.findById(AUTHORIZATION_ID)).thenReturn(markedAuthorization());

        OidcTokenRevealVO vo = service.reveal(TENANT, RECORD_ID, "排查下游 401，需要比对令牌", "admin");

        assertEquals(6, vo.getTokens().size(), "与 invalidateAll 同一份清单：那边逐项作废，这边逐项回显");
        assertNull(vo.getNotice(), "拿到了明文就不该再附带一句解释");
        assertEquals(PLAIN_ACCESS, tokenOf(vo, OidcTokenRevealVO.TYPE_ACCESS_TOKEN).getValue());
        assertEquals(PLAIN_REFRESH, tokenOf(vo, OidcTokenRevealVO.TYPE_REFRESH_TOKEN).getValue());
        assertEquals(PLAIN_ID_TOKEN, tokenOf(vo, OidcTokenRevealVO.TYPE_ID_TOKEN).getValue());
        assertEquals(PLAIN_CODE, tokenOf(vo, OidcTokenRevealVO.TYPE_AUTHORIZATION_CODE).getValue());
        assertEquals(PLAIN_DEVICE, tokenOf(vo, OidcTokenRevealVO.TYPE_DEVICE_CODE).getValue());
        assertEquals(PLAIN_USER, tokenOf(vo, OidcTokenRevealVO.TYPE_USER_CODE).getValue());
        // 指纹必须与台账列表同一段算法：管理员核对「弹窗里这个是不是列表上那一行」靠的就是它
        assertEquals(OidcTokenRecordVO.fingerprint(CodecUtils.sha256Hex(PLAIN_ACCESS)),
                tokenOf(vo, OidcTokenRevealVO.TYPE_ACCESS_TOKEN).getFingerprint());
    }

    @Test
    @DisplayName("审计写进哈希链，明细里只有类型与指纹——绝不出现令牌值")
    void revealAuditsWithFingerprintsButNeverValues() {
        when(recordMapper.selectById(RECORD_ID)).thenReturn(liveRecord());
        when(authorizationService.findById(AUTHORIZATION_ID)).thenReturn(markedAuthorization());

        service.reveal(TENANT, RECORD_ID, "排查下游 401", "admin");

        OidcTokenRecordService.GovernanceAudit audit = capturedAudit();
        assertEquals(OidcTokenGovernanceService.EVENT_PLAINTEXT_REVEALED, audit.eventType());
        assertEquals(AuditResult.SUCCESS, audit.result());
        assertEquals(TENANT, audit.tenantId(), "协议端点上租户不可信，必须显式给");
        assertEquals(AUTHORIZATION_ID, audit.authorizationId());
        assertEquals("admin", audit.actorName());
        assertEquals("排查下游 401", audit.detail().get("reason"));
        assertEquals(6, audit.detail().get("revealedCount"));

        // 审计日志是明文存储且可导出的：令牌值一旦进了 detail，就等于在日志文件里又存了一份凭据，
        // 而本功能要防护的正是凭据散落
        String serialized = String.valueOf(audit.detail());
        for (String plain : List.of(PLAIN_ACCESS, PLAIN_REFRESH, PLAIN_ID_TOKEN,
                PLAIN_CODE, PLAIN_DEVICE, PLAIN_USER)) {
            assertFalse(serialized.contains(plain), "审计明细里出现了令牌明文");
        }
    }

    @Test
    @DisplayName("理由必填：不填就不去碰授权服务器，也不写审计")
    void revealRequiresReason() {
        when(recordMapper.selectById(RECORD_ID)).thenReturn(liveRecord());

        BizException blank = assertThrows(BizException.class,
                () -> service.reveal(TENANT, RECORD_ID, "  ", "admin"));
        BizException missing = assertThrows(BizException.class,
                () -> service.reveal(TENANT, RECORD_ID, null, "admin"));

        assertEquals(ErrorCode.BAD_REQUEST, blank.getErrorCode());
        assertEquals(ErrorCode.BAD_REQUEST, missing.getErrorCode());
        verify(authorizationService, never()).findById(anyString());
        verify(recordService, never()).auditGovernance(any());
    }

    @Test
    @DisplayName("总闸关掉时一律拒绝，连台账都不去读")
    void revealIsRefusedWhenDisabled() {
        properties.setTokenRevealEnabled(false);

        BizException e = assertThrows(BizException.class,
                () -> service.reveal(TENANT, RECORD_ID, "理由充分", "admin"));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, e.getErrorCode());
        verify(authorizationService, never()).findById(anyString());
        verify(recordService, never()).auditGovernance(any());
    }

    @Test
    @DisplayName("授权行已被清理：如实说明不可恢复，记 FAILURE，不抛 500")
    void revealReportsMissingAuthorizationInsteadOfThrowing() {
        when(recordMapper.selectById(RECORD_ID)).thenReturn(liveRecord());
        when(authorizationService.findById(AUTHORIZATION_ID)).thenReturn(null);

        OidcTokenRevealVO vo = service.reveal(TENANT, RECORD_ID, "取证", "admin");

        assertTrue(vo.getTokens().isEmpty());
        assertTrue(vo.getNotice().contains("不可恢复"),
                "台账留 180 天、SAS 只留 7 天，历史上大部分行本来就恢复不出明文，必须说清楚");
        OidcTokenRecordService.GovernanceAudit audit = capturedAudit();
        assertEquals(AuditResult.FAILURE, audit.result());
        assertEquals(ErrorCode.NOT_FOUND.name(), audit.errorCode());
    }

    @Test
    @DisplayName("读授权服务器抛异常：SQL 片段不进返回值，对外只给可读说明")
    void revealSwallowsReadFailure() {
        when(recordMapper.selectById(RECORD_ID)).thenReturn(liveRecord());
        when(authorizationService.findById(AUTHORIZATION_ID)).thenThrow(
                new IllegalStateException("SELECT attributes FROM oauth2_authorization WHERE id = ? 表不存在"));

        OidcTokenRevealVO vo = service.reveal(TENANT, RECORD_ID, "取证", "admin");

        assertTrue(vo.getTokens().isEmpty());
        assertFalse(vo.getNotice().contains("oauth2_authorization"), "异常消息可能带着 SQL，不能透给前端");
        OidcTokenRecordService.GovernanceAudit audit = capturedAudit();
        assertEquals(AuditResult.FAILURE, audit.result());
        assertEquals(ErrorCode.INTERNAL_ERROR.name(), audit.errorCode());
    }

    @Test
    @DisplayName("已作废、已过期的令牌仍回显，但必须打上标志")
    void revealFlagsInvalidatedAndExpiredTokens() {
        when(recordMapper.selectById(RECORD_ID)).thenReturn(liveRecord());
        when(authorizationService.findById(AUTHORIZATION_ID)).thenReturn(deadAuthorization());

        OidcTokenRevealVO vo = service.reveal(TENANT, RECORD_ID, "比对一个泄漏出来的令牌", "admin");

        OidcTokenRevealVO.RevealedToken access = tokenOf(vo, OidcTokenRevealVO.TYPE_ACCESS_TOKEN);
        assertEquals(PLAIN_ACCESS, access.getValue(),
                "SAS 的作废只置一个元数据位、值还在；取证时正需要它");
        assertTrue(access.isInvalidated());
        assertTrue(access.isExpired());
    }

    @Test
    @DisplayName("活令牌不能被误标成已过期：标志方向错误会使管理员误判持有凭据已失效")
    void revealDoesNotFlagLiveTokensAsExpired() {
        when(recordMapper.selectById(RECORD_ID)).thenReturn(liveRecord());
        when(authorizationService.findById(AUTHORIZATION_ID)).thenReturn(markedAuthorization());

        OidcTokenRevealVO.RevealedToken access =
                tokenOf(service.reveal(TENANT, RECORD_ID, "排查", "admin"), OidcTokenRevealVO.TYPE_ACCESS_TOKEN);

        assertFalse(access.isExpired());
        assertFalse(access.isInvalidated());
    }

    @Test
    @DisplayName("已终结的台账行仍允许回显：取证发生在吊销之后")
    void revealWorksOnTerminatedRecords() {
        OidcTokenRecordEntity record = liveRecord();
        record.setStatus(OidcTokenStatus.REVOKED);
        when(recordMapper.selectById(RECORD_ID)).thenReturn(record);
        when(authorizationService.findById(AUTHORIZATION_ID)).thenReturn(markedAuthorization());

        assertEquals(6, service.reveal(TENANT, RECORD_ID, "吊销后取证", "admin").getTokens().size());
    }

    @Test
    @DisplayName("跨租户回显：报「不存在」而不是「无权」，且不去读授权服务器")
    void revealDoesNotLeakOtherTenants() {
        when(recordMapper.selectById(RECORD_ID)).thenReturn(liveRecord());

        BizException e = assertThrows(BizException.class,
                () -> service.reveal(999L, RECORD_ID, "越权", "admin"));

        assertEquals(ErrorCode.NOT_FOUND, e.getErrorCode());
        verify(authorizationService, never()).findById(anyString());
    }

    @Test
    @DisplayName("回显不写台账：这是一次只读动作，改了状态就等于伪造了令牌的生命周期")
    void revealNeverWritesTheLedger() {
        when(recordMapper.selectById(RECORD_ID)).thenReturn(liveRecord());
        when(authorizationService.findById(AUTHORIZATION_ID)).thenReturn(markedAuthorization());

        service.reveal(TENANT, RECORD_ID, "排查", "admin");

        verify(recordMapper, never()).updateById(any(OidcTokenRecordEntity.class));
        verify(recordMapper, never()).insert(any(OidcTokenRecordEntity.class));
        verify(authorizationService, never()).save(any());
    }

    // ============================== 夹具 ==============================

    private static OidcTokenRecordEntity liveRecord() {
        OidcTokenRecordEntity record = new OidcTokenRecordEntity();
        record.setId(RECORD_ID);
        record.setTenantId(TENANT);
        record.setUserId(USER_ID);
        record.setAppId(APP_ID);
        record.setAppName("示例应用");
        record.setClientId(CLIENT_ID);
        record.setAuthorizationId(AUTHORIZATION_ID);
        record.setStatus(OidcTokenStatus.ACTIVE);
        record.setGrantType("authorization_code");
        return record;
    }

    private static OAuth2Authorization fullAuthorization() {
        Instant issued = Instant.parse("2026-09-17T02:00:00Z");
        Instant expires = Instant.parse("2026-09-17T03:00:00Z");
        return OAuth2Authorization.withRegisteredClient(client())
                .id(AUTHORIZATION_ID)
                .principalName("zhangsan")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .token(new OAuth2AuthorizationCode("code", issued, expires))
                .accessToken(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "at", issued, expires))
                .refreshToken(new OAuth2RefreshToken("rt", issued, expires))
                .token(new OidcIdToken("idt", issued, expires, Map.of("sub", "42")))
                .token(new OAuth2DeviceCode("dc", issued, expires))
                .token(new OAuth2UserCode("uc", issued, expires))
                .build();
    }

    private static RegisteredClient client() {
        return RegisteredClient.withId("rc-1")
                .clientId(CLIENT_ID)
                .clientName("示例应用")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://app.example.com/callback")
                .scope("openid")
                .build();
    }

    private OidcTokenRecordEntity capturedLedgerWrite() {
        ArgumentCaptor<OidcTokenRecordEntity> captor = ArgumentCaptor.forClass(OidcTokenRecordEntity.class);
        verify(recordMapper).updateById(captor.capture());
        return captor.getValue();
    }

    private OidcTokenRecordService.GovernanceAudit capturedAudit() {
        ArgumentCaptor<OidcTokenRecordService.GovernanceAudit> captor =
                ArgumentCaptor.forClass(OidcTokenRecordService.GovernanceAudit.class);
        verify(recordService).auditGovernance(captor.capture());
        return captor.getValue();
    }

    /** 有效期设在远未来：回显用例要断言「活令牌不能被标成已过期」，夹具本身就必须确实是活的。 */
    private static OAuth2Authorization markedAuthorization() {
        Instant issued = Instant.parse("2999-01-01T00:00:00Z");
        Instant expires = Instant.parse("2999-01-02T00:00:00Z");
        return OAuth2Authorization.withRegisteredClient(client())
                .id(AUTHORIZATION_ID)
                .principalName("zhangsan")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .token(new OAuth2AuthorizationCode(PLAIN_CODE, issued, expires))
                .accessToken(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER,
                        PLAIN_ACCESS, issued, expires))
                .refreshToken(new OAuth2RefreshToken(PLAIN_REFRESH, issued, expires))
                .token(new OidcIdToken(PLAIN_ID_TOKEN, issued, expires, Map.of("sub", "42")))
                .token(new OAuth2DeviceCode(PLAIN_DEVICE, issued, expires))
                .token(new OAuth2UserCode(PLAIN_USER, issued, expires))
                .build();
    }

    /**
     * 一个已作废且早已过期的访问令牌。
     *
     * <p>SAS 的作废只是往元数据里置一个位，<b>行与值都还在</b>，这正是取证时需要的：
     * 用于比对的已泄漏令牌通常已被吊销。但不标 {@code invalidated}/{@code expired}
     * 时，管理员会判定取得的是有效凭据。</p>
     */
    private static OAuth2Authorization deadAuthorization() {
        Instant issued = Instant.parse("2020-01-01T00:00:00Z");
        Instant expires = Instant.parse("2020-01-01T01:00:00Z");
        return OAuth2Authorization.withRegisteredClient(client())
                .id(AUTHORIZATION_ID)
                .principalName("zhangsan")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .token(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, PLAIN_ACCESS, issued, expires),
                        metadata -> metadata.put(OAuth2Authorization.Token.INVALIDATED_METADATA_NAME, true))
                .build();
    }

    private static OidcTokenRevealVO.RevealedToken tokenOf(OidcTokenRevealVO vo, String type) {
        return vo.getTokens().stream()
                .filter(token -> type.equals(token.getType()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("回显结果里缺少 " + type));
    }
}

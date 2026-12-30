package com.nexusiam.sync.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.dto.SyncStartRequest;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.mapper.IdSourceMapper;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * REALTIME 入站回调的受理编排：租户切换、fail-closed 的闸门顺序、并发与故障的语义
 * （纯 Mockito，无 Spring 上下文/DB/真 Redis）。
 *
 * <p>验签本身的判定在 {@link SyncCallbackVerifierTest} 里逐条固定，这里把验签器当桩，
 * 只关心「什么样的源才走到验签」「验签通过之后在哪个租户上触发什么」「拒绝与故障怎么分档」。
 * 三条最容易被写错、且出错不会报错的地方：</p>
 * <ol>
 *   <li><b>租户。</b>回调请求上的租户是 {@code TenantResolveFilter} 按域名/默认租户推断的，与源行归属无关。
 *       不 {@code runAs} 到源自己的租户，任务行与审计会落到其他租户名下；而 {@code effectiveTenantId()}
 *       在完全没有上下文时直接抛，所以这里连「请求线程恰好带着某个租户」都不能依赖。</li>
 *   <li><b>闸门顺序。</b>源不存在 / 已停用 / 不是 REALTIME 时不应读取密钥、更不应触发同步。</li>
 *   <li><b>并发。</b>「上一轮还在跑」是回调风暴里的常态，必须算受理且不重试，否则源系统的失败重试
 *       会把风暴放大。</li>
 * </ol>
 */
class SyncCallbackServiceTest {

    private static final Long SOURCE_TENANT = 7L;
    private static final Long AMBIENT_TENANT = 99L;
    private static final Long SOURCE_ID = 42L;
    private static final Long JOB_ID = 900L;
    private static final String STORED_SECRET = "v1:SM4:dek-1:AAAA";
    private static final String SECRET = "shared-webhook-secret";
    private static final String TIMESTAMP = "1767000000000";
    private static final String DELIVERY = "delivery-0001";
    private static final String SIGNATURE = "sha256=" + "a".repeat(64);
    private static final byte[] BODY = "{\"event\":\"user.updated\"}".getBytes(StandardCharsets.UTF_8);

    /** {@code getSqlSegment()} 里的绑定占位符形态：{@code id=#{ew.paramNameValuePairs.MPGENVAL1}}。 */
    private static final Pattern BINDING =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private IdSourceMapper idSourceMapper;
    private SourceConfigSecrets secrets;
    private SyncCallbackVerifier verifier;
    private SyncJobService syncJobService;
    private TenantResolver tenantResolver;
    private SyncCallbackService service;

    /** LambdaQueryWrapper 会即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, IdSourceEntity.class);
    }

    @BeforeEach
    void setUp() {
        idSourceMapper = mock(IdSourceMapper.class);
        secrets = mock(SourceConfigSecrets.class);
        verifier = mock(SyncCallbackVerifier.class);
        syncJobService = mock(SyncJobService.class);
        tenantResolver = mock(TenantResolver.class);
        // 默认给一个健康的归属租户：本类绝大多数用例关心的是租户切换与闸门顺序，
        // 租户可用性自己有专门几条用例覆盖
        givenTenant(new TenantResolver.TenantInfo(SOURCE_TENANT, "acme", "Acme", "ACTIVE", false));
        service = new SyncCallbackService(idSourceMapper, secrets, verifier, syncJobService, tenantResolver);
    }

    /** surefire 复用 JVM，ThreadLocal 不清会串到别的测试类里去。 */
    @AfterEach
    void clearTenantContext() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("验签通过：在源自己的租户上触发一次增量拉取，署名 sync-callback、触发方式 WEBHOOK")
    void acceptedCallbackTriggersIncrementalPullUnderTheSourcesTenant() {
        givenSource(source(SyncConstants.MODE_REALTIME, SyncConstants.SOURCE_ACTIVE));
        givenSecret(SECRET);
        givenVerdict(SyncCallbackVerifier.Verdict.ACCEPTED);
        Map<String, Object> seen = new HashMap<>();
        when(syncJobService.start(any(), any(), anyString(), anyString())).thenAnswer(call -> {
            // 在触发那一刻读上下文：runAs 之外读到的都是请求线程的租户，证明不了什么
            seen.put("tenantId", TenantContext.effectiveTenantId());
            seen.put("bypass", TenantContext.isTenantBypass());
            return JOB_ID;
        });

        assertThat(receive()).isEqualTo(SyncCallbackService.Outcome.ACCEPTED);

        assertThat(seen.get("tenantId")).isEqualTo(SOURCE_TENANT);
        assertThat(seen.get("bypass")).isEqualTo(true);
        ArgumentCaptor<SyncStartRequest> request = ArgumentCaptor.forClass(SyncStartRequest.class);
        verify(syncJobService).start(eq(SOURCE_TENANT), request.capture(),
                eq(SyncCallbackService.CALLBACK_OPERATOR), eq(SyncConstants.TRIGGER_WEBHOOK));
        assertThat(request.getValue().getSourceId()).isEqualTo(SOURCE_ID);
        assertThat(request.getValue().getMode()).isEqualTo(SyncConstants.MODE_INCREMENTAL);
        assertThat(request.getValue().getDirection()).isNull();
    }

    @Test
    @DisplayName("请求线程完全没有租户上下文也能受理：effectiveTenantId() 会抛，所以必须自己 runAs")
    void acceptedCallbackWorksEvenWithoutAnyAmbientContext() {
        givenSource(source(SyncConstants.MODE_REALTIME, SyncConstants.SOURCE_ACTIVE));
        givenSecret(SECRET);
        givenVerdict(SyncCallbackVerifier.Verdict.ACCEPTED);
        when(syncJobService.start(any(), any(), anyString(), anyString())).thenReturn(JOB_ID);

        assertThat(receive()).isEqualTo(SyncCallbackService.Outcome.ACCEPTED);

        assertThatThrownBy(TenantContext::effectiveTenantId).isInstanceOf(IllegalStateException.class);
    }

    @Test
    @DisplayName("请求线程上下文为其他租户（含平台管理员切换态）：拉取仍落源租户，结束后原上下文原样恢复")
    void ambientTenantIsOverriddenForThePullAndRestoredAfterwards() {
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(AMBIENT_TENANT).actingTenantId(123L).platformAdmin(true).username("admin").build());
        givenSource(source(SyncConstants.MODE_REALTIME, SyncConstants.SOURCE_ACTIVE));
        givenSecret(SECRET);
        givenVerdict(SyncCallbackVerifier.Verdict.ACCEPTED);
        Map<String, Object> seen = new HashMap<>();
        when(syncJobService.start(any(), any(), anyString(), anyString())).thenAnswer(call -> {
            seen.put("tenantId", TenantContext.effectiveTenantId());
            seen.put("username", TenantContext.username());
            return JOB_ID;
        });

        assertThat(receive()).isEqualTo(SyncCallbackService.Outcome.ACCEPTED);

        // 继承进来的 actingTenantId 若不清掉，effectiveTenantId() 仍返回 123，runAs 等于没生效
        assertThat(seen.get("tenantId")).isEqualTo(SOURCE_TENANT);
        assertThat(TenantContext.effectiveTenantId()).isEqualTo(123L);
        assertThat(TenantContext.tenantId()).isEqualTo(AMBIENT_TENANT);
        assertThat(TenantContext.username()).isEqualTo("admin");
        assertThat(TenantContext.isPlatformAdmin()).isTrue();
    }

    @Test
    @DisplayName("源不存在：拒绝，且不去解密钥、不验签、不触发同步")
    void unknownSourceIsRejectedBeforeAnythingElse() {
        when(idSourceMapper.selectOne(any())).thenReturn(null);

        assertThat(receive()).isEqualTo(SyncCallbackService.Outcome.REJECTED);

        verifyNoInteractions(secrets, verifier, syncJobService);
    }

    @Test
    @DisplayName("路径 ID 解析不出来（null）：同样拒绝，不发查询")
    void nullSourceIdIsRejectedWithoutQuerying() {
        assertThat(service.receive(null, TIMESTAMP, DELIVERY, SIGNATURE, BODY))
                .isEqualTo(SyncCallbackService.Outcome.REJECTED);

        verify(idSourceMapper, never()).selectOne(any());
        verifyNoInteractions(secrets, verifier, syncJobService);
    }

    @Test
    @DisplayName("源已停用或状态缺失：拒绝，绝不把 null 当 ACTIVE")
    void inactiveSourceIsRejected() {
        for (String status : new String[]{"DISABLED", "SUSPENDED", null, ""}) {
            setUp();
            givenSource(source(SyncConstants.MODE_REALTIME, status));

            assertThat(receive()).as("status=%s", status).isEqualTo(SyncCallbackService.Outcome.REJECTED);
            verifyNoInteractions(secrets, verifier, syncJobService);
        }
    }

    @Test
    @DisplayName("源不是 REALTIME（含 sync_mode 缺失）：拒绝——回调只对实时档有意义")
    void nonRealtimeSourceIsRejected() {
        for (String mode : new String[]{SyncConstants.MODE_FULL, SyncConstants.MODE_INCREMENTAL, null, ""}) {
            setUp();
            givenSource(source(mode, SyncConstants.SOURCE_ACTIVE));

            assertThat(receive()).as("syncMode=%s", mode).isEqualTo(SyncCallbackService.Outcome.REJECTED);
            verifyNoInteractions(secrets, verifier, syncJobService);
        }
    }

    @Test
    @DisplayName("没配密钥：交给验签器 fail-closed，服务层自己不放行")
    void missingSecretIsHandedToTheVerifierAsNull() {
        givenSource(source(SyncConstants.MODE_REALTIME, SyncConstants.SOURCE_ACTIVE));
        givenSecret(null);
        when(verifier.verify(eq(SOURCE_ID), isNull(), anyString(), anyString(), anyString(), any()))
                .thenReturn(SyncCallbackVerifier.Verdict.NO_SECRET);

        assertThat(receive()).isEqualTo(SyncCallbackService.Outcome.REJECTED);

        verify(verifier).verify(eq(SOURCE_ID), isNull(), eq(TIMESTAMP), eq(DELIVERY), eq(SIGNATURE), eq(BODY));
        verify(syncJobService, never()).start(any(), any(), anyString(), anyString());
    }

    @Test
    @DisplayName("密钥解不开（列被截断/keyId 已不存在）：按没有密钥处理，不把异常抛给匿名调用方")
    void undecryptableSecretIsTreatedAsNoSecret() {
        givenSource(source(SyncConstants.MODE_REALTIME, SyncConstants.SOURCE_ACTIVE));
        when(secrets.decryptWebhookSecret(STORED_SECRET)).thenThrow(BizException.of(ErrorCode.CRYPTO_ERROR));
        when(verifier.verify(eq(SOURCE_ID), isNull(), anyString(), anyString(), anyString(), any()))
                .thenReturn(SyncCallbackVerifier.Verdict.NO_SECRET);

        assertThat(receive()).isEqualTo(SyncCallbackService.Outcome.REJECTED);

        verify(syncJobService, never()).start(any(), any(), anyString(), anyString());
    }

    @Test
    @DisplayName("验签器的每一种非 ACCEPTED 结论都映射成同一个拒绝，且不触发同步")
    void everyNonAcceptedVerdictBecomesTheSameRejection() {
        for (SyncCallbackVerifier.Verdict verdict : SyncCallbackVerifier.Verdict.values()) {
            if (verdict == SyncCallbackVerifier.Verdict.ACCEPTED) {
                continue;
            }
            setUp();
            givenSource(source(SyncConstants.MODE_REALTIME, SyncConstants.SOURCE_ACTIVE));
            givenSecret(SECRET);
            givenVerdict(verdict);

            assertThat(receive()).as("verdict=%s", verdict).isEqualTo(SyncCallbackService.Outcome.REJECTED);
            verify(syncJobService, never()).start(any(), any(), anyString(), anyString());
        }
    }

    @Test
    @DisplayName("该源已有同步在跑（CONFLICT）：算受理，只提交一次，不重试也不排队")
    void concurrentRunIsAcceptedWithoutRetry() {
        givenSource(source(SyncConstants.MODE_REALTIME, SyncConstants.SOURCE_ACTIVE));
        givenSecret(SECRET);
        givenVerdict(SyncCallbackVerifier.Verdict.ACCEPTED);
        when(syncJobService.start(any(), any(), anyString(), anyString()))
                .thenThrow(BizException.of(ErrorCode.CONFLICT));

        assertThat(receive()).isEqualTo(SyncCallbackService.Outcome.ACCEPTED);

        verify(syncJobService, times(1)).start(any(), any(), anyString(), anyString());
    }

    @Test
    @DisplayName("验签通过但拉取被服务层拒（连接器不支持等）：FAILED，不能报告已同步")
    void otherBizExceptionBecomesFailed() {
        givenSource(source(SyncConstants.MODE_REALTIME, SyncConstants.SOURCE_ACTIVE));
        givenSecret(SECRET);
        givenVerdict(SyncCallbackVerifier.Verdict.ACCEPTED);
        when(syncJobService.start(any(), any(), anyString(), anyString()))
                .thenThrow(BizException.of(ErrorCode.OPERATION_NOT_ALLOWED));

        assertThat(receive()).isEqualTo(SyncCallbackService.Outcome.FAILED);
    }

    @Test
    @DisplayName("触发过程中的意外异常：FAILED 而不是把异常抛到匿名端点外面")
    void unexpectedRuntimeExceptionBecomesFailed() {
        givenSource(source(SyncConstants.MODE_REALTIME, SyncConstants.SOURCE_ACTIVE));
        givenSecret(SECRET);
        givenVerdict(SyncCallbackVerifier.Verdict.ACCEPTED);
        when(syncJobService.start(any(), any(), anyString(), anyString()))
                .thenThrow(new IllegalStateException("connector blew up"));

        assertThat(receive()).isEqualTo(SyncCallbackService.Outcome.FAILED);
    }

    @Test
    @DisplayName("查源谓词：只按 id 跨租户查、稳定取最新一行，不带 tenant_id 条件")
    void sourceLookupIsCrossTenantAndStable() {
        givenSource(source(SyncConstants.MODE_REALTIME, SyncConstants.SOURCE_ACTIVE));
        givenSecret(SECRET);
        givenVerdict(SyncCallbackVerifier.Verdict.ACCEPTED);
        when(syncJobService.start(any(), any(), anyString(), anyString())).thenReturn(JOB_ID);

        receive();

        LambdaQueryWrapper<IdSourceEntity> wrapper = capturedLookup();
        String sql = wrapper.getSqlSegment().replaceAll("\\s+", " ").trim();
        assertThat(assignments(wrapper)).containsEntry("id", SOURCE_ID);
        assertThat(sql).doesNotContain("tenant_id");
        assertThat(sql).contains("ORDER BY id DESC");
        assertThat(sql).endsWith("LIMIT 1");
        // 上下文为其他租户不影响查询口径：调用方的身份由它持有的密钥证明，不由请求头里的租户证明
        assertThat(TenantContext.get()).isNull();
    }

    // ============================== 桩与断言辅助 ==============================

    @Test
    @DisplayName("归属租户已停用：拒绝，且不去解密钥、不验签、不触发同步")
    void suspendedOwningTenantIsRejected() {
        givenSource(source(SyncConstants.MODE_REALTIME, SyncConstants.SOURCE_ACTIVE));
        givenTenant(new TenantResolver.TenantInfo(SOURCE_TENANT, "acme", "Acme", "SUSPENDED", false));

        assertThat(receive()).isEqualTo(SyncCallbackService.Outcome.REJECTED);

        verifyNoInteractions(secrets, verifier, syncJobService);
    }

    @Test
    @DisplayName("归属租户已到期：拒绝。到期会被任务自动置成已挂起，两个条件都要各自挡住")
    void expiredOwningTenantIsRejected() {
        givenSource(source(SyncConstants.MODE_REALTIME, SyncConstants.SOURCE_ACTIVE));
        givenTenant(new TenantResolver.TenantInfo(SOURCE_TENANT, "acme", "Acme", "ACTIVE", false,
                LocalDateTime.now().minusMinutes(1)));

        assertThat(receive()).isEqualTo(SyncCallbackService.Outcome.REJECTED);

        verifyNoInteractions(secrets, verifier, syncJobService);
    }

    @Test
    @DisplayName("租户行查不到（软删 / 脏 id）：fail-closed 拒绝，匿名入口上不给缺省放行")
    void missingOwningTenantIsRejected() {
        givenSource(source(SyncConstants.MODE_REALTIME, SyncConstants.SOURCE_ACTIVE));
        givenTenant(null);

        assertThat(receive()).isEqualTo(SyncCallbackService.Outcome.REJECTED);

        verifyNoInteractions(secrets, verifier, syncJobService);
    }

    @Test
    @DisplayName("判的是源的归属租户，不是请求线程上那个默认租户")
    void availabilityIsJudgedOnTheOwningTenantNotTheAmbientOne() {
        // 过滤器在机器凭据链上弃权，请求线程上留的是默认租户；这里必须按源行反查
        TenantContext.set(TenantContext.Ctx.builder().tenantId(AMBIENT_TENANT).build());
        givenSource(source(SyncConstants.MODE_REALTIME, SyncConstants.SOURCE_ACTIVE));
        givenSecret(SECRET);
        givenVerdict(SyncCallbackVerifier.Verdict.ACCEPTED);
        when(syncJobService.start(any(), any(), anyString(), anyString())).thenReturn(JOB_ID);

        assertThat(receive()).isEqualTo(SyncCallbackService.Outcome.ACCEPTED);

        verify(tenantResolver).resolveById(SOURCE_TENANT);
        verify(tenantResolver, never()).resolveById(AMBIENT_TENANT);
    }

    private SyncCallbackService.Outcome receive() {
        return service.receive(SOURCE_ID, TIMESTAMP, DELIVERY, SIGNATURE, BODY);
    }

    private static IdSourceEntity source(String syncMode, String status) {
        IdSourceEntity source = new IdSourceEntity();
        source.setId(SOURCE_ID);
        source.setTenantId(SOURCE_TENANT);
        source.setSyncMode(syncMode);
        source.setStatus(status);
        source.setWebhookSecret(STORED_SECRET);
        return source;
    }

    private void givenSource(IdSourceEntity source) {
        when(idSourceMapper.selectOne(any())).thenReturn(source);
    }

    private void givenSecret(String plaintext) {
        when(secrets.decryptWebhookSecret(STORED_SECRET)).thenReturn(plaintext);
    }

    private void givenTenant(TenantResolver.TenantInfo tenant) {
        when(tenantResolver.resolveById(SOURCE_TENANT)).thenReturn(Optional.ofNullable(tenant));
    }

    private void givenVerdict(SyncCallbackVerifier.Verdict verdict) {
        when(verifier.verify(eq(SOURCE_ID), eq(SECRET), eq(TIMESTAMP), eq(DELIVERY), eq(SIGNATURE), eq(BODY)))
                .thenReturn(verdict);
    }

    @SuppressWarnings("unchecked")
    private LambdaQueryWrapper<IdSourceEntity> capturedLookup() {
        ArgumentCaptor<Wrapper<IdSourceEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(idSourceMapper).selectOne(captor.capture());
        return (LambdaQueryWrapper<IdSourceEntity>) captor.getValue();
    }

    /** 把 {@code getSqlSegment()} 里的占位符还原成「列 → 绑定值」，断言的是谓词而不是 SQL 排版。 */
    private static Map<String, Object> assignments(LambdaQueryWrapper<IdSourceEntity> wrapper) {
        Map<String, Object> values = new HashMap<>();
        Matcher matcher = BINDING.matcher(wrapper.getSqlSegment());
        while (matcher.find()) {
            values.put(matcher.group(1), wrapper.getParamNameValuePairs().get(matcher.group(2)));
        }
        return values;
    }
}

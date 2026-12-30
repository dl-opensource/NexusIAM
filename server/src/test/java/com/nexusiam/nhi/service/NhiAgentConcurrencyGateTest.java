package com.nexusiam.nhi.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.nhi.entity.NhiAgentEntity;
import com.nexusiam.nhi.entity.NhiServiceAccountEntity;
import com.nexusiam.nhi.mapper.NhiAgentLifecycleEventMapper;
import com.nexusiam.nhi.mapper.NhiAgentMapper;
import com.nexusiam.nhi.mapper.NhiApiKeyMapper;
import com.nexusiam.nhi.mapper.NhiDelegationMapper;
import com.nexusiam.nhi.mapper.NhiServiceAccountMapper;
import com.nexusiam.nhi.support.NhiConcurrencyLimiter;
import com.nexusiam.nhi.support.NhiConstants;
import com.nexusiam.nhi.support.NhiJwtVerifier;
import com.nexusiam.nhi.support.NhiRateLimiter;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * {@code nxi_agent.max_concurrency} 在真实认证路径上生效（纯 Mockito，无 Spring 上下文/DB/Redis）。
 *
 * <p><b>这个字段之前是死的</b>：控制台能填、库里能存、详情与审计能显示，但没有任何运行时逻辑读它 ——
 * 管理员把「最大并发」调成 1，Agent 仍可以并行打进来。这里走的是过滤器实际使用的那条路
 * （{@code authenticateByJwtAssertion} → {@code requireUsable}），而不是只测限流器自己。</p>
 *
 * <p>两个限流器都用真实实例：要证明的正是「占位—归还」的计数本身，mock 掉就什么都证明不了。</p>
 */
class NhiAgentConcurrencyGateTest {

    private static final Long TENANT = 7L;
    private static final Long OTHER_TENANT = 8L;
    private static final Long AGENT_PK = 21L;
    private static final Long OTHER_AGENT_PK = 22L;
    private static final String AGENT_REF = "agent-a";
    private static final String OTHER_AGENT_REF = "agent-b";
    private static final String IP = "10.0.0.8";
    private static final String ASSERTION = "header.payload.signature";
    private static final String OTHER_ASSERTION = "header.other-payload.signature";

    private NhiAgentMapper agentMapper;
    private NhiServiceAccountMapper serviceAccountMapper;
    private NhiServiceAccountService serviceAccountService;
    private NhiJwtVerifier jwtVerifier;
    private AuditService auditService;
    private NhiAgentService service;
    private NhiAgentEntity agent;

    /** LambdaQueryWrapper 会即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, NhiAgentEntity.class);
        TableInfoHelper.initTableInfo(assistant, NhiServiceAccountEntity.class);
    }

    @BeforeEach
    void setUp() {
        agentMapper = mock(NhiAgentMapper.class);
        serviceAccountMapper = mock(NhiServiceAccountMapper.class);
        serviceAccountService = mock(NhiServiceAccountService.class);
        jwtVerifier = mock(NhiJwtVerifier.class);
        auditService = mock(AuditService.class);
        service = new NhiAgentService(agentMapper,
                mock(NhiAgentLifecycleEventMapper.class), mock(NhiApiKeyMapper.class),
                mock(NhiDelegationMapper.class), serviceAccountMapper, mock(SubjectRoleService.class),
                auditService, mock(NhiPrincipalAssembler.class), new NhiRateLimiter(),
                new NhiConcurrencyLimiter(), jwtVerifier, mock(NhiApiKeyService.class),
                serviceAccountService, mock(IdentityEventPublisher.class));
        agent = activeAgent(AGENT_PK, TENANT, AGENT_REF, 2);
        stubAssertion(agent, ASSERTION);
        when(jwtVerifier.verifySignature(any(), any())).thenReturn(true);
        when(jwtVerifier.isTimeValid(any(), anyLong())).thenReturn(true);
    }

    @Test
    @DisplayName("在途调用占满最大并发后，新的认证被拒并留下与限流同一口径的审计")
    void concurrencyLimitRejectsAuthentication() {
        assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isPresent();
        assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isPresent();

        assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isEmpty();

        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        AuditEvent event = captor.getValue();
        assertThat(event.getEventType()).isEqualTo(NhiConstants.AUDIT_AGENT_AUTH_FAILED);
        assertThat(event.getResult()).isEqualTo(AuditResult.FAILURE);
        assertThat(event.getErrorCode()).isEqualTo(String.valueOf(ErrorCode.AGENT_SUSPENDED.getCode()));
        assertThat(event.getErrorMessage()).contains("最大并发 2");
        assertThat(event.getTenantId()).isEqualTo(TENANT);
    }

    @Test
    @DisplayName("调用结束归还并发位后，下一次认证重新放行")
    void finishedCallReleasesConcurrencySlot() {
        service.authenticateByJwtAssertion(ASSERTION, IP);
        service.authenticateByJwtAssertion(ASSERTION, IP);
        assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isEmpty();

        service.releaseConcurrency(TENANT, AGENT_PK);

        assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isPresent();
    }

    @Test
    @DisplayName("最大并发为 0 表示不限：连续认证全部放行")
    void zeroConcurrencyMeansUnlimited() {
        agent.setMaxConcurrency(0);

        for (int i = 0; i < 5; i++) {
            assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isPresent();
        }
        verify(auditService, never()).record(any());
    }

    @Test
    @DisplayName("最大并发缺省（null）同样按不限处理，不能让历史行认证不上")
    void nullConcurrencyMeansUnlimited() {
        agent.setMaxConcurrency(null);

        for (int i = 0; i < 5; i++) {
            assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isPresent();
        }
    }

    @Test
    @DisplayName("一个 Agent 占满并发位不影响另一个 Agent")
    void otherAgentCountersDoNotInterfere() {
        agent.setMaxConcurrency(1);
        NhiAgentEntity other = activeAgent(OTHER_AGENT_PK, TENANT, OTHER_AGENT_REF, 1);
        stubAssertion(other, OTHER_ASSERTION);

        assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isPresent();
        assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isEmpty();

        assertThat(service.authenticateByJwtAssertion(OTHER_ASSERTION, IP)).isPresent();
        // 归还也只归还自己那一份
        service.releaseConcurrency(TENANT, OTHER_AGENT_PK);
        assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isEmpty();
        assertThat(service.authenticateByJwtAssertion(OTHER_ASSERTION, IP)).isPresent();
    }

    @Test
    @DisplayName("并发计数按租户隔离：同主键同 agent_id 的两个租户各算各的")
    void countersAreIsolatedPerTenant() {
        agent.setMaxConcurrency(1);
        NhiAgentEntity otherTenant = activeAgent(AGENT_PK, OTHER_TENANT, AGENT_REF, 1);
        otherTenant.setServiceAccountId(12L);

        assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isPresent();
        assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isEmpty();

        // 跨租户检索会同时取出两行，这里换掉候选集，模拟命中的是另一个租户的那一行
        stubAssertion(otherTenant, ASSERTION);
        assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isPresent();

        service.releaseConcurrency(OTHER_TENANT, AGENT_PK);
        assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isPresent();
        stubAssertion(agent, ASSERTION);
        assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isEmpty();
    }

    @Test
    @DisplayName("每分钟调用上限仍然生效：新增并发闸门没有取代相邻的那道闸门")
    void rateLimitPerMinuteStillEnforced() {
        agent.setMaxConcurrency(0);
        agent.setRateLimitPerMinute(1);

        assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isPresent();
        assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isEmpty();

        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        assertThat(captor.getValue().getErrorMessage()).contains("每分钟调用上限 1");
    }

    /**
     * Token 预算是登记值，不是闸门。
     *
     * <p>平台没有接入 LLM 网关，调用上报里只有参数/返回值长度与耗时，没有任何一处能取得模型 Token 用量。
     * 本用例断言「不编造用量、不声明未实现的拦截」：预算值再小也不拒绝认证，
     * 界面上如实标注为登记值。实施拦截的前提是先有可信的 Token 来源。</p>
     */
    @Test
    @DisplayName("每日 Token 预算只登记不拦截：平台取不到 Token 用量，不得据此拒绝调用")
    void dailyTokenBudgetIsRegistrationOnly() {
        agent.setMaxConcurrency(0);
        agent.setDailyTokenBudget(1L);

        for (int i = 0; i < 5; i++) {
            assertThat(service.authenticateByJwtAssertion(ASSERTION, IP)).isPresent();
        }
        verify(auditService, never()).record(any());
    }

    // ============================== 夹具 ==============================

    private NhiAgentEntity activeAgent(Long pk, Long tenantId, String ref, Integer maxConcurrency) {
        NhiAgentEntity entity = new NhiAgentEntity();
        entity.setId(pk);
        entity.setTenantId(tenantId);
        entity.setAgentId(ref);
        entity.setName("Agent " + ref);
        entity.setCredentialType(NhiConstants.CRED_CLIENT_SECRET);
        entity.setServiceAccountId(11L);
        entity.setLifecycleStage(NhiConstants.STAGE_ACTIVE);
        entity.setStatus(NhiConstants.STATUS_ACTIVE);
        entity.setMaxConcurrency(maxConcurrency);
        entity.setRateLimitPerMinute(0);
        entity.setDailyTokenBudget(0L);
        return entity;
    }

    /** 让某个 Agent 走通真实断言认证：候选行、HMAC 密钥材料、断言解析全部就位。 */
    private void stubAssertion(NhiAgentEntity target, String assertion) {
        when(agentMapper.selectByAgentIdAnyTenant(target.getAgentId())).thenReturn(List.of(target));
        NhiServiceAccountEntity account = new NhiServiceAccountEntity();
        account.setId(target.getServiceAccountId());
        account.setTenantId(target.getTenantId());
        account.setKeyPairType(NhiConstants.KEY_PAIR_SYMMETRIC);
        when(serviceAccountMapper.selectById(target.getServiceAccountId())).thenReturn(account);
        when(serviceAccountService.decryptSecret(account)).thenReturn("shared-secret");
        when(jwtVerifier.parse(assertion)).thenReturn(Optional.of(new NhiJwtVerifier.ParsedJwt(
                Map.of("alg", "HS256"), Map.of("sub", target.getAgentId()),
                "header.payload", new byte[]{1, 2, 3}, "HS256", null)));
    }
}
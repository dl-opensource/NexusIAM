package com.nexusiam.nhi.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.identity.principal.UserPrincipal;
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

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 并发位的归还挂在过滤器 {@code finally} 回调的那条路上（纯 Mockito，无 Spring 上下文/DB/Redis）。
 *
 * <p>占位在 {@code NhiAgentService.requireUsable} 里完成，归还由
 * {@code MachineCredentialFilter} 在 finally 里回调 {@code recordUsage} 触发，
 * 因此调用成功、下游 5xx、主体装配失败都必须归还在途位。少归还一次，
 * {@code max_concurrency=1} 的 Agent 即被自己的闸门永久阻塞，而库里那一行显示为正常。</p>
 */
class NhiMachineCredentialValidatorConcurrencyTest {

    private static final Long TENANT = 7L;
    private static final Long AGENT_PK = 21L;
    private static final String AGENT_REF = "agent-a";
    private static final String ASSERTION = "header.payload.signature";
    private static final String PATH = "/api/v1/orgs";

    private NhiAgentMapper agentMapper;
    private NhiServiceAccountMapper serviceAccountMapper;
    private NhiServiceAccountService serviceAccountService;
    private NhiPrincipalAssembler principalAssembler;
    private NhiUsageRecorder usageRecorder;
    private NhiJwtVerifier jwtVerifier;
    private NhiMachineCredentialValidator validator;
    private NhiAgentEntity agent;
    private UserPrincipal principal;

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
        principalAssembler = mock(NhiPrincipalAssembler.class);
        usageRecorder = mock(NhiUsageRecorder.class);
        jwtVerifier = mock(NhiJwtVerifier.class);
        NhiAgentService agentService = new NhiAgentService(agentMapper,
                mock(NhiAgentLifecycleEventMapper.class), mock(NhiApiKeyMapper.class),
                mock(NhiDelegationMapper.class), serviceAccountMapper, mock(SubjectRoleService.class),
                mock(AuditService.class), principalAssembler, new NhiRateLimiter(),
                new NhiConcurrencyLimiter(), jwtVerifier, mock(NhiApiKeyService.class),
                serviceAccountService, mock(IdentityEventPublisher.class));
        validator = new NhiMachineCredentialValidator(mock(NhiApiKeyService.class), agentService,
                principalAssembler, usageRecorder, jwtVerifier);

        agent = new NhiAgentEntity();
        agent.setId(AGENT_PK);
        agent.setTenantId(TENANT);
        agent.setAgentId(AGENT_REF);
        agent.setName("Agent A");
        agent.setCredentialType(NhiConstants.CRED_CLIENT_SECRET);
        agent.setServiceAccountId(11L);
        agent.setLifecycleStage(NhiConstants.STAGE_ACTIVE);
        agent.setStatus(NhiConstants.STATUS_ACTIVE);
        agent.setMaxConcurrency(1);
        agent.setRateLimitPerMinute(0);
        when(agentMapper.selectByAgentIdAnyTenant(AGENT_REF)).thenReturn(List.of(agent));

        NhiServiceAccountEntity account = new NhiServiceAccountEntity();
        account.setId(11L);
        account.setTenantId(TENANT);
        account.setKeyPairType(NhiConstants.KEY_PAIR_SYMMETRIC);
        when(serviceAccountMapper.selectById(11L)).thenReturn(account);
        when(serviceAccountService.decryptSecret(account)).thenReturn("shared-secret");
        when(jwtVerifier.parse(ASSERTION)).thenReturn(Optional.of(new NhiJwtVerifier.ParsedJwt(
                Map.of("alg", "HS256"), Map.of("sub", AGENT_REF),
                "header.payload", new byte[]{1, 2, 3}, "HS256", null)));
        when(jwtVerifier.verifySignature(any(), any())).thenReturn(true);
        when(jwtVerifier.isTimeValid(any(), anyLong())).thenReturn(true);

        principal = agentPrincipal(NhiConstants.CREDENTIAL_KIND_JWT_BEARER, NhiConstants.STATUS_ACTIVE);
        when(principalAssembler.ofAgent(any(NhiAgentEntity.class), anyString())).thenReturn(principal);
    }

    @Test
    @DisplayName("调用正常结束：recordUsage 归还并发位，下一次认证放行")
    void finishedCallReleasesSlot() {
        assertThat(validator.authenticateByBearerToken(ASSERTION)).isPresent();
        assertThat(validator.authenticateByBearerToken(ASSERTION)).isEmpty();

        validator.recordUsage(principal, PATH, "GET", 200, 12L);

        assertThat(validator.authenticateByBearerToken(ASSERTION)).isPresent();
    }

    @Test
    @DisplayName("调用失败（下游 5xx / 被拒 4xx）同样归还：过滤器是在 finally 里回调的")
    void failedCallReleasesSlot() {
        assertThat(validator.authenticateByBearerToken(ASSERTION)).isPresent();
        assertThat(validator.authenticateByBearerToken(ASSERTION)).isEmpty();

        validator.recordUsage(principal, PATH, "GET", 500, 30L);

        assertThat(validator.authenticateByBearerToken(ASSERTION)).isPresent();
        validator.recordUsage(principal, PATH, "GET", 403, 5L);
        assertThat(validator.authenticateByBearerToken(ASSERTION)).isPresent();
    }

    @Test
    @DisplayName("归还并发位不影响原有用量回写：参数与请求快照仍交给记录器")
    void usageRecordingIsUntouched() {
        validator.authenticateByBearerToken(ASSERTION);

        validator.recordUsage(principal, PATH, "GET", 200, 12L);

        verify(usageRecorder).recordUsage(eq(principal), eq(PATH), eq("GET"), eq(200), eq(12L),
                any(NhiUsageRecorder.RequestInfo.class));
    }

    @Test
    @DisplayName("属主是 Agent 的 API Key 从未占位，代它归还会释放断言调用正在占用的那一位")
    void apiKeyAgentPrincipalDoesNotRelease() {
        assertThat(validator.authenticateByBearerToken(ASSERTION)).isPresent();
        UserPrincipal apiKeyPrincipal = agentPrincipal(NhiConstants.CREDENTIAL_KIND_API_KEY,
                NhiConstants.STATUS_ACTIVE);

        validator.recordUsage(apiKeyPrincipal, PATH, "GET", 200, 12L);

        assertThat(validator.authenticateByBearerToken(ASSERTION)).isEmpty();
    }

    @Test
    @DisplayName("服务账号与空主体没有并发位：recordUsage 不报错也不误还")
    void nonAgentPrincipalIsIgnored() {
        assertThat(validator.authenticateByBearerToken(ASSERTION)).isPresent();
        UserPrincipal serviceAccount = UserPrincipal.builder()
                .id(11L)
                .tenantId(TENANT)
                .principalType(UserPrincipal.TYPE_SERVICE_ACCOUNT)
                .status(NhiConstants.STATUS_ACTIVE)
                .attributes(new LinkedHashMap<>())
                .build();

        validator.recordUsage(serviceAccount, PATH, "GET", 200, 12L);
        validator.recordUsage(null, PATH, "GET", 401, 1L);

        assertThat(validator.authenticateByBearerToken(ASSERTION)).isEmpty();
    }

    @Test
    @DisplayName("主体装配抛异常时就地归还：过滤器拿不到主体就不会进 finally，没人来还这一位")
    void assemblyFailureReleasesSlot() {
        when(principalAssembler.ofAgent(any(NhiAgentEntity.class), anyString()))
                .thenThrow(new IllegalStateException("db down"));

        assertThatThrownBy(() -> validator.authenticateByBearerToken(ASSERTION))
                .isInstanceOf(IllegalStateException.class);

        when(principalAssembler.ofAgent(any(NhiAgentEntity.class), anyString())).thenReturn(principal);
        assertThat(validator.authenticateByBearerToken(ASSERTION)).isPresent();
    }

    @Test
    @DisplayName("凭证有效但主体不可用时同样归还：认证占了位，调用却没发生")
    void unusablePrincipalReleasesSlot() {
        UserPrincipal disabled = agentPrincipal(NhiConstants.CREDENTIAL_KIND_JWT_BEARER,
                NhiConstants.STATUS_DISABLED);
        when(principalAssembler.ofAgent(any(NhiAgentEntity.class), anyString())).thenReturn(disabled);

        assertThat(validator.authenticateByBearerToken(ASSERTION)).isEmpty();

        when(principalAssembler.ofAgent(any(NhiAgentEntity.class), anyString())).thenReturn(principal);
        assertThat(validator.authenticateByBearerToken(ASSERTION)).isPresent();
    }

    // ============================== 夹具 ==============================

    /** 装配器产出的 Agent 主体形态：并发位靠 attributes 里的凭证形态与主键找回自己的计数桶。 */
    private UserPrincipal agentPrincipal(String credentialKind, String status) {
        Map<String, Object> attributes = new LinkedHashMap<>();
        attributes.put(NhiConstants.ATTR_CREDENTIAL_KIND, credentialKind);
        attributes.put(NhiConstants.ATTR_AGENT_PK, AGENT_PK);
        attributes.put(NhiConstants.ATTR_AGENT_REF, AGENT_REF);
        return UserPrincipal.builder()
                .id(AGENT_PK)
                .tenantId(TENANT)
                .username(AGENT_REF)
                .principalType(UserPrincipal.TYPE_AGENT)
                .status(status)
                .attributes(attributes)
                .build();
    }
}
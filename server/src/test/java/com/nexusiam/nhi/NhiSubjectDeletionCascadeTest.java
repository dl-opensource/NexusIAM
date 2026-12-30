package com.nexusiam.nhi;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.nhi.entity.NhiAgentEntity;
import com.nexusiam.nhi.entity.NhiApiKeyEntity;
import com.nexusiam.nhi.entity.NhiDelegationEntity;
import com.nexusiam.nhi.entity.NhiServiceAccountEntity;
import com.nexusiam.nhi.mapper.NhiAgentLifecycleEventMapper;
import com.nexusiam.nhi.mapper.NhiAgentMapper;
import com.nexusiam.nhi.mapper.NhiApiKeyMapper;
import com.nexusiam.nhi.mapper.NhiDelegationMapper;
import com.nexusiam.nhi.mapper.NhiServiceAccountMapper;
import com.nexusiam.nhi.service.NhiAgentService;
import com.nexusiam.nhi.service.NhiApiKeyService;
import com.nexusiam.nhi.service.NhiPrincipalAssembler;
import com.nexusiam.nhi.service.NhiServiceAccountService;
import com.nexusiam.nhi.support.NhiConcurrencyLimiter;
import com.nexusiam.nhi.support.NhiJwtVerifier;
import com.nexusiam.nhi.support.NhiRateLimiter;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 非人类身份（NHI）注销时对授权数据的级联处理单元测试（纯 Mockito，无 Spring 上下文/DB/Redis）。
 *
 * <p>服务账号与 Agent 同样是 {@code nxi_subject_role} 的授权主体，注销后残留的绑定
 * 会一直占着角色的成员数上限，后来谁都加不进去，报的却是「角色成员数已达上限」。</p>
 */
class NhiSubjectDeletionCascadeTest {

    private static final Long TENANT = 7L;

    /** LambdaQueryWrapper 会即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, NhiApiKeyEntity.class);
        TableInfoHelper.initTableInfo(assistant, NhiDelegationEntity.class);
    }

    @Test
    @DisplayName("服务账号注销：回收该账号上的角色绑定")
    void serviceAccountDeleteRevokesBindings() {
        NhiServiceAccountMapper accountMapper = mock(NhiServiceAccountMapper.class);
        NhiApiKeyMapper apiKeyMapper = mock(NhiApiKeyMapper.class);
        NhiAgentMapper agentMapper = mock(NhiAgentMapper.class);
        SubjectRoleService subjectRoleService = mock(SubjectRoleService.class);

        NhiServiceAccountService service = new NhiServiceAccountService(accountMapper, apiKeyMapper, agentMapper,
                mock(DataCryptoService.class), subjectRoleService, mock(AuditService.class),
                mock(NhiPrincipalAssembler.class), mock(IdentityEventPublisher.class));

        NhiServiceAccountEntity account = new NhiServiceAccountEntity();
        account.setId(11L);
        account.setTenantId(TENANT);
        account.setClientId("svc-a");
        when(accountMapper.selectById(11L)).thenReturn(account);
        when(apiKeyMapper.selectCount(any())).thenReturn(0L);
        when(agentMapper.selectCount(any())).thenReturn(0L);

        service.delete(TENANT, 11L, false, "admin");

        verify(subjectRoleService).revokeAll(eq(TENANT), eq("SERVICE_ACCOUNT"), eq(11L), any(), eq("admin"));
    }

    @Test
    @DisplayName("Agent 注销：回收该 Agent 上的角色绑定")
    void agentDeleteRevokesBindings() {
        NhiAgentMapper agentMapper = mock(NhiAgentMapper.class);
        NhiApiKeyMapper apiKeyMapper = mock(NhiApiKeyMapper.class);
        NhiDelegationMapper delegationMapper = mock(NhiDelegationMapper.class);
        SubjectRoleService subjectRoleService = mock(SubjectRoleService.class);

        NhiAgentService service = new NhiAgentService(agentMapper,
                mock(NhiAgentLifecycleEventMapper.class), apiKeyMapper, delegationMapper,
                mock(NhiServiceAccountMapper.class), subjectRoleService, mock(AuditService.class),
                mock(NhiPrincipalAssembler.class), mock(NhiRateLimiter.class),
                mock(NhiConcurrencyLimiter.class), mock(NhiJwtVerifier.class),
                mock(NhiApiKeyService.class), mock(NhiServiceAccountService.class),
                mock(IdentityEventPublisher.class));

        NhiAgentEntity agent = new NhiAgentEntity();
        agent.setId(21L);
        agent.setTenantId(TENANT);
        agent.setAgentId("agent-a");
        when(agentMapper.selectById(21L)).thenReturn(agent);
        when(apiKeyMapper.selectCount(any())).thenReturn(0L);
        when(delegationMapper.selectCount(any())).thenReturn(0L);

        service.delete(TENANT, 21L, false, "admin");

        verify(subjectRoleService).revokeAll(eq(TENANT), eq("AGENT"), eq(21L), any(), eq("admin"));
    }
}

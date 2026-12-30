package com.nexusiam.nhi;

import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.common.event.IdentityEventPublisher;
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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Method;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

/**
 * 新建 Agent 时的默认信任等级跟着配置走。
 *
 * <p><b>这个配置项之前是死的</b>：yml 里写着 {@code nexusiam.agent.default-trust-level}，
 * 代码却把默认值硬编码成 {@code STANDARD}。运维把 yml 调成 {@code SANDBOX}，
 * 新建的 Agent 仍全是 STANDARD——直到某次越权调用发生，而日志里看不出任何配置没生效的痕迹。</p>
 */
class NhiAgentTrustLevelDefaultTest {

    @Test
    @DisplayName("未指定信任等级时取配置值，而不是硬编码的 STANDARD")
    void defaultTrustLevelFollowsConfiguration() throws Exception {
        NhiAgentService service = newService();
        setDefaultTrustLevel(service, "SANDBOX");

        assertThat(normalizeTrustLevel(service, null)).isEqualTo("SANDBOX");
        // 显式传值仍然优先，配置不该压过调用方
        assertThat(normalizeTrustLevel(service, "trusted")).isEqualTo("TRUSTED");
    }

    @Test
    @DisplayName("配置值非法时启动期就停：不能等到有人建 Agent 才发现")
    void invalidDefaultTrustLevelFailsFast() {
        NhiAgentService service = newService();
        setDefaultTrustLevel(service, "SUPER_ADMIN");

        assertThatThrownBy(() -> validateDefaultTrustLevel(service))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("default-trust-level");
    }

    // ============================== 夹具 ==============================

    private NhiAgentService newService() {
        return new NhiAgentService(
                mock(NhiAgentMapper.class),
                mock(NhiAgentLifecycleEventMapper.class),
                mock(NhiApiKeyMapper.class),
                mock(NhiDelegationMapper.class),
                mock(NhiServiceAccountMapper.class),
                mock(SubjectRoleService.class),
                mock(AuditService.class),
                mock(NhiPrincipalAssembler.class),
                mock(NhiRateLimiter.class),
                mock(NhiConcurrencyLimiter.class),
                mock(NhiJwtVerifier.class),
                mock(NhiApiKeyService.class),
                mock(NhiServiceAccountService.class),
                mock(IdentityEventPublisher.class));
    }

    private void setDefaultTrustLevel(NhiAgentService service, String value) {
        try {
            Field field = NhiAgentService.class.getDeclaredField("defaultTrustLevel");
            field.setAccessible(true);
            field.set(service, value);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("反射设置 defaultTrustLevel 失败", e);
        }
    }

    private String normalizeTrustLevel(NhiAgentService service, String raw) throws Exception {
        Method method = NhiAgentService.class.getDeclaredMethod("normalizeTrustLevel", String.class);
        method.setAccessible(true);
        return (String) method.invoke(service, raw);
    }

    private void validateDefaultTrustLevel(NhiAgentService service) throws Exception {
        Method method = NhiAgentService.class.getDeclaredMethod("validateDefaultTrustLevel");
        method.setAccessible(true);
        try {
            method.invoke(service);
        } catch (java.lang.reflect.InvocationTargetException e) {
            // 反射会把被调方法的异常包一层，断言要看的是里面那个
            throw (Exception) e.getCause();
        }
    }
}

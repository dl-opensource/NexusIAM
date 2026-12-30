package com.nexusiam.nhi.service;

import com.nexusiam.auth.spi.MachineCredentialValidator;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.nhi.entity.NhiAgentEntity;
import com.nexusiam.nhi.entity.NhiApiKeyEntity;
import com.nexusiam.nhi.support.NhiConstants;
import com.nexusiam.nhi.support.NhiJwtVerifier;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.Optional;

/**
 * {@link MachineCredentialValidator} 的 NHI 实现：把过滤链上收到的凭证字符串翻译成
 * {@link UserPrincipal}，安全层因此不需要认识任何一张 NHI 表。
 *
 * <p>支持的凭证形态：</p>
 * <ul>
 *   <li>{@code X-Api-Key: <key>} —— 不透明 API Key，属主可以是用户、服务账号或 Agent；</li>
 *   <li>{@code Authorization: Bearer <key>} —— 同一把 API Key。多数集成方（含绝大多数 SCIM
 *       客户端）只发 Bearer 头，要求它们改发自定义头会使对接不可行；</li>
 *   <li>{@code Authorization: Bearer <jwt>} —— RFC 7523 jwt-bearer 断言，Agent 自证身份。</li>
 * </ul>
 *
 * <p>服务账号的 {@code client_secret} <b>不</b>在这里认证：它需要 clientId + secret 两个值，
 * 单个 Bearer 令牌承载不了，该路径属于 OAuth2 令牌端点。服务账号使用 API Key
 * （属主类型 SERVICE_ACCOUNT）或其名下 Agent 的 JWT 断言。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class NhiMachineCredentialValidator implements MachineCredentialValidator {

    private final NhiApiKeyService apiKeyService;
    private final NhiAgentService agentService;
    private final NhiPrincipalAssembler principalAssembler;
    private final NhiUsageRecorder usageRecorder;
    private final NhiJwtVerifier jwtVerifier;

    @Override
    public Optional<UserPrincipal> authenticateByApiKey(String apiKey) {
        return principalOfKey(apiKeyService.authenticate(apiKey, currentIp()));
    }

    /**
     * Bearer 令牌：按<b>形状</b>分派，不依次尝试两种解析。
     *
     * <p>一次失败认证只应在审计里留下一条记录。两条路都试会让一个验签失败的 JWT
     * 先被记成 JWT 断言验签失败、再被当成整串 Key 记成 API Key 不存在，
     * 事后无法判断攻击者持有的是哪一类凭证。</p>
     */
    @Override
    public Optional<UserPrincipal> authenticateByBearerToken(String token) {
        String value = trimToNull(token);
        if (value == null) {
            return Optional.empty();
        }
        String ip = currentIp();
        if (jwtVerifier.parse(value).isPresent()) {
            return agentService.authenticateByJwtAssertion(value, ip).flatMap(this::principalOfAgent);
        }
        return principalOfKey(apiKeyService.authenticate(value, ip));
    }

    /**
     * 用量回写。过滤器在 {@code finally} 里调用，仍在请求线程上，
     * 因此这里能同步捕获 {@link NhiUsageRecorder.RequestInfo} 再交给异步落库。
     *
     * <p>并发位也在此归还：finally 保证调用失败或抛异常同样会走到。归还必须同步执行，
     * 交给 {@code @Async} 的用量落库会让它排在线程池队列后面，压低可用并发。</p>
     */
    @Override
    public void recordUsage(UserPrincipal principal, String path, String method, int status, long durationMs) {
        releaseConcurrency(principal);
        usageRecorder.recordUsage(principal, path, method, status, durationMs,
                NhiUsageRecorder.currentRequest());
    }

    // ============================== 主体装配 ==============================

    private Optional<UserPrincipal> principalOfKey(Optional<NhiApiKeyEntity> key) {
        // API Key 的 last_used_at / use_count 由过滤器回调的 recordUsage 节流回写，这里不重复写
        return key.flatMap(principalAssembler::ofApiKey).flatMap(this::usable);
    }

    private Optional<UserPrincipal> principalOfAgent(NhiAgentEntity agent) {
        agentService.touchLastActive(agent);
        Optional<UserPrincipal> principal;
        try {
            principal = usable(principalAssembler.ofAgent(agent, NhiConstants.CREDENTIAL_KIND_JWT_BEARER));
        } catch (RuntimeException e) {
            // 断言认证已在 requireUsable 里占下并发位，而过滤器只有拿到主体后才进 finally：
            // 装配失败时无人归还，必须就地释放，否则该 Agent 会被自己的闸门永久锁死
            agentService.releaseConcurrency(agent.getTenantId(), agent.getId());
            throw e;
        }
        if (principal.isEmpty()) {
            agentService.releaseConcurrency(agent.getTenantId(), agent.getId());
        }
        return principal;
    }

    /**
     * 归还 Agent 的在途并发位。
     *
     * <p>只认 JWT 断言装配出的主体：并发位在 {@code NhiAgentService.requireUsable} 里占下，
     * 而该判定只在断言认证路径上执行。属主是 Agent 的 API Key 走 Key 自己的闸门、从未占位，
     * 替它归还会占用其他调用正在使用的那一位。</p>
     */
    private void releaseConcurrency(UserPrincipal principal) {
        if (principal == null || !UserPrincipal.TYPE_AGENT.equals(principal.getPrincipalType())) {
            return;
        }
        Map<String, Object> attributes = principal.safeAttributes();
        if (!NhiConstants.CREDENTIAL_KIND_JWT_BEARER.equals(attributes.get(NhiConstants.ATTR_CREDENTIAL_KIND))) {
            return;
        }
        Object pk = attributes.get(NhiConstants.ATTR_AGENT_PK);
        if (pk instanceof Number number) {
            agentService.releaseConcurrency(principal.getTenantId(), number.longValue());
        }
    }

    /**
     * 凭证有效不等于主体可用。
     *
     * <p>{@code NhiApiKeyService.authenticate} 只校验 Key 自身的状态、有效期、IP 白名单与限流，
     * 看不到属主：ACTIVE 的 Key 挂在已停用的服务账号上仍能查出记录。
     * 不在此拦截，停用服务账号对已签发的 Key 就不生效。</p>
     */
    private Optional<UserPrincipal> usable(UserPrincipal principal) {
        if (principal == null) {
            return Optional.empty();
        }
        if (!principal.isEnabled()) {
            log.debug("机器凭证有效但主体不可用: type={} name={} status={}",
                    principal.getPrincipalType(), principal.getUsername(), principal.getStatus());
            return Optional.empty();
        }
        return Optional.of(principal);
    }

    private static String currentIp() {
        return NhiUsageRecorder.currentRequest().ip();
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}

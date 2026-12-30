package com.nexusiam.auth.oidc;

import com.nexusiam.common.tenant.AppTenantDirectory;
import com.nexusiam.common.tenant.DeviceCodeTenantDirectory;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Service;

import java.util.Optional;

/**
 * {@link DeviceCodeTenantDirectory} 的实现：{@code user_code → 授权记录 → 注册客户端 → 应用 → 租户}。
 *
 * <p><b>为什么要走三跳而不是一张表直接给答案。</b>{@code user_code} 只存在
 * {@code oauth2_authorization.user_code_value} 这一列，那一行记的是 SAS 内部的
 * {@code registered_client_id}（注册记录主键），不是 {@code client_id}；而 {@code nxi_app} 认的是
 * {@code client_id}。所以要经 {@code RegisteredClientRepository} 换一次口径，
 * 再交给 {@link AppTenantDirectory} 查归属 —— 后者已经是「client_id → 租户」的唯一权威口径，
 * 这里不再写第二份查询。</p>
 *
 * <p><b>tokenType 必须显式给成 {@code user_code}。</b>{@code JdbcOAuth2AuthorizationService.findByToken}
 * 在 tokenType 为 null 时会用 {@code authorization_code_value OR access_token_value OR
 * oidc_id_token_value OR refresh_token_value OR user_code_value OR device_code_value} 去比，
 * 五列 OR 在未建复合索引的表上等于全表扫描。给成 {@code user_code} 只剩
 * {@code WHERE user_code_value = ?} 一条等值条件。这与 {@code OAuth2ConsentController}
 * 用 {@code new OAuth2TokenType("state")} 查同意态票据是同一处理方式。</p>
 *
 * <p><b>读路径不产生冗余审计。</b>{@code ObservingOAuth2AuthorizationService.findByToken} 刻意是纯透传
 * （其注释说明了原因），因此这里的查询不会在令牌流水里留下虚假记录。</p>
 *
 * <p><b>异常不捕获。</b>与 {@link com.nexusiam.app.service.AppTenantDirectoryImpl} 同一取舍：本方法运行在
 * 过滤器链最前面，数据库瞬时不可用会使设备码端点整体报错，这是预期行为：
 * 捕获之后上下文回落默认租户，用户在错误租户的登录页上收到「用户不存在」，
 * 运维据此排查不存在的账号问题。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class DeviceCodeTenantDirectoryImpl implements DeviceCodeTenantDirectory {

    /** SAS 把 user_code 落在这一列；按值构造的 tokenType 与 JDBC 实现内部的常量等价（equals 比 value）。 */
    private static final OAuth2TokenType USER_CODE_TOKEN_TYPE = new OAuth2TokenType("user_code");

    private final OAuth2AuthorizationService authorizationService;
    private final RegisteredClientRepository registeredClientRepository;
    private final AppTenantDirectory appTenantDirectory;

    @Override
    public Optional<Long> tenantIdOfUserCode(String userCode) {
        if (userCode == null || userCode.isBlank()) {
            return Optional.empty();
        }
        String code = userCode.trim();
        OAuth2Authorization authorization = authorizationService.findByToken(code, USER_CODE_TOKEN_TYPE);
        if (authorization == null) {
            // 短码打错、过期、已被确认过都会走到这里：只是「查不到」，不是错误
            log.debug("user_code 未能定位到授权记录，回落下一个识别档");
            return Optional.empty();
        }
        RegisteredClient client = registeredClientRepository.findById(authorization.getRegisteredClientId());
        if (client == null) {
            // 授权记录还在、注册客户端已经被删：属于数据不一致，让 SAS 自己按 invalid_grant 拒绝
            log.warn("user_code 对应的注册客户端已不存在，跳过租户解析");
            return Optional.empty();
        }
        return appTenantDirectory.tenantIdOfClient(client.getClientId());
    }
}

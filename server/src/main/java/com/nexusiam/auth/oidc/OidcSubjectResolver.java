package com.nexusiam.auth.oidc;

import com.nexusiam.app.service.OidcClientRegistrar;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserDirectoryPort;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.stereotype.Component;

import java.util.Locale;
import java.util.Set;

/**
 * 解析一张令牌的 {@code sub} 取值。
 *
 * <p>取值来源按<b>应用</b>配置，存在 {@code nxi_app.jwt_config.subSource}，
 * 并由 {@code OidcClientRegistrar} 镜像进 SAS 的 {@code ClientSettings}
 * （键 {@code nexusiam.sub_source}）。镜像使 {@link #sourceOf} 成为一次内存读取，
 * 签发路径不查库。不沿用 {@code TokenClaimService} 的「每次签发查一遍 nxi_app」：
 * 那里刻意不缓存是为了控制台改完立刻生效，而 {@code sub} 出现在每次令牌签发、
 * 每次 /userinfo 与每张登出令牌上。</p>
 *
 * <p>不挂在 {@code TokenClaimService.extraClaims} 之后：该方法有「没配追加声明就立刻返回」的
 * 热路径守卫，绝大多数应用命中它，挂在其后会让 subSource 对这些应用失效。</p>
 *
 * <p><b>回落是必需的。</b>{@code oauth2_authorization.attributes} 存的是 Jackson 序列化的
 * {@link UserPrincipal} 快照，旧授权记录里 {@code uuid == null}。没有回落，刷新旧令牌会在
 * {@code tokenCustomizer} 里 NPE，而那段 lambda 跑在终端用户的令牌请求上 ——
 * <b>签发路径不能抛异常</b>。因此任何一档都不返回 null（除非主体连 id 都没有），
 * 补查失败也捕获后回落。</p>
 *
 * <p>补查是<b>过渡期</b>行为：{@code uuid} 列 NOT NULL，新会话的主体快照一定带着它，
 * 只有升级前建立的会话才会缺。用 {@code ObjectProvider} 而非直接注入 {@link UserDirectoryPort}，
 * 避开 {@code SecurityConfig} 与身份模块之间可能的 bean 环（同 {@code OidcClientRegistrar}）。</p>
 */
@Slf4j
@Component
public class OidcSubjectResolver {

    /** 数据库主键，默认档，与 SAML / CAS 断言里的 NameID 保持一致。 */
    public static final String SOURCE_ID = "ID";
    /** {@code nxi_user.uuid}，系统生成、不可复用、不随改名变化。 */
    public static final String SOURCE_UUID = "UUID";
    /** 邮箱地址。可改可复用，保存期由 {@code AppService} 拦重复邮箱。 */
    public static final String SOURCE_EMAIL = "EMAIL";

    /** 三档取值的唯一词表：保存期校验与 {@link #normalize} 共用，避免两处定义漂移。 */
    public static final Set<String> SOURCES = Set.of(SOURCE_ID, SOURCE_UUID, SOURCE_EMAIL);

    private final ObjectProvider<UserDirectoryPort> directoryProvider;

    public OidcSubjectResolver(ObjectProvider<UserDirectoryPort> directoryProvider) {
        this.directoryProvider = directoryProvider;
    }

    /**
     * 从注册客户端的 {@code ClientSettings} 里取出该应用配的 sub 来源。
     *
     * <p>永不抛异常，缺省 {@link #SOURCE_ID}。内置控制台客户端不是
     * {@code OidcClientRegistrar} 写下的，没有这个标记，走默认档。</p>
     */
    public static String sourceOf(RegisteredClient client) {
        if (client == null || client.getClientSettings() == null) {
            return SOURCE_ID;
        }
        return normalize(String.valueOf(
                client.getClientSettings().getSettings().get(OidcClientRegistrar.SETTING_SUB_SOURCE)));
    }

    /** 归一化一个 sub 来源取值；认不出来就 WARN 并回落默认档。 */
    public static String normalize(String raw) {
        if (raw == null) {
            return SOURCE_ID;
        }
        String value = raw.trim().toUpperCase(Locale.ROOT);
        if (value.isEmpty() || "null".equals(value)) {
            return SOURCE_ID;
        }
        if (SOURCES.contains(value)) {
            return value;
        }
        log.warn("无法识别的 sub 来源配置 {}，回落 {}。可选值 ID / UUID / EMAIL", raw, SOURCE_ID);
        return SOURCE_ID;
    }

    /**
     * 签发与 /userinfo 路径：主体在手，按应用配置的来源取值。
     *
     * <p>返回 null 只发生在主体本身没有 id 时，此时调用方保持 SAS 写下的默认 sub
     * （即 {@code principal.getName()}）。</p>
     *
     * @param principal 会话主体，可能是一份缺 {@code uuid} 的旧快照
     * @param subSource 未经归一化的来源取值，null / 空 / 认不出来一律按 {@link #SOURCE_ID}
     */
    public String resolve(UserPrincipal principal, String subSource) {
        if (principal == null || principal.getId() == null) {
            return null;
        }
        String source = normalize(subSource);
        String numericId = String.valueOf(principal.getId());
        if (SOURCE_ID.equals(source)) {
            return numericId;
        }
        // 补查至多一次：needsReload 只在「要用的那一档在快照里缺失、且缺失意味着快照过期」时为真
        UserPrincipal effective = needsReload(principal, source) ? reload(principal) : principal;
        if (SOURCE_UUID.equals(source)) {
            String uuid = effective.getUuid();
            if (hasText(uuid)) {
                return uuid;
            }
            log.warn("应用配置的 sub 来源为 UUID，但取不到用户 {} 的 uuid，sub 回落数据库主键", principal.getId());
            return numericId;
        }
        String email = effective.getEmail();
        if (hasText(email)) {
            return email;
        }
        String uuid = effective.getUuid();
        if (hasText(uuid)) {
            log.warn("应用配置的 sub 来源为 EMAIL，但用户 {} 没有邮箱，sub 回落 uuid", principal.getId());
            return uuid;
        }
        log.warn("应用配置的 sub 来源为 EMAIL，但用户 {} 既没有邮箱也没有 uuid，sub 回落数据库主键",
                principal.getId());
        return numericId;
    }

    /**
     * 登出令牌路径：只有一个用户 id，没有主体在手。
     *
     * <p>登出令牌的 {@code sub} 必须与该应用 id_token / access_token 里的 {@code sub} 同值，
     * 否则接入方按 {@code sub} 索引本地会话时会找不到那张会话，单点登出静默失效。
     * 取不到主体时返回 {@code fallback}（调用方给的是 ID 档的 sub），绝不返回 null。</p>
     */
    public String resolve(long tenantId, Long userId, String subSource, String fallback) {
        String source = normalize(subSource);
        if (SOURCE_ID.equals(source) || userId == null) {
            return fallback;
        }
        UserPrincipal principal = load(tenantId, userId);
        if (principal == null) {
            log.warn("登出令牌的 sub 来源为 {}，但没能按 (tenantId={}, userId={}) 取到主体，回落 {}",
                    source, tenantId, userId, fallback);
            return fallback;
        }
        String resolved = resolve(principal, source);
        return hasText(resolved) ? resolved : fallback;
    }

    /**
     * 委派会话的 {@code act.sub}：与服务主体处于同一个标识空间（RFC 8693）。
     *
     * <p>一张 {@code sub} 是 uuid、{@code act.sub} 是数字主键的令牌，接入方没法拿它做账号关联。</p>
     *
     * <p><b>两条签发路径共用这一份实现。</b>{@code SecurityConfig.tokenCustomizer}（OIDC）与
     * {@code JwtDirectTokenService}（JWT 直发）对同一主体必须给出同一个 {@code act}，
     * 否则同一场委派在两个协议下会被下游识别成两种关系，而两个端点都返回 200、无日志异常。</p>
     *
     * <p>签发路径不能抛：解析失败回落数字主键，令牌仍然可用，只是这一张的委派标识换了空间。</p>
     *
     * @param principal 会话主体；为 {@code null} 或不是委派会话时返回 {@code null}
     * @param subSource 与 {@code sub} 同一个来源配置
     * @return {@code act.sub} 的取值，非委派会话时为 {@code null}
     */
    public String actSubject(UserPrincipal principal, String subSource) {
        if (principal == null || principal.getOnBehalfOfUserId() == null) {
            return null;
        }
        String numeric = String.valueOf(principal.getOnBehalfOfUserId());
        if (principal.getTenantId() == null) {
            return numeric;
        }
        try {
            return resolve(principal.getTenantId(), principal.getOnBehalfOfUserId(), subSource, numeric);
        } catch (RuntimeException e) {
            log.warn("解析 act.sub 失败（tenantId={}, onBehalfOf={}），回落数字主键",
                    principal.getTenantId(), principal.getOnBehalfOfUserId(), e);
            return numeric;
        }
    }

    private static boolean needsReload(UserPrincipal principal, String source) {
        if (SOURCE_UUID.equals(source)) {
            return !hasText(principal.getUuid());
        }
        // EMAIL 档：邮箱缺失是稳定状态（该用户没有邮箱），补查无结果；
        // 若真查出邮箱，同一会话会中途换 sub，这正是要排除的情况。
        // 只有连第二档 uuid 都缺（旧主体快照）时才补查一次。
        return !hasText(principal.getEmail()) && !hasText(principal.getUuid());
    }

    private UserPrincipal reload(UserPrincipal snapshot) {
        UserPrincipal reloaded = load(snapshot.getTenantId(), snapshot.getId());
        return reloaded == null ? snapshot : reloaded;
    }

    private UserPrincipal load(Long tenantId, Long userId) {
        if (tenantId == null || userId == null) {
            return null;
        }
        UserDirectoryPort directory = directoryProvider.getIfAvailable();
        if (directory == null) {
            return null;
        }
        try {
            return directory.findById(tenantId, userId).orElse(null);
        } catch (RuntimeException e) {
            // 签发路径不能抛：补查失败就回落到快照里已有的东西
            log.debug("按 (tenantId={}, userId={}) 补查主体失败，回落到已有值", tenantId, userId, e);
            return null;
        }
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}

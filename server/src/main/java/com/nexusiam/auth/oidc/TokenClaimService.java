package com.nexusiam.auth.oidc;

import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.oidc.OidcClaimCatalog;
import com.nexusiam.app.oidc.OidcClaimCatalog.OidcClaimOption;
import com.nexusiam.app.service.OidcClientRegistrar;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.tenant.TenantFederationDirectory;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 按应用解析令牌声明：追加应用显式配置的额外声明，并把 {@code roles} 收窄到该应用的命名空间。
 *
 * <p>{@link #extraClaims} 的语义是<b>只增不减</b>：{@code SecurityConfig.tokenCustomizer}
 * 自身注入的那批声明一个都不会被它改动或移除，它只负责补上应用在 {@code nxi_app.jwt_config} 里
 * 显式配置的额外声明。产品上不提供「精简令牌」的开关：去掉 {@code sub} 或
 * {@code tenant_id} 会使所有接入方的账号关联静默失效，而现场表现只是接入方无法关联账号。</p>
 *
 * <p>{@link #appScopedRoleCodes} 是唯一的例外，它执行的正是「减」：把 {@code roles} 从
 * 主体的全部生效角色收窄到该应用命名空间内的那些。两者共用 {@link #appIdOf} 这一个
 * 「注册客户端 → 归属应用」的解析入口，避免同一个标记在两处各读一遍：
 * 两处独立解析会产生「追加声明按一个应用计算、roles 按另一个应用计算」，而两边都显示有值。</p>
 *
 * <h2>两处调用点</h2>
 * <ol>
 * <li><b>{@code SecurityConfig.tokenCustomizer} 的末尾</b>，{@code access_token} 与
 *     {@code id_token} 两个分支都要调：
 *     <pre>{@code
 *     claimService.extraClaims(context.getRegisteredClient(), context.getTokenType().getValue(),
 *             context.getAuthorizedScopes(), principal).forEach(claims::claim);
 *     }</pre>
 *     放在末尾是因为 {@code JwtClaimsSet.Builder.claim} 是覆盖语义 ——
 *     本类返回的键已经排除了协议声明与默认声明，但只有「默认声明后写」才能保证
 *     两个方向都成立，不必依赖调用方记得这条约定。</li>
 * <li><b>{@code SecurityConfig.mapUserInfo}</b>，tokenType 传 {@link #TOKEN_TYPE_ID_TOKEN}，
 *     scope 传该方法里已经取到的那个访问令牌 scope 集合：
 *     <pre>{@code
 *     claims.putAll(claimService.extraClaims(
 *             repository.findById(authorization.getRegisteredClientId()),
 *             TokenClaimService.TOKEN_TYPE_ID_TOKEN, scopes, principal));
 *     }</pre>
 *     {@code RegisteredClient} 要用 {@code authorization.getRegisteredClientId()} 从
 *     {@code RegisteredClientRepository.findById} 取回；主体就是 {@code userInfoClaims}
 *     正在读的那个 {@code UserPrincipal}，授权记录里没有人类主体时传 null 即可（返回空 map）。
 *     两个端点必须读同一份配置：OIDC Core §5.3.3 要求 /userinfo 与 id_token 说的是一件事，
 *     否则接入方从两处拿到两份不同的用户资料，而它们本该一致。
 *     这里恒传 id_token 还有一个副作用是刻意要的：{@code permissions} 这类
 *     {@code OidcClaimOption.tokenType} 只限 {@code access_token} 的声明不会进 /userinfo。
 *     它属于授权数据而不是身份资料，而 /userinfo 与 id_token 按 §5.3.3 必须说的是一件事，
 *     所以让它只出现在 access_token 上，两个端点自然都不会带上它。</li>
 * </ol>
 *
 * <p>本类不缓存任何按请求变化的状态：它是单例，而应用配置、租户词表、用户资料与
 * 主体的权限授予都可能在两次签发之间被改掉。代价是配了追加声明的应用每次签发多几次查询，
 * 换来的是控制台改完立刻生效，不需要等某个缓存过期。</p>
 */
@Slf4j
@Component
public class TokenClaimService {

    /**
     * SAS 的令牌类型字面量，与 {@code OAuth2TokenType.getValue()} 一致。
     *
     * <p>直接引用词表上那一对常量：这两个值同时是 {@code OidcClaimOption.tokenType()} 的取值，
     * 分别定义会导致保存时按一种令牌类型校验、签发时按另一种放行，表现为令牌里少一个字段。</p>
     */
    public static final String TOKEN_TYPE_ID_TOKEN = OidcClaimCatalog.TOKEN_TYPE_ID_TOKEN;
    public static final String TOKEN_TYPE_ACCESS_TOKEN = OidcClaimCatalog.TOKEN_TYPE_ACCESS_TOKEN;

    private final AppMapper appMapper;
    private final UserMapper userMapper;
    private final OidcClaimCatalog claimCatalog;
    private final AuthorizationQueryPort authorizationQueryPort;
    /** 跨租户联邦授权：只在主体租户与应用租户不一致时才读，同租户签发一次都不查。 */
    private final ObjectProvider<TenantFederationDirectory> federationDirectory;

    public TokenClaimService(AppMapper appMapper, UserMapper userMapper, OidcClaimCatalog claimCatalog,
                             AuthorizationQueryPort authorizationQueryPort,
                             ObjectProvider<TenantFederationDirectory> federationDirectory) {
        this.appMapper = appMapper;
        this.userMapper = userMapper;
        this.claimCatalog = claimCatalog;
        this.authorizationQueryPort = authorizationQueryPort;
        this.federationDirectory = federationDirectory;
    }

    /**
     * 该客户端在这次签发里应当追加的声明。
     *
     * <p>任何一步取不到东西都返回空 map，绝不抛异常：这个方法跑在终端用户的令牌请求里，
     * 一处配置读不出来就整条登录流程失败，代价远大于少下发几个声明。</p>
     *
     * <p>每一条声明要过两道门禁，都是管理员在应用上点过的：一是 {@code jwt_config} 里
     * 确实写了这个名字，二是这次真的授予了它要求的 scope（见 {@code OidcClaimOption.scope}）。
     * 第二道不能省 —— access_token 是 bearer 凭据，JWT 形态谁截获都能 base64 解开，
     * 释放范围必须严格等于实际授予的 scope。</p>
     *
     * <p>{@code permissions} 这类值不由词表产出的声明，由 {@link #permissionCodes} 在
     * 这一刻现查。查不到就<b>整个不下发</b>，不下发一个空数组。</p>
     *
     * @param client           本次签发用的注册客户端
     * @param tokenType        {@link #TOKEN_TYPE_ID_TOKEN} 或 {@link #TOKEN_TYPE_ACCESS_TOKEN}
     * @param authorizedScopes 本次真正授予的 scope，用于放行受 scope 约束的标准声明
     * @param principal        会话主体；机器对机器流程里没有人类主体时为 null
     * @return 追加的声明，保持管理员配置的顺序，可直接逐项写进 claims builder
     */
    public Map<String, Object> extraClaims(RegisteredClient client, String tokenType,
                                           Set<String> authorizedScopes, UserPrincipal principal) {
        String key = configKey(tokenType);
        if (key == null || client == null) {
            return Map.of();
        }
        Long appId = appIdOf(client);
        if (appId == null) {
            return Map.of();
        }
        AppEntity app = appMapper.selectById(appId);
        if (app == null) {
            // 应用被逻辑删除后，它名下已签发的刷新令牌还能继续换令牌；
            // 读不到配置就按「没配追加声明」办，不影响令牌本身
            return Map.of();
        }
        List<String> configured = OidcClientRegistrar.claimNames(JsonUtils.toMap(app.getJwtConfig()).get(key));
        if (configured.isEmpty()) {
            // 必须在这里早退：绝大多数应用从没配过追加声明，
            // 再往下会使每次签发令牌都多一次无效的 nxi_user 查询
            return Map.of();
        }
        if (principal == null || principal.getId() == null) {
            return Map.of();
        }
        UserEntity user = userMapper.selectById(principal.getId());
        if (user == null) {
            log.warn("应用 {} 配了追加声明，但主体 {} 在 nxi_user 里查不到，本次不追加",
                    app.getCode(), principal.getId());
            return Map.of();
        }
        // 词表按应用的租户取：自定义属性是租户私有的，用主体的租户去查
        // 会在跨租户代签的场景下把合法属性判成词表外
        Long tenantId = app.getTenantId() == null ? principal.getTenantId() : app.getTenantId();
        Map<String, OidcClaimOption> options = index(claimCatalog.selectable(tenantId));
        List<String> unknown = configured.stream().filter(name -> !options.containsKey(name)).toList();
        if (!unknown.isEmpty()) {
            // 只记名字不记值：声明值就是用户资料，写进日志等于把 PII 落到日志文件里。
            // 词表外的名字要么是绕过保存校验直接写进库的，要么是租户属性被删掉之后的残留
            log.warn("应用 {} 的 {} 里有词表外的声明名 {}，已跳过；可用取值 {}",
                    app.getCode(), key, unknown, options.keySet());
        }
        List<String> releasable = new ArrayList<>();
        boolean permissions = false;
        for (String name : configured) {
            OidcClaimOption option = options.get(name);
            if (option == null) {
                continue;
            }
            if (!option.appliesTo(tokenType)) {
                // permissions 这类只限一种令牌的声明配在另一种上，保存期已经拒过一次
                // （OidcClientRegistrar.extraClaims），这里是同一道门禁的签发期一层：
                // jwt_config 是个 JSON 列，绕过保存校验直接写库做得到，而现象只是「令牌里少个字段」
                continue;
            }
            if (option.scope() != null && (authorizedScopes == null || !authorizedScopes.contains(option.scope()))) {
                // 没拿到对应 scope 就不下发：nickname 这类标准声明的释放条件是 OIDC Core 定的，
                // /userinfo 已按此校验，令牌侧放宽会使两个端点的放行结果不一致
                continue;
            }
            if (OidcClaimCatalog.issuerResolvedClaims().contains(name)) {
                // 这批名字在词表的 TAKEN 里，resolve 对它们一律不产出值，交过去就是「配了个寂寞」
                if (OidcClaimCatalog.CLAIM_PERMISSIONS.equals(name)) {
                    permissions = true;
                }
                continue;
            }
            releasable.add(name);
        }
        if (releasable.isEmpty() && !permissions) {
            return Map.of();
        }
        Map<String, Object> claims = new LinkedHashMap<>();
        if (!releasable.isEmpty()) {
            claims.putAll(guarded(claimCatalog.resolve(releasable, user, principal, tenantId)));
        }
        if (permissions) {
            List<String> codes = permissionCodes(appId, tenantId, principal);
            if (!codes.isEmpty()) {
                claims.put(OidcClaimCatalog.CLAIM_PERMISSIONS, codes);
            }
        }
        return claims;
    }

    /**
     * 本应用命名空间下，该主体<b>此刻</b>的角色编码，供两种令牌与 {@code /userinfo} 的
     * {@code roles} 声明使用。
     *
     * <p>与 {@link #permissionCodes} 是同一条纪律，四点对齐：</p>
     * <ol>
     * <li><b>不读快照。</b>{@code principal.getRoleCodes()} 是登录时刻写进会话的那一份，
     *     管理员刚回收的角色会一直有效到下次登录；这里每次签发都现查。</li>
     * <li><b>命名空间是应用自己的 id。</b>{@code appRoleCodesOf} 只出
     *     {@code nxi_role.app_id = appId} 这一档，平台档（{@code app_id = 0}，
     *     也就是 {@code TENANT_ADMIN} 那 10 个内置角色）绝不掺进来，
     *     否则下游 PEP 会照着令牌里的 {@code roles} 把 IAM 的管理角色当成业务应用的角色。</li>
     * <li><b>排序</b>，让同一个人前后两次拿到的令牌逐字节相同 —— 接入方常拿令牌做缓存键。</li>
     * <li><b>不抛。</b>这条跑在终端用户的令牌请求里；失败只记应用与原因，
     *     <b>绝不记角色码</b>，那是一份完整的授权清单，落进日志等于交给日志的所有读者。</li>
     * </ol>
     *
     * <p>主体类型恒传 {@link SubjectTypes#USER}，与 {@code permissionCodes} 以及
     * {@code UserDirectoryPortImpl.loadFullPrincipal} 填充会话快照时用的是同一个口径。</p>
     *
     * <p>租户取<b>主体的</b>而不是应用的：角色绑定挂在主体身上，
     * 用应用的租户去展开，在跨租户代签的场景下会把合法绑定判成不存在。
     * 展开本身只需要 {@code appIdOf} 给出的 id；{@code nxi_app} 那一行只在主体确实持有
     * 本应用命名空间的角色时读一次主键，用途是判断这次是不是跨租户联邦登录
     * （联邦要按 {@code allowed_role_codes} 收紧 {@code roles}，见 {@link #capFederatedRoles}）。
     * 没有角色时连这一次也省掉——那是绝大多数签发的形状。</p>
     *
     * <p>与 {@code permissions} 有一处刻意的不同：取不到时返回<b>空列表</b>，
     * 调用方仍把 {@code roles} 写进去。{@code roles} 是恒定下发的声明，
     * 让它时有时无，接入方就得为「键不存在」再写一条分支；而 {@code permissions}
     * 本来就是可选声明，缺席的含义是「本应用没开权限码」。</p>
     *
     * @param client    本次签发用的注册客户端；null 或缺少归属标记时按平台档解释
     *                  （内置控制台客户端就是这一类，它拿到的正是那 10 个内置角色）
     * @param principal 会话主体；机器对机器流程里没有人类主体时为 null
     * @return 该应用命名空间内的角色编码，升序；无角色或取值失败时为空列表，绝不为 null
     */
    public List<String> appScopedRoleCodes(RegisteredClient client, UserPrincipal principal) {
        if (principal == null || principal.getId() == null) {
            return List.of();
        }
        return appScopedRoleCodesByAppId(appIdOf(client), principal);
    }

    /**
     * 同上，但由调用方直接给出应用 id。
     *
     * <p>JWT 直发路径上没有 {@code RegisteredClient}（JWT 协议不注册客户端），而它同样要下发
     * 一份「只属于本应用命名空间」的 {@code roles}——于是把「怎么从客户端上读出 appId」与
     * 「怎么展开角色」拆开：两条路径共用后者，前者的实现仍只有 {@link #appIdOf} 一份。</p>
     *
     * <p><b>名字里带 {@code ByAppId} 而不是重载。</b>两个同名重载只差在包装类型上
     * （{@code RegisteredClient} 与 {@code Long}），{@code when(...).appScopedRoleCodes(any(), any())}
     * 对它们是二义的，编译器会报「对 appScopedRoleCodes 的引用不明确」，
     * 表现为测试编译失败而非类型缺失。</p>
     *
     * @param appId     应用自己的 id；{@code null} 按平台档解释
     * @param principal 会话主体；为 null 时返回空列表
     */
    public List<String> appScopedRoleCodesByAppId(Long appId, UserPrincipal principal) {
        if (principal == null || principal.getId() == null) {
            return List.of();
        }
        try {
            Set<String> codes = authorizationQueryPort.appRoleCodesOf(
                    principal.getTenantId(), SubjectTypes.USER, principal.getId(), appId);
            if (codes == null || codes.isEmpty()) {
                return List.of();
            }
            List<String> sorted = new ArrayList<>(codes);
            Collections.sort(sorted);
            return capFederatedRoles(appId, principal, sorted);
        } catch (RuntimeException e) {
            log.warn("应用 {} 的 roles 声明取值失败，本次下发空列表: {}", appId, e.getMessage());
            return List.of();
        }
    }

    /**
     * 跨租户联邦的两个标记声明：{@code federated} 与 {@code home_tenant_id}。同租户签发返回空 map。
     *
     * <p><b>为什么必须下发。</b>联邦放行之后，令牌里的 {@code tenant_id} 仍是<b>主体的</b>租户，
     * 而应用属于另一个租户。没有这两个标记的话，RP 只能靠「tenant_id 与我自己记的租户不一样」
     * 去猜这是一次联邦登录——而那个现象与「配置写错了」「令牌串台了」完全一样。
     * 显式标记让接入方能对联邦身份单独建策略（比如只读、要求二次确认），
     * 而不是把一次管理员授权过的访问当成异常。</p>
     *
     * <p>{@code home_tenant_id} 与 {@code tenant_id} 同值，刻意重复一次：前者语义是
     * 「这个人来自哪里」，后者是协议既有字段，接入方已有的解析不必改。</p>
     */
    public Map<String, Object> federationClaims(RegisteredClient client, UserPrincipal principal) {
        return federationClaimsByAppId(appIdOf(client), principal);
    }

    /** 同上，但由调用方直接给出应用 id——JWT 直发路径上没有 {@code RegisteredClient}。 */
    public Map<String, Object> federationClaimsByAppId(Long appId, UserPrincipal principal) {
        TenantFederationDirectory.FederationRef federation = federationOf(appId, principal);
        if (federation == null) {
            return Map.of();
        }
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("federated", true);
        claims.put("home_tenant_id", principal.getTenantId());
        return claims;
    }

    /**
     * 联邦授权对角色维度的收紧：{@code allowed_role_codes} 非空时，令牌里的 {@code roles}
     * 只保留清单内的编码。空清单表示不限制（界面上「留空表示不限制」）。
     *
     * <p>清单为空时<b>直接返回原列表，不查任何东西</b>——这是绝大多数签发的形状，
     * 不能为它付一次 {@code nxi_app} 的代价。只有主体真的持有本应用命名空间的角色时，
     * 才去确认这次是不是联邦登录。</p>
     */
    private List<String> capFederatedRoles(Long appId, UserPrincipal principal, List<String> codes) {
        if (codes.isEmpty()) {
            return codes;
        }
        TenantFederationDirectory.FederationRef federation = federationOf(appId, principal);
        if (federation == null || federation.allowedRoleCodes().isEmpty()) {
            return codes;
        }
        return codes.stream().filter(federation::allowsRole).toList();
    }

    /**
     * 这次签发是不是一次跨租户联邦登录；不是则返回 null。
     *
     * <p>租户取<b>应用的</b>与<b>主体的</b>做比较，两者相等就地返回——同租户签发连
     * {@code nxi_app} 都不必读。不相等时才查那一行与联邦授权，这条分支本身很罕见。</p>
     */
    private TenantFederationDirectory.FederationRef federationOf(Long appId, UserPrincipal principal) {
        if (appId == null || principal == null || principal.getTenantId() == null) {
            return null;
        }
        TenantFederationDirectory directory = federationDirectory.getIfAvailable();
        if (directory == null) {
            return null;
        }
        try {
            AppEntity app = appMapper.selectById(appId);
            if (app == null || app.getTenantId() == null || app.getTenantId().equals(principal.getTenantId())) {
                return null;
            }
            return directory.active(principal.getTenantId(), app.getTenantId()).orElse(null);
        } catch (RuntimeException e) {
            // 与本类其它取值点同一条纪律：跑在终端用户的令牌请求里，读不出来只记原因不抛。
            // 取不到联邦授权时返回 null，调用方按「不是联邦」处理——角色不收紧、也不加标记，
            // 而放行本身早在授权端点就判过了，这里不是授权判定点
            log.warn("应用 {} 的联邦授权取值失败，本次按非联邦处理: {}", appId, e.getMessage());
            return null;
        }
    }

    /**
     * 本应用命名空间下，该主体<b>此刻</b>的权限码。
     *
     * <p>不读 {@code principal.getPermissionCodes()}：那是登录时刻的快照，
     * 经 {@code UserDirectoryPortImpl.loadFullPrincipal} 存在 Redis 里，
     * 用它就违背了「每次发放或刷新令牌时放入最新的权限码」—— 管理员刚回收的一个权限点
     * 会在会话里一直有效到下次登录。</p>
     *
     * <p>{@code appId} 传的是<b>应用自己的 id</b>，不是主体的租户级授权：
     * {@code appPermissionCodesOf} 只展开 {@code nxi_permission.app_id = appId} 这一档，
     * 平台档（{@code app_id = 0}，也就是控制台自己那一批权限点）绝不掺进来，
     * 否则 {@code role:write} 这类管理权限码会发给一个业务应用。</p>
     *
     * <p>排序是为了令牌内容稳定：授权展开出来是个无序集合，不排序的话同一个人
     * 前后两次拿到的令牌逐字节不同，而接入方常拿令牌做缓存键。</p>
     *
     * <p>查不到就返回空集合，调用方据此整个不下发这个声明，<b>而不是下发一个空数组</b>：
     * {@code permissions: []} 断言的是「这个人一条权限都没有」，而真相可能只是这次查询失败，
     * 接入方会照着这个断言把人挡在门外。少一个键，对面按「本应用没开权限码」处理，才是安全的方向。</p>
     */
    private List<String> permissionCodes(Long appId, Long tenantId, UserPrincipal principal) {
        try {
            Set<String> codes = authorizationQueryPort.appPermissionCodesOf(
                    tenantId, SubjectTypes.USER, principal.getId(), appId);
            if (codes == null || codes.isEmpty()) {
                return List.of();
            }
            List<String> sorted = new ArrayList<>(codes);
            Collections.sort(sorted);
            return sorted;
        } catch (RuntimeException e) {
            // 只记应用与原因，不记权限码：那是一份完整的授权清单，落进日志等于把它交给日志的所有读者
            log.warn("应用 {} 的 permissions 声明取值失败，本次不下发该声明: {}", appId, e.getMessage());
            return List.of();
        }
    }

    /**
     * 调用方把返回值逐项写进一个已经装着协议声明的 claims builder，
     * 而 {@code claim()} 是覆盖语义：这里挡住协议声明与默认声明，
     * 使「追加声明不可覆盖 {@code exp} / {@code sub}」不依赖词表的正确性。
     */
    private static Map<String, Object> guarded(Map<String, Object> resolved) {
        Map<String, Object> safe = new LinkedHashMap<>(resolved.size());
        resolved.forEach((name, value) -> {
            if (OidcClaimCatalog.PROTOCOL_CLAIMS.contains(name) || OidcClaimCatalog.isDefaultClaim(name)) {
                return;
            }
            safe.put(name, value);
        });
        return safe;
    }

    private static String configKey(String tokenType) {
        if (TOKEN_TYPE_ID_TOKEN.equals(tokenType)) {
            return OidcClientRegistrar.CFG_ID_TOKEN_EXTRA_CLAIMS;
        }
        if (TOKEN_TYPE_ACCESS_TOKEN.equals(tokenType)) {
            return OidcClientRegistrar.CFG_ACCESS_TOKEN_EXTRA_CLAIMS;
        }
        // 刷新令牌等类型不走 JWT 声明定制，配了也没人读
        return null;
    }

    private static Map<String, OidcClaimOption> index(List<OidcClaimOption> options) {
        Map<String, OidcClaimOption> map = new LinkedHashMap<>();
        for (OidcClaimOption option : options) {
            map.put(option.claim(), option);
        }
        return map;
    }

    private static Long appIdOf(RegisteredClient client) {
        Object raw = client.getClientSettings().getSettings().get(OidcClientRegistrar.SETTING_APP_ID);
        if (raw == null) {
            // 内置控制台客户端不是 OidcClientRegistrar 写下的，没有归属标记，也就没有可追加的声明
            return null;
        }
        try {
            return Long.valueOf(String.valueOf(raw).trim());
        } catch (NumberFormatException e) {
            log.warn("注册客户端 {} 的 {} 标记不是数字，本次不追加声明: {}",
                    client.getClientId(), OidcClientRegistrar.SETTING_APP_ID, raw);
            return null;
        }
    }
}

package com.nexusiam.auth.security;

import org.springframework.http.HttpMethod;
import org.springframework.util.AntPathMatcher;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * 管理 API 的「URL → 权限点」映射表，主过滤链上唯一的鉴权依据。
 *
 * <p>三级判定，命中即止：</p>
 * <ol>
 *   <li>{@code PATTERNS} 里的显式规则：既包含"登录即可访问"的自助路径（我的会话、我的设备、
 *       改自己的口令、待我审批的单子），也包含动作语义与 read/write/delete 不对齐的端点
 *       （{@code sync:run}、{@code role:grant}、{@code policy:publish}…）；</li>
 *   <li>其余路径按 {@code PREFIXES} 找到所属模块，再由 HTTP 方法映射成
 *       {@code 模块:read|write|delete}；</li>
 *   <li>两级都没命中即拒绝。新增控制器忘记登记时表现为 403 加一条 WARN，而不是静默放行 ——
 *       这是"默认安全（最小权限）"落到 URL 层的具体形式。</li>
 * </ol>
 *
 * <p>本表出现的每一个权限编码都必须是 {@code BuiltInCatalog} 已播种的权限点，
 * 否则除平台超管外没有任何角色能通过。</p>
 */
final class ApiAccessRules {

    private ApiAccessRules() {
    }

    enum Kind {
        /** 登录即可访问，可见范围由控制器按 currentUserId 自行收敛。 */
        ANY_AUTHENTICATED,
        /** 必须持有指定权限点。 */
        REQUIRE,
        /** 未登记的 API，拒绝。 */
        DENY
    }

    record Decision(Kind kind, String permission) {

        static final Decision ANY = new Decision(Kind.ANY_AUTHENTICATED, null);
        static final Decision DENIED = new Decision(Kind.DENY, null);

        static Decision require(String permission) {
            return new Decision(Kind.REQUIRE, permission);
        }
    }

    /** method 为 null 表示不限方法。 */
    private record PatternRule(String pattern, HttpMethod method, Decision decision) {

        boolean matches(String path, HttpMethod actual) {
            return (method == null || method.equals(actual)) && MATCHER.match(pattern, path);
        }
    }

    private static final AntPathMatcher MATCHER = new AntPathMatcher();
    private static final List<PatternRule> PATTERNS = new ArrayList<>();
    private static final List<Map.Entry<String, String>> PREFIXES = new ArrayList<>();

    static {
        // ---------- 自助路径：任何已登录主体 ----------
        any("/api/v1/auth/**");
        any("/api/v1/mfa/**");
        any("/api/v1/inbox/**");
        // 待办与审批动作按参与人收敛，服务层已校验申请人/审批人身份；
        // 若在这里要求 approval:*，直线经理就批不了自己名下的 JIT 申请
        any("/api/v1/approval-tasks/**");
        any("/api/v1/sessions/mine");
        any("/api/v1/sessions/mine/*");
        any("/api/v1/sessions/*/touch");
        any("/api/v1/sessions/effective-policy");
        any("/api/v1/sessions/logout-token/verify");
        any("/api/v1/devices/mine");
        any("/api/v1/devices/trust-current");
        // 逐台设备的「标记可信 / 取消可信」同样是自助动作：DeviceController 把校验委托给私有的
        // requireSelfOrAdmin，本人或租户管理员都放行。规则层若按前缀推成 device:write / device:delete，
        // 那道推导就成了合取里更严的一半 —— 普通员工连自己的设备都标不了可信，
        // 而这两个权限码只有安全管理员一类的角色才持有。放行不构成越权，控制器里的
        // requireSameTenant + requireSelfOrAdmin 才是唯一权威（与 /api/v1/sessions、
        // /api/v1/delegations/mine 同一个套路）。
        // 注意 GET /api/v1/devices/{id} 有同样的矛盾，但它没有自助调用方，而任何能匹配它的
        // 通配（/api/v1/devices/*）都会连带放开管理侧的 compliance-stats，所以刻意不动。
        any(HttpMethod.POST, "/api/v1/devices/*/trust");
        any(HttpMethod.DELETE, "/api/v1/devices/*/trust");
        // 查看与解除自己的上游账号关联是个人安全设置，不是管理动作；
        // 否则员工连「我的账号被绑了哪些第三方」都看不到，更谈不上自己解绑
        any(HttpMethod.GET, "/api/v1/user-links/mine");
        any(HttpMethod.DELETE, "/api/v1/user-links/mine/*");
        any("/api/v1/users/password/change");
        any("/api/v1/password-policies/effective");
        any("/api/v1/password-policies/validate");
        // JIT 临时权限是员工自助申请，不能要求 temp-perm:write；管理端点由控制器自行收口
        any(HttpMethod.GET, "/api/v1/temp-permissions/my");
        any(HttpMethod.GET, "/api/v1/temp-permissions/my/*");
        any(HttpMethod.POST, "/api/v1/temp-permissions");
        any(HttpMethod.POST, "/api/v1/temp-permissions/*/renew");
        any(HttpMethod.POST, "/api/v1/temp-permissions/*/withdraw");
        // 审查人（往往是直线经理）没有 review:* 也必须能处理自己名下的审查项
        any(HttpMethod.GET, "/api/v1/access-reviews/my-items");
        any(HttpMethod.GET, "/api/v1/access-reviews/my-items/count");
        any(HttpMethod.POST, "/api/v1/access-reviews/items/*/decision");
        // 委派由委派人自助发起，服务层按"是否本人"决定是否升级到 delegation:grant/revoke
        any(HttpMethod.GET, "/api/v1/delegations/mine");
        any(HttpMethod.GET, "/api/v1/delegations/agent/*");
        any(HttpMethod.POST, "/api/v1/delegations");
        any(HttpMethod.POST, "/api/v1/delegations/*/revoke");
        // 会话列表控制器按 isTenantAdmin 自我收敛：非管理员只能查到自己
        any(HttpMethod.GET, "/api/v1/sessions");
        // 令牌自助视图与自助撤回：服务层强制「用户 id 只从安全上下文取」，
        // 因此这里放行不构成越权。与 /api/v1/sessions、/api/v1/delegations/mine 同一个套路
        any(HttpMethod.GET, "/api/v1/oidc-tokens/mine");
        any(HttpMethod.POST, "/api/v1/oidc-tokens/mine/*/withdraw");
        // 字段目录只有字段名与中文名，没有任何用户数据，而消费方横跨品牌定制、身份源、
        // 应用与通知四个模块。按模块鉴权的话，只有品牌权限的管理员打开注册页配置
        // 会因为拿不到候选项而看到一个空下拉框，比不给下拉框更难查。
        any(HttpMethod.GET, "/api/v1/meta/**");
        // 身份源 REALTIME 同步的源侧入站回调。它不是自助路径，而是本表里唯一一个
        // 「调用方根本没有 IAM 主体」的端点：外部目录系统不可能持有角色，身份由请求体的
        // HMAC-SHA256 签名证明（SyncCallbackVerifier：±5 分钟时间戳窗口 + Redis nonce 去重 + fail-closed）。
        // 匿名可达那一半在 SecurityConfig.PUBLIC_PATHS 里，两处必须同时存在——permitAll 排在
        // access(apiPermissionManager) 之前，少了前者匿名调用方在过滤链就被 401；
        // 少了后者，一旦哪天把这条路径从匿名清单里挪走，它就会落到 DENY（/api/v1/sync/callback
        // 不匹配任何 module 前缀，注意不是 /api/v1/sync-jobs），已登录的管理员也调不通。
        // 放行不构成越权：这个端点只能给「ACTIVE 且 sync_mode=REALTIME」的源踢一次增量拉取，
        // 不修改任何配置，也不读取任何数据；权限判定全在 SyncCallbackService 里，不需要新权限点。
        any(HttpMethod.POST, "/api/v1/sync/callback/*");

        // ---------- 动作语义与 read/write/delete 不对齐的端点 ----------
        require(HttpMethod.POST, "/api/v1/one-time-tokens/issue", "user:reset-password");
        require(HttpMethod.POST, "/api/v1/users/import", "user:import");
        // 模板下载的表头必须与导入器认得的列一致，所以跟导入同权：
        // 只授了 user:import 的角色也要能拿到模板，否则它连正确的表头都无从得知
        require(HttpMethod.GET, "/api/v1/users/import-template", "user:import");
        require(HttpMethod.GET, "/api/v1/users/export", "user:export");
        require(HttpMethod.POST, "/api/v1/users/*/reset-password", "user:reset-password");
        // 重置某个用户的 MFA 因子归 mfa 模块，不归 user：服务台角色持有 mfa:reset，
        // 按前缀推成 user:write 会让「能改用户资料」自动带上「能拿掉别人的第二因子」。
        // 控制器里同样校验 mfa:reset，两层同码。
        require(HttpMethod.POST, "/api/v1/users/*/mfa/reset", "mfa:reset");
        // 导出与验链都是 GET，按前缀会推成 audit:read，而 AUDITOR 对每个模块天然持有 *:read，
        // 于是全局只读角色过了过滤链却被 AuditController 的 in-method 校验打回；
        // 只勾 audit:export 的角色则在过滤链就被挡。两层要不同的码即「与」门禁，
        // 单独勾选任一码都授予不了能力。显式登记成与控制器同一个码，两层合一。
        require(HttpMethod.GET, "/api/v1/audit/logs/export", "audit:export");
        require(HttpMethod.GET, "/api/v1/audit/chain/verify", "audit:verify");
        require(HttpMethod.POST, "/api/v1/keys/rotate", "key:rotate");
        require(HttpMethod.POST, "/api/v1/sync-jobs", "sync:run");
        require(HttpMethod.POST, "/api/v1/sync-jobs/dry-run", "sync:run");
        require(HttpMethod.POST, "/api/v1/sync-jobs/*/cancel", "sync:cancel");
        require(HttpMethod.POST, "/api/v1/identity-sources/test", "idsource:test");
        require(HttpMethod.POST, "/api/v1/identity-sources/*/test", "idsource:test");
        require(HttpMethod.POST, "/api/v1/upstream-idps/*/test", "upstream:test");
        require(HttpMethod.POST, "/api/v1/app-grants", "app:grant");
        require(HttpMethod.DELETE, "/api/v1/app-grants/*", "app:revoke");
        require(HttpMethod.POST, "/api/v1/subject-roles", "role:grant");
        require(HttpMethod.DELETE, "/api/v1/subject-roles", "role:revoke");
        require(HttpMethod.PUT, "/api/v1/roles/*/permissions", "role:bind");
        // 角色与权限点模块的写动作在控制器里另有一道 in-method 校验
        // （RoleController 要 role:create / role:update，PermissionController 要
        // permission:create / permission:update）。只靠下面的 module 前缀，POST/PUT/PATCH 会推导成
        // *:write，两层构成「与」门禁：只勾 create 的角色在规则层 403，只勾 write 的过了规则层
        // 又被 requirePermission 打回，单独勾选任一码都建不出角色。
        // 显式登记成与控制器同一个码，两层合一。
        // DELETE 与 PUT /roles/{id}/permissions 两层的码本来就相同，交给前缀与上面的 bind 规则即可。
        require(HttpMethod.POST, "/api/v1/roles", "role:create");
        require(HttpMethod.PUT, "/api/v1/roles/*", "role:update");
        require(HttpMethod.PATCH, "/api/v1/roles/*/status", "role:update");
        require(HttpMethod.POST, "/api/v1/permissions", "permission:create");
        require(HttpMethod.PUT, "/api/v1/permissions/*", "permission:update");
        require(HttpMethod.POST, "/api/v1/authz/decision", "authz:decide");
        require(HttpMethod.POST, "/api/v1/authz/decision/batch", "authz:decide");
        require(HttpMethod.POST, "/api/v1/policies/simulate", "authz:simulate");
        require(HttpMethod.POST, "/api/v1/policies/export", "policy:read");
        require(HttpMethod.POST, "/api/v1/policies/*/enable", "policy:publish");
        require(HttpMethod.POST, "/api/v1/policies/*/disable", "policy:publish");
        // 影子模式与停用同权：切到影子后策略退出决策链，影响面和 disable 一样。
        // 若按 policy:read 放行，只读角色（AUDITOR 对每个模块都有 *:read）就能把管控策略挂空再动手。
        require(HttpMethod.POST, "/api/v1/policies/*/dry-run", "policy:publish");
        require(HttpMethod.POST, "/api/v1/policies/*/rollback", "policy:rollback");
        // 终止他人会话是处置动作，不是删除资源
        require(HttpMethod.DELETE, "/api/v1/sessions/**", "session:revoke");
        require(HttpMethod.POST, "/api/v1/sessions/*/slo", "session:revoke");
        require(HttpMethod.DELETE, "/api/v1/sessions/user/*", "session:revoke");
        // 吊销令牌与撤回授权同意都是处置动作，不是删除资源：台账行要留着做审计与链路追踪
        require(HttpMethod.POST, "/api/v1/oidc-tokens/*/revoke", "oidc-token:revoke");
        require(HttpMethod.POST, "/api/v1/oidc-tokens/*/withdraw-consent", "oidc-token:revoke");
        require(HttpMethod.POST, "/api/v1/oidc-tokens/revoke-by-user", "oidc-token:revoke");
        require(HttpMethod.POST, "/api/v1/oidc-tokens/revoke-by-app", "oidc-token:revoke");
        // 回显令牌明文单列一个权限码，不挂在 read 上：拿到一个仍然有效的 Bearer 令牌
        // 就等于可以冒充该用户访问任意下游应用，而审计员是全局只读、按模块前缀天然持有 read
        require(HttpMethod.POST, "/api/v1/oidc-tokens/*/reveal", "oidc-token:reveal");
        // 按令牌值定位语义上是只读，但必须是 POST：令牌值放进查询串会进 Nginx 与容器的访问日志，
        // 那等于把一个仍然有效的 Bearer 令牌写进了日志文件。放请求体里不会。
        require(HttpMethod.POST, "/api/v1/oidc-tokens/locate", "oidc-token:read");
        // 发件日志的收件人回显同理：能看列表（notify:read）的人偶尔得看一条真实地址才能定位到人，
        // 而按前缀推导 POST 会变成 notify:write —— 那是在要求「为了读一个值先去拿改配置的权」。
        // 单条回显本身在服务层逐条写审计，所以这里不另外收窄权限码
        require(HttpMethod.POST, "/api/v1/msg-send-logs/*/reveal-recipient", "notify:read");
        require(HttpMethod.POST, "/api/v1/brand/publish", "brand:publish");
        require(HttpMethod.POST, "/api/v1/brand/rollback", "brand:publish");
        // 自建主题的发布 / 回滚 / 下架与品牌发布同一个权限码：都是「让一套观感对别人生效」。
        // 按前缀推出来的是 brand:write，那会让只有编辑权的岗位也能把主题推给所有租户。
        // 平台级与租户级的隔离不在这里，在 BrandThemeService#resolveScope
        require(HttpMethod.POST, "/api/v1/brand/themes/publish", "brand:publish");
        require(HttpMethod.POST, "/api/v1/brand/themes/rollback", "brand:publish");
        require(HttpMethod.POST, "/api/v1/brand/themes/unpublish", "brand:publish");
        require(HttpMethod.POST, "/api/v1/login-pages/*/publish", "login-page:publish");
        require(HttpMethod.POST, "/api/v1/login-pages/*/rollback", "login-page:write");
        require(HttpMethod.POST, "/api/v1/msg-templates/*/preview", "template:read");
        require(HttpMethod.POST, "/api/v1/msg-templates/*/test-send", "template:send-test");
        require(HttpMethod.POST, "/api/v1/api-keys/*/rotate", "api-key:rotate");
        require(HttpMethod.POST, "/api/v1/agents/*/suspend", "agent:suspend");
        require(HttpMethod.POST, "/api/v1/agents/*/resume", "agent:suspend");
        // 跃迁端点的权限码由动作决定而非 HTTP 方法：NhiAgentController 对
        // SUSPEND/RESUME/DECOMMISSION 要 agent:suspend，其余（SUBMIT_REVIEW/APPROVE/ACTIVATE/REVIEW）
        // 要 agent:write。按前缀推导一律是 agent:write，中止类动作会变成「agent:write 且
        // agent:suspend」的与门禁，只持有 agent:suspend 的岗位在过滤链就被挡，
        // 而同一能力经上面两个专用端点只需一个码。放行到控制器，由那段条件判断做唯一权威，
        // 与 /api/v1/delegations/*/revoke 交给服务层判定同一处理方式。
        any(HttpMethod.POST, "/api/v1/agents/*/transition");
        // JWT 直发是自助动作：能登录的人即可换到只代表他自己的令牌，与应用配置编辑权无关。
        // 不登记会被 /api/v1/apps 前缀推成 app:write，只有持有应用编辑权的人能给自己签发令牌，
        // 普通员工在过滤链就被挡。
        // 真正的权威在 JwtDirectTokenService：同租户查找 + 协议/状态检查 + AppAccessGuard 的授权模式判定。
        any(HttpMethod.POST, "/api/v1/apps/*/jwt");
        // 「我的应用」门户是自助视图：已登录用户应可见其有权访问的业务系统。
        // 不登记会被 /api/v1/apps 前缀推成 app:read，于是普通员工的面板恒空 ——
        // 而 app:read 是管理权限，给每个员工发一份等于把全租户的应用配置（含 clientId）交出去。
        // 权威在 AppPortalService：按归属租户取数 + 启用 + 门户可见 + AppAccessGuard 逐个判定，
        // 返回的 VO 里没有 clientId、没有协议参数、没有授权名单。
        any(HttpMethod.GET, "/api/v1/apps/mine");
        // 回收单个角色绑定是「改这个账号的授权」，不是「删这个账号」：DELETE 按前缀推出来的
        // *:delete 与控制器里检查的 *:write（NhiAgentController:188、NhiServiceAccountController:159）
        // 不同码，两层就成了与门禁。显式登记成控制器那个码，语义与「终止他人会话不是删除资源」一致。
        require(HttpMethod.DELETE, "/api/v1/agents/*/roles/*", "agent:write");
        require(HttpMethod.DELETE, "/api/v1/service-accounts/*/roles/*", "service-account:write");
        require(HttpMethod.POST, "/api/v1/agent-call-logs", "agent:invoke");
        require(HttpMethod.POST, "/api/v1/temp-permissions/*/cancel", "temp-perm:delete");
        require(HttpMethod.POST, "/api/v1/access-reviews/*/items/generate", "review:run");
        require(HttpMethod.POST, "/api/v1/access-reviews/*/overdue", "review:run");
        require(HttpMethod.POST, "/api/v1/access-reviews/overdue-sweep", "review:run");
        // 导出审查报告与「能看报告」不同权：按前缀推出来的是 review:write，而控制器里检查
        // review:export（AccessReviewController:155）。不登记就是两层不同码的与门禁——只拿到
        // review:export 的角色在过滤链就被挡住，前端按钮照这个码收口则恒 403。
        require(HttpMethod.POST, "/api/v1/access-reviews/*/export", "review:export");
        require(HttpMethod.POST, "/api/v1/delegations/revoke-all", "delegation:revoke");
        // 确认告警是「我接管了」的处置动作，与「改告警配置」不同权，故单列
        require(HttpMethod.POST, "/api/v1/alerts/*/acknowledge", "alert:acknowledge");
        // 试连是诊断动作，不该和「能改存储配置」同权
        require(HttpMethod.POST, "/api/v1/storage/test", "storage:test");
        // 指标与环境端点只对平台运维开放：/actuator/health、/actuator/info 已在匿名放行清单里
        require(null, "/actuator/**", "system:read");

        // ---------- URL 前缀 → 权限模块（长前缀优先匹配） ----------
        module("/api/v1/tenants/federations", "federation");
        module("/api/v1/tenants", "tenant");
        module("/api/v1/orgs", "org");
        module("/api/v1/users", "user");
        module("/api/v1/user-groups", "group");
        module("/api/v1/user-attr-schemas", "attr");
        module("/api/v1/invitations", "invitation");
        module("/api/v1/password-policies", "user");
        module("/api/v1/identity-sources", "idsource");
        module("/api/v1/sync-jobs", "sync");
        module("/api/v1/apps", "app");
        module("/api/v1/app-grants", "app");
        module("/api/v1/open-apis", "openapi");
        module("/api/v1/keys", "key");
        module("/api/v1/saml-sps", "sso");
        module("/api/v1/cas-services", "sso");
        module("/api/v1/proxy-routes", "sso");
        module("/api/v1/protocol-bridges", "sso");
        module("/api/v1/upstream-idps", "upstream");
        module("/api/v1/user-links", "upstream");
        module("/api/v1/roles", "role");
        module("/api/v1/subject-roles", "role");
        module("/api/v1/permissions", "permission");
        module("/api/v1/policies", "policy");
        module("/api/v1/authz", "authz");
        module("/api/v1/sessions", "session");
        module("/api/v1/oidc-tokens", "oidc-token");
        module("/api/v1/session-policies", "session");
        module("/api/v1/mfa-policies", "mfa");
        module("/api/v1/devices", "device");
        module("/api/v1/risk", "risk");
        module("/api/v1/audit", "audit");
        module("/api/v1/ueba", "ueba");
        module("/api/v1/alerts", "alert");
        module("/api/v1/service-accounts", "service-account");
        module("/api/v1/api-keys", "api-key");
        module("/api/v1/agents", "agent");
        module("/api/v1/agent-call-logs", "agent");
        module("/api/v1/delegations", "delegation");
        module("/api/v1/approval-flows", "approval");
        module("/api/v1/approval-tasks", "approval");
        module("/api/v1/access-reviews", "review");
        module("/api/v1/temp-permissions", "temp-perm");
        module("/api/v1/brand", "brand");
        module("/api/v1/login-pages", "login-page");
        module("/api/v1/custom-domains", "custom-domain");
        module("/api/v1/msg-templates", "template");
        module("/api/v1/msg-send-logs", "notify");
        module("/api/v1/mail-configs", "mail");
        module("/api/v1/sms-configs", "sms");
        module("/api/v1/assets", "asset");
        module("/api/v1/storage", "storage");
        module("/api/v1/webhooks", "webhook");
        module("/api/v1/system-configs", "system");
        module("/api/v1/i18n", "i18n");

        // /api/v1/tenants/federations 与 /api/v1/tenants 同时命中时必须取前者
        PREFIXES.sort(Comparator.comparingInt((Map.Entry<String, String> entry) -> entry.getKey().length()).reversed());
    }

    private static void any(String pattern) {
        any(null, pattern);
    }

    private static void any(HttpMethod method, String pattern) {
        PATTERNS.add(new PatternRule(pattern, method, Decision.ANY));
    }

    private static void require(HttpMethod method, String pattern, String permission) {
        PATTERNS.add(new PatternRule(pattern, method, Decision.require(permission)));
    }

    private static void module(String prefix, String module) {
        PREFIXES.add(Map.entry(prefix, module));
    }

    static Decision decide(String path, HttpMethod method) {
        for (PatternRule rule : PATTERNS) {
            if (rule.matches(path, method)) {
                return rule.decision();
            }
        }
        String module = moduleOf(path);
        String action = module == null ? null : actionOf(method);
        return action == null ? Decision.DENIED : Decision.require(module + ":" + action);
    }

    private static String moduleOf(String path) {
        for (Map.Entry<String, String> entry : PREFIXES) {
            String prefix = entry.getKey();
            if (path.equals(prefix) || path.startsWith(prefix + "/")) {
                return entry.getValue();
            }
        }
        return null;
    }

    private static String actionOf(HttpMethod method) {
        if (HttpMethod.GET.equals(method) || HttpMethod.HEAD.equals(method)) {
            return "read";
        }
        if (HttpMethod.DELETE.equals(method)) {
            return "delete";
        }
        if (HttpMethod.POST.equals(method) || HttpMethod.PUT.equals(method) || HttpMethod.PATCH.equals(method)) {
            return "write";
        }
        return null;
    }
}

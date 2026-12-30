package com.nexusiam.auth.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 扫描每一个控制器，断言「规则层要求的码」与「控制器里 in-method 要求的码」不漂移。
 *
 * <p>鉴权有两层：{@code ApiPermissionAuthorizationManager} 按 {@link ApiAccessRules}
 * 在进控制器之前判一次，控制器里再 {@code SecurityUtils.requirePermission(...)} 判一次。
 * 两层要求<b>不同</b>的码时，生效要求是两者的<b>合取</b>，单独勾选任一个都不授予能力，
 * 而权限点树与前端按钮的 gate 都只表达一个码。三种表现：</p>
 *
 * <ul>
 *   <li>只勾选控制器那个码的角色：在规则层即 403，到不了控制器，日志里只有「权限不足」；</li>
 *   <li>只勾选规则层那个码的角色：通过规则层，被 {@code requirePermission} 拒绝；</li>
 *   <li>前端按钮 gate 只能按一个码收口，因此要么恒 403，要么对真正有权的主体隐藏该能力。</li>
 * </ul>
 *
 * <p>这类缺陷无法靠人工核对发现：全仓约 70 处 in-method 校验里有 40 处用的是字符串常量
 * （{@code PERMISSION}、{@code PERM_WRITE}、{@code READ/WRITE/DELETE}），
 * grep {@code requirePermission("字面量")} 会全部漏掉，{@code SigningKeyController} 即属此类。
 * 因此这里直接扫描源码：解析类级 {@code @RequestMapping} 基路径、
 * 每个方法级映射注解、方法体里的 {@code requirePermission} 实参（含把 {@code static final String}
 * 常量解析回字面量），再用 {@code ApiAccessRules.decide} 逐条比对。</p>
 *
 * <p>判据：</p>
 * <ul>
 *   <li>规则层 REQUIRE + 方法体里恰好一个码 ⇒ <b>必须相等</b>；</li>
 *   <li>规则层 REQUIRE + 方法体里两个以上不同的码 ⇒ 合取门禁，<b>报告</b>；</li>
 *   <li>规则层 ANY_AUTHENTICATED ⇒ 放行：in-method 校验就是唯一权威，这正是收敛后的期望形态
 *       （先例：{@code /api/v1/delegations/*}{@code /revoke} 交服务层判「是否本人」）；</li>
 *   <li>规则层 DENY ⇒ 未登记的 API，除平台超管外恒 403，<b>报告</b>；</li>
 *   <li>方法体里没有 {@code requirePermission} ⇒ 只有规则层这一道，无法比较，跳过。</li>
 * </ul>
 *
 * <p>扫描不到的形态只有一种，且刻意不推断：把校验委托给私有辅助方法的端点
 * （{@code NhiAgentController.transition} 调 {@code requireTransitionPermission(action)}，
 * 码由请求体里的 action 决定）。这类端点的方法体里没有 {@code requirePermission} 字面量，
 * 会被当作「只有一道」跳过，因此它们<b>必须</b>在规则层登记成 {@code any(...)}，
 * 否则辅助方法里那道即成为合取的第二半。{@link #delegatedChecksMustNotSitBehindARequireRule}
 * 单独断言这一条。</p>
 */
class ApiAccessRulesControllerAgreementTest {

    /** 只有这个前缀下的端点归 {@code ApiAccessRules} 管；协议端点与 SCIM 各有自己的鉴权。 */
    private static final String MANAGED_PREFIX = "/api/v1/";

    private static final Pattern CLASS_BASE = Pattern.compile("@RequestMapping\\(\\s*\"([^\"]+)\"\\s*\\)");
    private static final Pattern CONSTANT = Pattern.compile("static final String ([A-Za-z_][A-Za-z0-9_]*)\\s*=\\s*\"([^\"]*)\"");
    private static final Pattern METHOD_MAPPING = Pattern.compile(
            "@(Get|Post|Put|Patch|Delete)Mapping(?:\\(\\s*(?:value\\s*=\\s*)?\\{?\\s*\"([^\"]*)\")?");
    private static final Pattern REQUIRE = Pattern.compile(
            "requirePermission\\(\\s*(?:\"([^\"]+)\"|([A-Za-z_][A-Za-z0-9_.]*))\\s*\\)");
    private static final Pattern PATH_VARIABLE = Pattern.compile("\\{[^/}]*}");

    /**
     * 方法体里出现两个以上不同的码、但语义上确实是「按分支各要一个」的端点。
     *
     * <p>登记在这里等于宣称：这个合取是设计意图，两个码都真的需要。加新条目必须写清为什么
     * 一个码表达不了，否则就是在给缺陷发通行证。</p>
     */
    private static final Map<String, String> SANCTIONED_CONJUNCTIONS = Map.of();

    @Test
    @DisplayName("每个控制器的 in-method 校验码与 ApiAccessRules 推导出的码逐条一致")
    void everyInMethodCheckAgreesWithTheRulesLayer() throws IOException {
        List<String> problems = new ArrayList<>();
        List<String> unresolved = new ArrayList<>();
        int compared = 0;

        for (Path file : controllers()) {
            String source = Files.readString(file, StandardCharsets.UTF_8);
            Matcher base = CLASS_BASE.matcher(source);
            if (!base.find()) {
                continue;
            }
            String basePath = base.group(1);
            if (!basePath.startsWith(MANAGED_PREFIX)) {
                continue;
            }

            Map<String, String> constants = constantsOf(source);
            String masked = maskLiteralsAndComments(source);

            Matcher mapping = METHOD_MAPPING.matcher(source);
            while (mapping.find()) {
                HttpMethod method = HttpMethod.valueOf(mapping.group(1).toUpperCase());
                String path = concrete(basePath + nullToEmpty(mapping.group(2)));
                int bodyStart = bodyStart(masked, mapping.end());
                if (bodyStart < 0) {
                    problems.add(file.getFileName() + " " + method + " " + path + "：找不到方法体，扫描器该修了");
                    continue;
                }
                int bodyEnd = bodyEnd(masked, bodyStart);
                Set<String> codes = new LinkedHashSet<>();
                Matcher require = REQUIRE.matcher(source.substring(bodyStart, bodyEnd));
                while (require.find()) {
                    if (require.group(1) != null) {
                        codes.add(require.group(1));
                    } else {
                        String constant = require.group(2);
                        String value = constants.get(constant.contains(".")
                                ? constant.substring(constant.lastIndexOf('.') + 1) : constant);
                        if (value == null) {
                            unresolved.add(file.getFileName() + " " + method + " " + path + " → " + constant);
                        } else {
                            codes.add(value);
                        }
                    }
                }
                if (codes.isEmpty()) {
                    continue;
                }
                compared++;

                ApiAccessRules.Decision decision = ApiAccessRules.decide(path, method);
                switch (decision.kind()) {
                    case REQUIRE -> {
                        if (codes.size() == 1) {
                            String expected = codes.iterator().next();
                            if (!expected.equals(decision.permission())) {
                                problems.add(file.getFileName() + " " + method + " " + path
                                        + "：规则层要 " + decision.permission() + "，控制器要 " + expected
                                        + " ⇒ 两个码单独勾选都授予不了任何能力");
                            }
                        } else if (!SANCTIONED_CONJUNCTIONS.containsKey(method + " " + path)) {
                            problems.add(file.getFileName() + " " + method + " " + path
                                    + "：规则层要 " + decision.permission() + "，控制器按分支要 " + codes
                                    + " ⇒ 合取门禁；要么在 ApiAccessRules 里登记成 any(...) 让控制器做唯一权威，"
                                    + "要么把分支拆成各自单码的端点");
                        }
                    }
                    case DENY -> problems.add(file.getFileName() + " " + method + " " + path
                            + "：规则层 DENY（既没有 PATTERNS 条目也没有 module 前缀），除平台超管外恒 403");
                    case ANY_AUTHENTICATED -> {
                        // 规则层放行、控制器里判：单层权威，正是收敛后的期望形态
                    }
                }
            }
        }

        assertTrue(compared > 60, "只比对了 " + compared + " 个端点，扫描器已无法匹配源码结构");
        assertTrue(unresolved.isEmpty(), "这些 in-method 校验的码解析不出来，请补进扫描器或改成字面量：\n"
                + String.join("\n", unresolved));
        assertTrue(problems.isEmpty(), "两层鉴权不同码（共 " + problems.size() + " 处）：\n"
                + String.join("\n", problems));
    }

    @Test
    @DisplayName("把校验委托给私有方法的端点必须在规则层登记成 any(...)，否则那道委托就是合取的第二半")
    void delegatedChecksMustNotSitBehindARequireRule() {
        // NhiAgentController.transition 的码由请求体里的 action 决定（SUSPEND/RESUME/DECOMMISSION
        // 要 agent:suspend，其余要 agent:write），扫描器看不见它，规则层若按前缀推成 agent:write，
        // 中止类动作即成为「agent:write 且 agent:suspend」，而同一个能力经专用端点 /suspend、/resume
        // 只需要 agent:suspend 一个码。前端 AgentsPage 的按钮 gate 也正是按这套单码语义收口的。
        assertEquals(ApiAccessRules.Kind.ANY_AUTHENTICATED,
                ApiAccessRules.decide("/api/v1/agents/7/transition", HttpMethod.POST).kind());
        // 专用端点仍各自单码
        assertEquals("agent:suspend",
                ApiAccessRules.decide("/api/v1/agents/7/suspend", HttpMethod.POST).permission());
        assertEquals("agent:suspend",
                ApiAccessRules.decide("/api/v1/agents/7/resume", HttpMethod.POST).permission());
    }

    @Test
    @DisplayName("本次收敛的五组端点：两层同码")
    void theCollapsedEndpointsAgree() {
        // AppController:99 —— 从前是 app:write 对 app:delete，而 AppsPage 的删除按钮按 app:delete 收口
        assertEquals("app:delete", ApiAccessRules.decide("/api/v1/apps/7", HttpMethod.DELETE).permission());
        // SigningKeyController:62/:69 —— 从前两处都写 key:write
        assertEquals("key:rotate", ApiAccessRules.decide("/api/v1/keys/rotate", HttpMethod.POST).permission());
        assertEquals("key:delete", ApiAccessRules.decide("/api/v1/keys/7", HttpMethod.DELETE).permission());
        // 回收单个角色绑定是「改这个账号的授权」，不是「删这个账号」：两个控制器都检查 *:write
        assertEquals("agent:write", ApiAccessRules.decide("/api/v1/agents/7/roles/3", HttpMethod.DELETE).permission());
        assertEquals("service-account:write",
                ApiAccessRules.decide("/api/v1/service-accounts/7/roles/3", HttpMethod.DELETE).permission());
        // AuditController:82/:135 —— GET 按前缀推出来的是 audit:read，而 AUDITOR 天然持有每个模块的 read
        assertEquals("audit:export", ApiAccessRules.decide("/api/v1/audit/logs/export", HttpMethod.GET).permission());
        assertEquals("audit:verify", ApiAccessRules.decide("/api/v1/audit/chain/verify", HttpMethod.GET).permission());
    }

    @Test
    @DisplayName("同前缀下的其余端点没有被新登记的规则误伤")
    void neighbouringEndpointsAreUnaffected() {
        // /api/v1/agents/*/roles/* 只匹配到角色绑定这一层，AntPathMatcher 的 * 不跨 /
        assertEquals("agent:write", ApiAccessRules.decide("/api/v1/agents/7/roles", HttpMethod.POST).permission());
        assertEquals("agent:delete", ApiAccessRules.decide("/api/v1/agents/7", HttpMethod.DELETE).permission());
        assertEquals("agent:read", ApiAccessRules.decide("/api/v1/agents/7/roles", HttpMethod.GET).permission());
        assertEquals("service-account:delete",
                ApiAccessRules.decide("/api/v1/service-accounts/7", HttpMethod.DELETE).permission());
        assertEquals("service-account:write",
                ApiAccessRules.decide("/api/v1/service-accounts/7/roles", HttpMethod.POST).permission());
        // 审计的普通读端点仍走前缀推导
        assertEquals("audit:read", ApiAccessRules.decide("/api/v1/audit/logs", HttpMethod.GET).permission());
        assertEquals("audit:read", ApiAccessRules.decide("/api/v1/audit/logs/7", HttpMethod.GET).permission());
        assertEquals("audit:read", ApiAccessRules.decide("/api/v1/audit/stats", HttpMethod.GET).permission());
        // /api/v1/apps/{id} 的写端点仍是 app:write
        assertEquals("app:write", ApiAccessRules.decide("/api/v1/apps", HttpMethod.POST).permission());
        assertEquals("app:write", ApiAccessRules.decide("/api/v1/apps/7", HttpMethod.PUT).permission());
        assertEquals("app:write", ApiAccessRules.decide("/api/v1/apps/7/status", HttpMethod.PATCH).permission());
    }

    @Test
    @DisplayName("设备可信标记是自助动作：规则层不许按前缀推成 device:write 把本人挡在门外")
    void selfServiceDeviceTrustIsNotBlockedByTheRulesLayer() {
        // DeviceController.trust / untrust 把校验委托给私有的 requireSelfOrAdmin（本人或租户管理员），
        // 扫描器看不见委托，于是前缀推导出来的 device:write / device:delete 成了合取里更严的一半 ——
        // 而这两个码只有 BuiltInCatalog 里那两组管理员角色持有，普通员工无法访问自己的设备。
        assertEquals(ApiAccessRules.Kind.ANY_AUTHENTICATED,
                ApiAccessRules.decide("/api/v1/devices/7/trust", HttpMethod.POST).kind(),
                () -> "标记自己的设备可信这条能力死了：规则层回落成前缀推导的 device:write，"
                        + "而该码只有管理员类角色持有，普通员工在进控制器之前就被 403 —— "
                        + "尽管 DeviceController.requireSelfOrAdmin 本来就放行本人。请补回 "
                        + "any(POST, \"/api/v1/devices/*/trust\")");
        assertEquals(ApiAccessRules.Kind.ANY_AUTHENTICATED,
                ApiAccessRules.decide("/api/v1/devices/7/trust", HttpMethod.DELETE).kind(),
                () -> "解除自己设备的可信标记同样死了：规则层回落成前缀推导的 device:delete。"
                        + "请补回 any(DELETE, \"/api/v1/devices/*/trust\")");
        // 已有的两条自助规则保持不变
        assertEquals(ApiAccessRules.Kind.ANY_AUTHENTICATED,
                ApiAccessRules.decide("/api/v1/devices/mine", HttpMethod.GET).kind());
        assertEquals(ApiAccessRules.Kind.ANY_AUTHENTICATED,
                ApiAccessRules.decide("/api/v1/devices/trust-current", HttpMethod.POST).kind());
    }

    @Test
    @DisplayName("同前缀下的管理侧设备端点没有被新登记的通配误伤")
    void adminSideDeviceEndpointsAreUnaffected() {
        // /api/v1/devices/*/trust 只匹配到 trust 这一层，AntPathMatcher 的 * 不跨 /
        assertEquals("device:write", ApiAccessRules.decide("/api/v1/devices/7/block", HttpMethod.POST).permission());
        assertEquals("device:delete", ApiAccessRules.decide("/api/v1/devices/7/block", HttpMethod.DELETE).permission());
        assertEquals("device:write",
                ApiAccessRules.decide("/api/v1/devices/7/compliance", HttpMethod.PUT).permission());
        // 列表、统计与详情仍走前缀推导：这三个端点的控制器侧校验（requireAdmin / requireSelfOrAdmin）
        // 都比前缀推导出来的码更严或与之相容，合取不会削减任何能力
        assertEquals("device:read", ApiAccessRules.decide("/api/v1/devices", HttpMethod.GET).permission());
        assertEquals("device:read",
                ApiAccessRules.decide("/api/v1/devices/compliance-stats", HttpMethod.GET).permission());
        assertEquals("device:read", ApiAccessRules.decide("/api/v1/devices/7", HttpMethod.GET).permission());
    }

    @Test
    @DisplayName("JWT 直发是自助动作：规则层不许按前缀推成 app:write，把普通员工挡在门外")
    void selfServiceJwtIsNotBlockedByTheRulesLayer() {
        // AppController.issueJwt 刻意不挂权限码：能登录的人就能换一张只代表他自己的令牌，
        // 唯一权威在 JwtDirectTokenService（同租户查找 + 主体同租户 + 协议/状态 + 授权模式）。
        // 删掉 any(POST, /api/v1/apps/*/jwt) 这条登记，规则层就回落成 app:write，
        // 而该码只有管理员类角色持有，与 devices/*/trust 是同一类问题。
        assertEquals(ApiAccessRules.Kind.ANY_AUTHENTICATED,
                ApiAccessRules.decide("/api/v1/apps/crm-api/jwt", HttpMethod.POST).kind(),
                "JWT 直发又被规则层按 app:write 拦住了：普通员工永远拿不到这个码，"
                        + "请补回 any(POST, \"/api/v1/apps/*/jwt\")");
        // 同前缀的管理写仍然是 app:write：这条通配不跨 /，也不覆盖 /apps/{id} 与密钥轮换
        assertEquals("app:write", ApiAccessRules.decide("/api/v1/apps", HttpMethod.POST).permission());
        assertEquals("app:write", ApiAccessRules.decide("/api/v1/apps/7", HttpMethod.PUT).permission());
        assertEquals("app:write",
                ApiAccessRules.decide("/api/v1/apps/7/secret/rotate", HttpMethod.POST).permission());
    }

    @Test
    @DisplayName("源侧入站回调：三道闸门同时放行才算通，且通配不许溢到邻近的同步端点")
    void anonymousSyncCallbackIsOpenInEveryGateAndNothingElse() {
        // 这个端点的调用方是外部目录系统，没有 IAM 主体，因此它不该有任何权限点：
        // 规则层登记成 any(POST, ...)，身份由 SyncCallbackVerifier 的 HMAC 签名证明。
        ApiAccessRules.Decision callback = ApiAccessRules.decide("/api/v1/sync/callback/7", HttpMethod.POST);
        assertEquals(ApiAccessRules.Kind.ANY_AUTHENTICATED, callback.kind(),
                "少了这条登记，路径会落到 DENY（/api/v1/sync/callback 不匹配任何 module 前缀），"
                        + "REALTIME 身份源的回调就永远打不进来");
        assertNull(callback.permission(), "any(...) 不携带权限点，也不该为它新增权限点");

        // 两层 AND 门禁的另一半：permitAll 排在 access(apiPermissionManager) 之前，
        // 匿名调用方少了 PUBLIC_PATHS 这一条会在过滤链就被 401，根本到不了规则层
        assertTrue(SecurityConfig.publicPaths().contains("/api/v1/sync/callback/*"),
                "SecurityConfig.PUBLIC_PATHS 必须放行同一条路径，否则匿名回调在过滤链就被拦掉");
        // 第三道：机器对机器的 POST 拿不到 CSRF Cookie 的一次完整往返，防伪造靠的是请求体签名。
        // 少了这一条，外部投递一律 403，功能同样是「配了但不生效」
        assertTrue(csrfIgnored().contains("/api/v1/sync/callback/*"),
                "CSRF_IGNORED 必须豁免同一条路径，否则源侧 POST 恒 403");

        // 只开 POST 这一段：其余动词与更深的路径都没有登记，也没有 module 前缀可推导 ⇒ DENY
        assertEquals(ApiAccessRules.Kind.DENY,
                ApiAccessRules.decide("/api/v1/sync/callback/7", HttpMethod.GET).kind());
        assertEquals(ApiAccessRules.Kind.DENY,
                ApiAccessRules.decide("/api/v1/sync/callback/7", HttpMethod.DELETE).kind());
        assertEquals(ApiAccessRules.Kind.DENY,
                ApiAccessRules.decide("/api/v1/sync/callback/7", HttpMethod.PUT).kind());
        assertEquals(ApiAccessRules.Kind.DENY,
                ApiAccessRules.decide("/api/v1/sync/callback/7/extra", HttpMethod.POST).kind());
        assertEquals(ApiAccessRules.Kind.DENY,
                ApiAccessRules.decide("/api/v1/sync/callback", HttpMethod.POST).kind());

        // AntPathMatcher 的 * 不跨 /，而且这条路径与 /api/v1/sync-jobs 是两个不同的前缀：
        // 匿名放行不得同时开放「触发同步」「取消任务」「改身份源」这些需要权限点的能力
        assertEquals("sync:run", ApiAccessRules.decide("/api/v1/sync-jobs", HttpMethod.POST).permission());
        assertEquals("sync:run", ApiAccessRules.decide("/api/v1/sync-jobs/dry-run", HttpMethod.POST).permission());
        assertEquals("sync:cancel", ApiAccessRules.decide("/api/v1/sync-jobs/7/cancel", HttpMethod.POST).permission());
        assertEquals("sync:read", ApiAccessRules.decide("/api/v1/sync-jobs", HttpMethod.GET).permission());
        assertEquals("sync:read", ApiAccessRules.decide("/api/v1/sync-jobs/7", HttpMethod.GET).permission());
        assertEquals("idsource:write",
                ApiAccessRules.decide("/api/v1/identity-sources", HttpMethod.POST).permission());
        assertEquals("idsource:write",
                ApiAccessRules.decide("/api/v1/identity-sources/7", HttpMethod.PUT).permission());
        assertEquals("idsource:test",
                ApiAccessRules.decide("/api/v1/identity-sources/7/test", HttpMethod.POST).permission());
        assertFalse(SecurityConfig.publicPaths().contains("/api/v1/sync-jobs/**"),
                "同步管理端点必须留在登录与权限点之后");
    }

    // ============================== 扫描辅助 ==============================

    /** {@code CSRF_IGNORED} 是私有的静态清单，没有对外访问器；测试同包，直接读字段即可。 */
    private static List<String> csrfIgnored() {
        String[] patterns = (String[]) ReflectionTestUtils.getField(SecurityConfig.class, "CSRF_IGNORED");
        return List.of(patterns);
    }

    private static List<Path> controllers() throws IOException {
        Path root = sourceRoot();
        try (Stream<Path> stream = Files.walk(root)) {
            return stream.filter(Files::isRegularFile)
                    .filter(path -> path.getFileName().toString().endsWith("Controller.java"))
                    .sorted()
                    .toList();
        }
    }

    /**
     * 从测试的工作目录往上找 {@code src/main/java/com/nexusiam}。
     *
     * <p>surefire 的工作目录就是本模块根目录，正常情况下第一次就命中；
     * 往上找几层是为了在 IDE 里把工作目录设成仓库根时也能跑。</p>
     */
    private static Path sourceRoot() {
        String relative = "src/main/java/com/nexusiam";
        Path dir = Path.of("").toAbsolutePath();
        for (int depth = 0; depth < 6 && dir != null; depth++, dir = dir.getParent()) {
            Path candidate = dir.resolve(relative);
            if (Files.isDirectory(candidate)) {
                return candidate;
            }
        }
        throw new AssertionError("找不到 " + relative + "，扫描式断言无法进行");
    }

    private static Map<String, String> constantsOf(String source) {
        Map<String, String> constants = new LinkedHashMap<>();
        Matcher matcher = CONSTANT.matcher(source);
        while (matcher.find()) {
            constants.put(matcher.group(1), matcher.group(2));
        }
        return constants;
    }

    /** 把 {@code {id}} 换成一个具体值：AntPathMatcher 的 {@code *} 只匹配一个路径段。 */
    private static String concrete(String path) {
        return PATH_VARIABLE.matcher(path).replaceAll("7");
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }

    /** 方法签名的收尾 {@code )} 之后那个 {@code {} 的位置；找不到返回 -1。 */
    private static int bodyStart(String masked, int from) {
        Matcher matcher = Pattern.compile("\\)\\s*\\{").matcher(masked);
        return matcher.find(from) ? matcher.end() - 1 : -1;
    }

    /** 从 {@code start}（指向 {@code {}）开始按深度配对，返回配对的 {@code }} 的下标。 */
    private static int bodyEnd(String masked, int start) {
        int depth = 0;
        for (int i = start; i < masked.length(); i++) {
            char c = masked.charAt(i);
            if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0) {
                    return i;
                }
            }
        }
        return masked.length();
    }

    /**
     * 把注释与字符串/字符字面量的<b>内容</b>换成空格，长度与偏移量原样保留。
     *
     * <p>只为按深度配对花括号服务：消息文本里的 {@code {}、} 占位符与注释里的示例代码
     * 都会把裸的配对算错。原文仍用于提取字面量，两边偏移量一致，所以可以混用。</p>
     */
    private static String maskLiteralsAndComments(String source) {
        char[] out = source.toCharArray();
        int i = 0;
        while (i < out.length) {
            char c = out[i];
            if (c == '/' && i + 1 < out.length && out[i + 1] == '/') {
                while (i < out.length && out[i] != '\n') {
                    out[i++] = ' ';
                }
            } else if (c == '/' && i + 1 < out.length && out[i + 1] == '*') {
                out[i++] = ' ';
                out[i++] = ' ';
                while (i < out.length && !(out[i] == '*' && i + 1 < out.length && out[i + 1] == '/')) {
                    if (out[i] != '\n') {
                        out[i] = ' ';
                    }
                    i++;
                }
                if (i < out.length) {
                    out[i++] = ' ';
                    out[i++] = ' ';
                }
            } else if (c == '"' || c == '\'') {
                char quote = c;
                i++;
                while (i < out.length && out[i] != quote) {
                    if (out[i] == '\\') {
                        out[i] = ' ';
                        i++;
                        if (i < out.length && out[i] != '\n') {
                            out[i] = ' ';
                        }
                    } else if (out[i] != '\n') {
                        out[i] = ' ';
                    }
                    i++;
                }
                i++;
            } else {
                i++;
            }
        }
        return new String(out);
    }
}

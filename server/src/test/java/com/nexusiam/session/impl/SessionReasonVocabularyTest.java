package com.nexusiam.session.impl;

import com.nexusiam.auth.AuthController;
import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.session.impl.entity.SessionEntity;
import com.nexusiam.session.spi.SessionPort;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 固定「{@code nxi_session.logout_reason} 的词表」与「所有写入它的调用方」保持一致。
 *
 * <p>该列是运维判断会话终止原因的<b>唯一</b>依据。缺陷形态不是异常，而是静默改写：
 * {@code SessionService.normalizeReason} 的 {@code default} 分支对词表外的值一律回落成 {@code USER}
 * 且不记录日志，于是调用方自行定义的字面量——{@code SAML_SLO}、{@code CAS_LOGOUT}、
 * {@code CAS_RENEW}、{@code CAS_TENANT_SWITCH}、{@code USER_LOGOUT}、{@code "ALERT:<告警号>"}——
 * 全部被记成用户自助登出。其中最严重的一条是 UEBA 自动终止失陷账号的会话，
 * 在审计里显示为用户自助登出。</p>
 *
 * <p>根因是<b>可见性</b>：词表必须完整发布在 {@link SessionPort} 上。
 * {@code auth}、{@code sso.saml}、{@code sso.cas}、{@code ueba} 四个包的调用方只依赖 SPI，
 * 编译期看不到 {@code session.impl} 中 {@code SessionEntity} 的常量，词表分散时只能自行定义字面量。
 * 因此本测试除固定 {@code normalizeReason} 的行为外，还用两道源码扫描禁止自造字面量。</p>
 *
 * <p>两道扫描互补：词表外的原因只可能以两种形态出现——直接写在调用点上（扫描 B 覆盖），
 * 或写成某个会话相关文件里的常量（扫描 A 覆盖）。扫描 A 的文件判定刻意包含 {@code LoginOrchestrator}，
 * 因为 {@code AuthController} 与 {@code OidcLogoutResponseHandler} 经它间接下线；
 * 由此<b>任何含扫描 B 调用点的文件必然也落在扫描 A 的范围内</b>，两道扫描无覆盖缺口。</p>
 *
 * <p>刻意<b>不</b>扫控制台的 {@code LOGOUT_REASON_TEXT} 标签表：那会使后端构建依赖前端目录树，
 * 单独构建 server 模块时必然失败。前端侧的保障是该表对未知键<b>原样回落</b>而不是留空——
 * 后端新增原因而前端缺少标签时，管理员看到英文枚举，不会看到整列空白。</p>
 */
class SessionReasonVocabularyTest {

    /**
     * 会话相关源码里任何名字含 {@code REASON} 的字符串常量声明。
     *
     * <p>逐行扫描并跳过以 {@code *}、{@code //}、{@code /*} 开头的行，而不是整体做字符级注释剥离：
     * 全仓有 16 个文件使用 {@code """} 文本块（含 {@code session/impl/mapper/SessionMapper.java}），
     * 字符级剥离器会把文本块正文一并当作注释移除，扫描结果与源码错位。</p>
     */
    private static final Pattern REASON_CONSTANT =
            Pattern.compile("String\\s+([A-Za-z0-9_]*REASON[A-Za-z0-9_]*)\\s*=\\s*\"([^\"]*)\"");

    /**
     * 携带「下线原因」进入会话模块的调用点。
     *
     * <p>接收者白名单由穷举得到。全仓 {@code revokeAllOfUser}/{@code singleLogout}/
     * {@code singleLogoutDetail}/{@code logout} 的接收者只有这些，其中三类<b>刻意排除</b>：</p>
     * <ul>
     *   <li>{@code SessionService:409} 的 {@code port.revokeAllOfUser(...)}——接收者是
     *       {@code TokenRevocationPort}，方法同名而语义不同，第三个实参是 {@code SOURCE_SESSION_LINKED}，
     *       第五个是中文说明字符串，纳入即误报；</li>
     *   <li>{@code singleLogoutService.logout(tenantId, sessionId, subject, userId, targets)}——五个实参，
     *       不含原因；其排除依据是接收者名不在白名单里，与实参个数无关；</li>
     *   <li>{@code protocolService.logout(request, response)}——两个实参，原因在 {@code CasProtocolService} 内部决定。</li>
     * </ul>
     * <p>方法名交替式按最长优先排列：{@code revoke} 排在 {@code revokeAllOfUser} 之前时，
     * 正则会先匹配 {@code revoke} 再在 {@code AllOfUser(} 上失败，需依赖回溯纠正，产生不必要的开销。</p>
     */
    private static final Pattern SESSION_CALL = Pattern.compile(
            "\\b(sessionPort|sessionService|loginOrchestrator)\\s*\\.\\s*"
                    + "(revokeAllOfUser|singleLogoutDetail|singleLogout|revoke|logout)\\s*\\(([^;]*?)\\)\\s*;");

    private static final Pattern STRING_LITERAL = Pattern.compile("\"([^\"]*)\"");

    /**
     * 「该文件与会话下线相关」的判定。
     *
     * <p>纳入 {@code LoginOrchestrator} 后，全仓命中该判定的文件里含 {@code *REASON*} 字符串常量的
     * 仍只有 {@code SessionPort.java} 自身（11 条，等于词表长度）。该判定同时排除两处同形异义的常量：
     * {@code OutboundUserAssembler.REASON_SYNC_OUTBOUND}（属于 {@code nxi_sync_log.reason} 词表）与
     * {@code ForwardAuthRequestParser.H_DENY_REASON}（HTTP 头名），两者都不含上述任一标识符。</p>
     */
    private static final Pattern SESSION_AWARE = Pattern.compile("SessionPort|SessionEntity|LoginOrchestrator");

    // ============================== normalizeReason：词表内的值必须原样落地 ==============================

    // 这 11 个字符串刻意手写，不得改为从 SessionPort.REASONS 派生。
    // 它们已作为数据落在 nxi_session.logout_reason 里，控制台的中文标签表也按这批键取值；
    // 修改任何一个值（例如 RP_LOGOUT → RP_INITIATED_LOGOUT）都会使历史行失去对应标签、标签表失配。
    // 派生清单只能证明「常量与 REASONS 自洽」，会随改名的值一起漂移，不具备回归检测能力；
    // 手写清单才会在值被改动时失败。normalizationIsDrivenByThePublishedVocabulary 另外保证
    // 这份手写清单与 REASONS 同集，两个方向均无缺口。
    @ParameterizedTest(name = "[{index}] {0}")
    @ValueSource(strings = {"USER", "ADMIN", "TIMEOUT", "SLO", "HIJACK", "CONCURRENT",
            "PASSWORD_CHANGED", "RP_LOGOUT", "FORCE_AUTHN", "TENANT_SWITCH", "ALERT"})
    @DisplayName("词表内的每一个原因都必须原样通过，不得被改写")
    void everyVocabularyValueSurvivesNormalization(String reason) {
        assertEquals(reason, SessionService.normalizeReason(reason),
                "词表内的原因被 normalizeReason 改写了，会话行会记下错误的下线原因");
    }

    @Test
    @DisplayName("normalizeReason 必须与 SessionPort.REASONS 逐项一致（防止两处清单各自演化）")
    void normalizationIsDrivenByThePublishedVocabulary() {
        List<String> declared = SessionPort.REASONS;
        assertEquals(11, declared.size(),
                "词表条数变了：新增原因必须同时改 SessionPort 常量与 REASONS、03_mfa_session.sql 的列注释、"
                        + "控制台 SessionsPage 的标签表三处");
        for (String reason : declared) {
            assertEquals(reason, SessionService.normalizeReason(reason));
        }
        // @ValueSource 里那份手写清单必须与 REASONS 完全同集，否则上面那个参数化测试存在覆盖缺口
        Set<String> hardCoded = new LinkedHashSet<>(Arrays.asList("USER", "ADMIN", "TIMEOUT", "SLO", "HIJACK",
                "CONCURRENT", "PASSWORD_CHANGED", "RP_LOGOUT", "FORCE_AUTHN", "TENANT_SWITCH", "ALERT"));
        assertEquals(new LinkedHashSet<>(declared), hardCoded,
                "参数化用例里的清单与 SessionPort.REASONS 已经不同集，有一个方向没被测到");
    }

    @ParameterizedTest(name = "[{index}] \"{0}\" → SLO")
    @ValueSource(strings = {" slo ", "slo", "SLO", "Slo", "\tSLO\n"})
    @DisplayName("大小写与首尾空白必须被归一，但归一后仍须落在词表内")
    void normalizationTrimsAndUpperCases(String raw) {
        assertEquals(SessionPort.REASON_SLO, SessionService.normalizeReason(raw));
    }

    @ParameterizedTest(name = "[{index}] \"{0}\" → USER")
    @ValueSource(strings = {"", " ", "   ", "\t"})
    @DisplayName("「没填」是合法输入：自助登出与心跳过期本来就不带原因，默认记 USER")
    void normalizationDefaultsToUserWhenAbsent(String raw) {
        assertEquals(SessionPort.REASON_USER, SessionService.normalizeReason(raw));
    }

    @Test
    @DisplayName("null 原因默认记 USER")
    void normalizationDefaultsToUserForNull() {
        assertEquals(SessionPort.REASON_USER, SessionService.normalizeReason(null));
    }

    // ============================== normalizeReason：词表外的值必须回落（安全网仍在） ==============================

    @ParameterizedTest(name = "[{index}] \"{0}\" → USER")
    @ValueSource(strings = {"SAML_SLO", "SAML_FORCE_AUTHN", "CAS_LOGOUT", "CAS_RENEW", "CAS_TENANT_SWITCH",
            "USER_LOGOUT", "ALERT:UA20260917001", "ALERT_MFA:UA20260917001"})
    @DisplayName("八个历史自造字面量仍然回落成 USER —— 记录的是安全网，不是许可")
    void historicalOffVocabularyLiteralsStillFoldToUser(String raw) {
        // 固定回落逻辑仍然存在，不代表这些写法合法：回落会记录一条 WARN（normalizeReason），
        // 管理端点会先拒绝，因此只有代码中新出现的自造字面量才会走到这里，由两道源码扫描拦截。
        assertEquals(SessionPort.REASON_USER, SessionService.normalizeReason(raw));
        assertNull(SessionPort.canonicalReason(raw),
                "自造字面量不该被 canonicalReason 认成合法原因");
        assertFalse(SessionPort.isKnownReason(raw));
    }

    @Test
    @DisplayName("canonicalReason 与 isKnownReason 必须互为充要，且对词表内的值是恒等映射")
    void canonicalReasonIsAFixedPointOnTheVocabulary() {
        assertNull(SessionPort.canonicalReason(null));
        assertFalse(SessionPort.isKnownReason(null));
        for (String reason : SessionPort.REASONS) {
            assertEquals(reason, SessionPort.canonicalReason(reason),
                    "canonicalReason 对词表内的值不是恒等映射，说明它自己也在改写");
            assertTrue(SessionPort.isKnownReason(reason));
        }
    }

    // ============================== 词表自身：闭集、无重复、常量与清单一一对应 ==============================

    @Test
    @DisplayName("SessionPort 上每个 REASON_* 常量都必须在 REASONS 里，反之亦然，且不得重复")
    void portConstantsAndReasonsListAreTheSameClosedSet() {
        Map<String, String> constants = reasonConstantsOf(SessionPort.class);
        assertEquals(11, constants.size(),
                "SessionPort 上的 REASON_* 常量条数与 REASONS 不符；新增原因时两处都要改");

        Set<String> listed = new LinkedHashSet<>(SessionPort.REASONS);
        assertEquals(constants.size(), listed.size(),
                "REASONS 里有重复项，或漏收了某个常量：" + SessionPort.REASONS);
        for (Map.Entry<String, String> entry : constants.entrySet()) {
            assertTrue(listed.contains(entry.getValue()),
                    entry.getKey() + " = \"" + entry.getValue() + "\" 声明了却没进 REASONS，"
                            + "于是调用方拿得到常量、normalizeReason 却不认它");
        }
        assertEquals(new LinkedHashSet<>(constants.values()), listed,
                "REASONS 里存在没有对应常量的值，调用方只能自己写字面量——这正是本缺陷的成因");
    }

    @Test
    @DisplayName("SessionEntity 的 REASON_* 必须是 SessionPort 同名常量的纯别名")
    void entityConstantsArePureAliasesOfThePort() {
        Map<String, String> port = reasonConstantsOf(SessionPort.class);
        Map<String, String> entity = reasonConstantsOf(SessionEntity.class);
        assertEquals(port.keySet(), entity.keySet(),
                "实体与端口的常量名集合不一致；实体侧只应做别名，不该自己发明或漏收");
        for (Map.Entry<String, String> entry : entity.entrySet()) {
            assertEquals(port.get(entry.getKey()), entry.getValue(),
                    "SessionEntity." + entry.getKey() + " 与 SessionPort." + entry.getKey()
                            + " 已经分叉，同一份词表出现了两个不一致的定义");
        }
    }

    /** 反射取出某个类里所有 {@code public static final String REASON_*} 常量。 */
    private static Map<String, String> reasonConstantsOf(Class<?> type) {
        Map<String, String> found = new LinkedHashMap<>();
        for (Field field : type.getDeclaredFields()) {
            if (!field.getName().startsWith("REASON_") || field.getType() != String.class) {
                continue;
            }
            try {
                found.put(field.getName(), (String) field.get(null));
            } catch (IllegalAccessException e) {
                throw new AssertionError("读不到 " + type.getSimpleName() + "." + field.getName(), e);
            }
        }
        return found;
    }

    // ============================== DDL 列注释必须与词表逐字一致 ==============================

    @Test
    @DisplayName("03_mfa_session.sql 的 logout_reason 列注释必须逐字等于整份词表")
    void ddlColumnCommentListsTheVocabularyVerbatim() throws IOException {
        Path ddl = repoFile("src/main/resources/db/schema/03_mfa_session.sql");
        String columnLine = null;
        for (String line : Files.readAllLines(ddl, StandardCharsets.UTF_8)) {
            if (line.contains("logout_reason")) {
                columnLine = line;
                break;
            }
        }
        assertNotNull(columnLine, "03_mfa_session.sql 里找不到 logout_reason 列，扫描式断言无法进行");

        Matcher comment = Pattern.compile("COMMENT\\s+'([^']*)'").matcher(columnLine);
        assertTrue(comment.find(), "logout_reason 列没有 COMMENT，DBA 在库里看不到任何取值说明：" + columnLine.trim());
        String text = comment.group(1);
        int separator = text.lastIndexOf('：');
        assertTrue(separator >= 0,
                "logout_reason 的列注释没有用中文冒号把说明与取值清单分开，无法逐字比对：" + text);

        // 必须是<b>相等</b>而不是 contains：词表少一项时，短清单正好是长清单的前缀，
        // contains 仍会通过，即只覆盖新增、不覆盖删除，而删除是更危险的方向
        // （仍在被写入的原因从注释中消失，DBA 会判定该值不应出现）。
        assertEquals(String.join("/", SessionPort.REASONS), text.substring(separator + 1).trim(),
                "logout_reason 的列注释与 SessionPort.REASONS 已经不一致。注释是 DBA 在库里唯一能看到的"
                        + "取值说明，改词表时必须同步改这里：" + text);
    }

    // ============================== 扫描 A：会话相关源码里不得出现词表外的 REASON 字面量 ==============================

    @Test
    @DisplayName("扫描 A：会话相关源码里名字含 REASON 的字符串常量，取值必须全部落在词表内")
    void noOffVocabularyReasonLiteralInSessionAwareSources() throws IOException {
        Map<String, String> visited = new LinkedHashMap<>();
        List<String> offenders = new ArrayList<>();
        for (Path source : mainSources()) {
            String text = Files.readString(source, StandardCharsets.UTF_8);
            if (!SESSION_AWARE.matcher(text).find()) {
                continue;
            }
            for (String line : codeLinesOf(text)) {
                Matcher matcher = REASON_CONSTANT.matcher(line);
                while (matcher.find()) {
                    String name = matcher.group(1);
                    String value = matcher.group(2);
                    visited.put(name, value);
                    if (!SessionPort.isKnownReason(value)) {
                        offenders.add(display(source) + " → " + name + " = \"" + value + "\"");
                    }
                }
            }
        }
        assertTrue(offenders.isEmpty(),
                "以下常量会被 SessionService.normalizeReason 静默回落成 USER，"
                        + "会话列表与审计里将看不出这条会话为何被终止，请改用 SessionPort.REASON_* 常量：\n"
                        + String.join("\n", offenders));

        // 非空校验：扫描必须确实遍历到词表本身，否则正则或目录结构已变化，上面的断言不成立
        assertTrue(visited.size() >= 11,
                "扫描 A 只命中 " + visited.size() + " 个 REASON 常量，少于词表条数，正则或源码结构已经变了");
        assertEquals(new LinkedHashSet<>(SessionPort.REASONS), new LinkedHashSet<>(visited.values()),
                "扫描 A 命中的常量取值集合与词表不同集，说明有常量被漏扫或被多扫");
    }

    // ============================== 扫描 B：调用点不得直接写原因字面量 ==============================

    @Test
    @DisplayName("扫描 B：所有会带下线原因的会话调用点，实参里都不得出现字符串字面量")
    void sessionCallSitesNeverPassARawReasonLiteral() throws IOException {
        List<String> offenders = new ArrayList<>();
        Set<String> filesWithCalls = new LinkedHashSet<>();
        int sites = 0;
        for (Path source : mainSources()) {
            String text = Files.readString(source, StandardCharsets.UTF_8);
            Matcher matcher = SESSION_CALL.matcher(text);
            while (matcher.find()) {
                sites++;
                filesWithCalls.add(display(source));
                String arguments = matcher.group(3);
                Matcher literal = STRING_LITERAL.matcher(arguments);
                while (literal.find()) {
                    String value = literal.group(1);
                    if (!SessionPort.isKnownReason(value)) {
                        offenders.add(display(source) + " → " + matcher.group(1) + "." + matcher.group(2)
                                + "(…) 里的字面量 \"" + value + "\"");
                    }
                }
            }
        }
        assertTrue(offenders.isEmpty(),
                "以下调用点直接写了词表外的原因字面量，会被静默回落成 USER；"
                        + "请改用 SessionPort.REASON_* 常量：\n" + String.join("\n", offenders));

        // 非空校验：调用点总数与关键文件覆盖都要断言，否则正则失配时本用例会恒为通过
        assertTrue(sites >= 17, "扫描 B 只命中 " + sites + " 个调用点，少于已知数量，正则或源码结构已经变了");
        String joined = String.join("\n", filesWithCalls);
        assertTrue(joined.contains("SamlIdpService.java"),
                "扫描 B 没有覆盖 SamlIdpService——SAML SLO 与 ForceAuthn 两条路径失守了");
        assertTrue(joined.contains("CasProtocolService.java"),
                "扫描 B 没有覆盖 CasProtocolService——CAS 登出 / renew / 跨租户三条路径失守了");
        assertTrue(joined.contains("AlertAutoActionService.java"),
                "扫描 B 没有覆盖 AlertAutoActionService——UEBA 自动处置这条最严重的路径失守了");
        assertTrue(joined.contains("LoginOrchestrator.java"),
                "扫描 B 没有覆盖 LoginOrchestrator——口令变更下线与自助登出两条路径失守了");
        assertTrue(filesWithCalls.size() >= 8,
                "扫描 B 只覆盖了 " + filesWithCalls.size() + " 个文件，调用方已经收拢或正则失配");
    }

    // ============================== LoginOrchestrator.logout：三个出口必须是同一个值 ==============================

    @Test
    @DisplayName("LoginOrchestrator.logout 必须先归一再使用，原始入参不得写进任何审计出口")
    void logoutCanonicalizesOnceBeforeEverySink() throws IOException {
        String body = methodBodyOf(LoginOrchestrator.class, "public void logout(");
        assertTrue(body.contains("SessionPort.canonicalReason(reason)"),
                "logout 没有调用 SessionPort.canonicalReason 归一，会话行、审计 detail、事件负载三处会各记各的");
        assertFalse(body.contains("addDetail(\"reason\", reason)"),
                "logout 把原始入参写进了审计 detail，而 SessionService 会另行收敛，两边记的不是同一个值");
        assertFalse(body.contains(".with(\"reason\", reason)"),
                "logout 把原始入参放进了事件负载，下游监听器拿到的原因与库里存的不一致");
        assertTrue(body.contains("addDetail(\"reason\", canonical)"),
                "logout 的审计 detail 没有改用归一后的值");
        assertTrue(body.contains(".with(\"reason\", canonical)"),
                "logout 的事件负载没有改用归一后的值");
    }

    // ============================== AuthController.logout：客户端不得再指定原因 ==============================

    @Test
    @DisplayName("自助登出端点不得再接收客户端指定的 reason 查询参数")
    void selfServiceLogoutDoesNotAcceptAClientSuppliedReason() {
        Method logout = null;
        for (Method method : AuthController.class.getDeclaredMethods()) {
            if (method.getName().equals("logout")) {
                logout = method;
                break;
            }
        }
        assertNotNull(logout, "AuthController 上找不到 logout 方法");
        Class<?>[] parameters = logout.getParameterTypes();
        assertEquals(List.of(HttpServletRequest.class, HttpServletResponse.class), Arrays.asList(parameters),
                "自助登出端点的签名变了。这是自助端点，用户对自己的会话只可能说得出「我自己退出的」；"
                        + "让客户端挑原因，等于让它往一条审计可见的列里写 ADMIN / HIJACK / ALERT");
    }

    // ============================== requireKnownReason：管理端点拒绝而不是回落 ==============================

    @ParameterizedTest(name = "[{index}] \"{0}\" → SLO")
    @ValueSource(strings = {"SLO", " slo ", "slo", "Slo"})
    @DisplayName("管理端点传入词表内的原因时归一后放行")
    void requireKnownReasonAcceptsAndCanonicalizes(String raw) {
        assertEquals(SessionPort.REASON_SLO, SessionController.requireKnownReason(raw, SessionPort.REASON_ADMIN));
    }

    @ParameterizedTest(name = "[{index}] \"{0}\" → 回落值")
    @ValueSource(strings = {"", " ", "   "})
    @DisplayName("管理端点没填原因时回落到该端点的默认值，而不是报错")
    void requireKnownReasonFallsBackWhenAbsent(String raw) {
        assertEquals(SessionPort.REASON_ADMIN,
                SessionController.requireKnownReason(raw, SessionPort.REASON_ADMIN));
        assertEquals(SessionPort.REASON_SLO,
                SessionController.requireKnownReason(null, SessionPort.REASON_SLO));
    }

    @ParameterizedTest(name = "[{index}] \"{0}\" → 400")
    @ValueSource(strings = {"SAML_SLO", "CAS_LOGOUT", "ALERT:UA20260917001", "USER_LOGOUT", "WHATEVER"})
    @DisplayName("管理端点传入词表外的原因必须 400 拒绝，而不是替他改写成 USER")
    void requireKnownReasonRejectsOffVocabulary(String raw) {
        BizException thrown = assertThrows(BizException.class,
                () -> SessionController.requireKnownReason(raw, SessionPort.REASON_ADMIN));
        assertEquals(ErrorCode.BAD_REQUEST.getCode(), thrown.getCode());
        assertTrue(thrown.getMessage().contains(raw.trim()),
                "报错文案必须回显管理员填的原值，否则他不知道是哪个参数被拒了：" + thrown.getMessage());
        assertTrue(thrown.getMessage().contains(SessionPort.REASON_ALERT),
                "报错文案必须带上完整词表，让人一次就知道能填什么：" + thrown.getMessage());
        // 关键是拒绝而不是回落：回落会使接口回显管理员填写的原因、库里却存 USER，
        // 响应与实际落库不一致且无日志
    }

    // ============================== 扫描工具 ==============================

    private static List<Path> mainSources() throws IOException {
        Path root = repoFile("src/main/java");
        try (Stream<Path> walk = Files.walk(root)) {
            return walk.filter(Files::isRegularFile)
                    .filter(path -> path.getFileName().toString().endsWith(".java"))
                    .sorted()
                    .toList();
        }
    }

    /** 去掉注释行后的源码行。逐行判定，不改动行内容，文本块正文因此不被误删。 */
    private static List<String> codeLinesOf(String text) {
        List<String> lines = new ArrayList<>();
        for (String line : text.split("\n", -1)) {
            String trimmed = line.trim();
            if (trimmed.startsWith("*") || trimmed.startsWith("//") || trimmed.startsWith("/*")) {
                continue;
            }
            lines.add(line);
        }
        return lines;
    }

    /**
     * 取出某个方法的源码切片：从声明行开始，到下一个同级成员声明之前。
     *
     * <p>刻意不做花括号配对：正确配对必须先跳过字符串与注释里的括号，
     * 这又回到文本块被字符级剥离器误删的问题。以声明行为锚点足够稳定，
     * 且 {@code LoginOrchestrator} 里同名方法只有一个。</p>
     */
    private static String methodBodyOf(Class<?> type, String declarationPrefix) throws IOException {
        List<String> lines = Files.readAllLines(sourceOf(type), StandardCharsets.UTF_8);
        int start = -1;
        for (int i = 0; i < lines.size(); i++) {
            if (lines.get(i).trim().startsWith(declarationPrefix)) {
                start = i;
                break;
            }
        }
        assertTrue(start >= 0, "在 " + type.getSimpleName() + " 里找不到 " + declarationPrefix + "，源码结构已经变了");
        Pattern nextMember = Pattern.compile("^ {4}(public|private|protected|static).*\\(");
        int end = lines.size();
        for (int i = start + 1; i < lines.size(); i++) {
            if (nextMember.matcher(lines.get(i)).find()) {
                end = i;
                break;
            }
        }
        return String.join("\n", lines.subList(start, end));
    }

    private static String display(Path source) {
        Path root = repoFile("src/main/java");
        return root.relativize(source).toString().replace('\\', '/');
    }

    private static Path sourceOf(Class<?> type) {
        String relative = "src/main/java/" + type.getName().replace('.', '/') + ".java";
        return repoFile(relative);
    }

    private static Path repoFile(String relative) {
        Path dir = Path.of("").toAbsolutePath();
        for (int depth = 0; depth < 6 && dir != null; depth++, dir = dir.getParent()) {
            Path candidate = dir.resolve(relative);
            if (Files.exists(candidate)) {
                return candidate;
            }
        }
        throw new AssertionError("找不到 " + relative + "，扫描式断言无法进行");
    }
}

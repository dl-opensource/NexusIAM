package com.nexusiam.sync.mapping;

import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.DatabasePushPlan;
import com.nexusiam.sync.connector.SourceUser;
import com.nexusiam.sync.service.SourceConfigValidator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 固定 {@code uuid} 作为<b>入站</b>映射目标的全部语义：谁能产出它、谁不能、以及它落到哪里。
 *
 * <p>这一列不是普通资料字段，它是跨系统关联的锚点，也是 OIDC {@code sub} 的可选来源。
 * 因此它有三条其它字段没有的约束，每一条出错都不会报错，只会在很久之后以数据串写的形式出现：</p>
 * <ol>
 *   <li><b>只有显式的映射规则能产出它。</b>连接器归一化字段里没有 uuid，
 *       {@link MappedUser#fromSource} 刻意不带它。否则「上游系统能否指定本站的对外主体标识」
 *       就变成由连接器实现细节决定的隐式行为：源表里恰好有一列叫 uuid，它就成了本站的 sub。</li>
 *   <li><b>只在新建时写入，已存在的用户绝不改写。</b>被同步覆盖等于把该用户的历史数据
 *       整体搬到另一个标识上：令牌、审计、账号关联、台账全部指向另一个用户。</li>
 *   <li><b>数据库主键 {@code id} 只出不进。</b>推送方向上它是给对方保存一个回指本站的稳定引用；
 *       入站方向上它既无法写入（{@code UserUpsertRequest} 没有 id 字段，
 *       {@code updateById} 拿它当主键），也不能当匹配键：源系统那一列装的是<b>它自己命名空间里</b>的
 *       小整数，与本站自增主键必然重号且指向错误的用户。
 *       uuid 没有这个问题：全局唯一的随机值，命名空间不对就直接落空。</li>
 * </ol>
 */
class FieldMapperUuidTargetTest {

    private static final String USER_SERVICE = "server/src/main/java/com/nexusiam/identity/service/UserService.java";

    private final FieldMapper fieldMapper = new FieldMapper();

    @Test
    @DisplayName("显式映射到 uuid 的规则会填上 MappedUser.uuid，并记进 governed")
    void anExplicitRuleFillsTheUuidTarget() {
        MappedUser mapped = fieldMapper.map(sourceUser(), Map.of("rules", List.of(
                Map.of("source", "objectGUID", "target", "uuid"))));

        assertEquals("3f9a1c7b6d5e4f20817a6b5c4d3e2f10", mapped.getUuid());
        assertEquals(1, mapped.getMappedFieldCount());
        assertEquals(List.of("uuid"), List.copyOf(mapped.safeMappedTargets()));
    }

    @Test
    @DisplayName("没有映射规则时 uuid 恒为 null——哪怕源记录里正好有一列叫 uuid")
    void theConnectorFallbackNeverProducesAUuid() {
        SourceUser user = SourceUser.builder()
                .externalId("e-1")
                .username("u-1")
                // 源表里恰好有一个同名列。兜底路径要是把它捡起来，
                // 「上游能否指定本站的对外主体标识」就成了连接器实现细节的副产品
                .rawAttributes(Map.of("uuid", "上游自己的一列", "src", "V"))
                .build();

        assertNull(MappedUser.fromSource(user).getUuid(), "fromSource 不该产出 uuid");
        assertNull(fieldMapper.map(user, Map.of()).getUuid(), "没有规则时不该产出 uuid");
        assertNull(fieldMapper.map(user, null).getUuid());
        // 但显式指名就取得到：resolveSourceValue 会去查原始属性
        assertEquals("上游自己的一列",
                fieldMapper.map(user, Map.of("uuid", "uuid")).getUuid());
    }

    @Test
    @DisplayName("源值为空时记名但不赋值：uuid 不在可清空词表里，这次记名对它不产生效果")
    void aBlankSourceValueGovernsUuidWithoutAssigningIt() {
        MappedUser mapped = fieldMapper.map(sourceUser(), Map.of("rules", List.of(
                Map.of("source", "gone", "target", "uuid"))));

        assertNull(mapped.getUuid());
        assertEquals(0, mapped.getMappedFieldCount());
        assertTrue(mapped.safeMappedTargets().contains("uuid"));
    }

    @Test
    @DisplayName("三个同步词表的方向是不对称的：uuid 双向都有，id 只在推送方向上")
    void theThreeSyncVocabulariesAreDeliberatelyAsymmetric() {
        assertTrue(FieldMapper.SUPPORTED_TARGETS.contains("uuid"),
                "入站下拉里没有 uuid，管理员就无法把上游已有的 UUID 承接进来（迁移场景）");
        assertFalse(FieldMapper.SUPPORTED_TARGETS.contains("id"),
                "入站写入目标里出现了 id：UserUpsertRequest 没有这个字段，updateById 拿它当主键 —— "
                        + "给它开一个下拉项，结果只有静默 no-op 或者真的改写自增主键两种");

        assertTrue(SourceConfigValidator.SUPPORTED_MATCH_KEYS.contains(MatchKeyResolver.KEY_UUID),
                "匹配键里没有 uuid，推过去再拉回来就认不回同一个人");
        assertFalse(SourceConfigValidator.SUPPORTED_MATCH_KEYS.contains("id"),
                "匹配键里出现了 id：源系统那一列是它自己命名空间里的小整数，"
                        + "拿它匹配本平台的自增主键必然重号，而 MatchKeyResolver 命中即停止，"
                        + "于是 A 的同步数据会被写进 B");

        assertTrue(DatabasePushPlan.PUSH_FIELDS.contains("id"), "推送方向要能把主键给对方存一个回指引用");
        assertTrue(DatabasePushPlan.PUSH_FIELDS.contains("uuid"), "推送方向要能把 uuid 推过去当关联键");

        // 保存期校验与运行期 switch 共用 SUPPORTED_MATCH_KEYS，所以这里一并固定：
        // uuid 匹配必须由管理员显式配置，不进默认优先级
        assertFalse(SyncConstants.DEFAULT_MATCH_KEYS.contains(MatchKeyResolver.KEY_UUID),
                "uuid 进了默认匹配键：所有既有身份源的匹配行为会在一次升级里静默变化，"
                        + "而它们的源侧根本没有 uuid 这一列");
        assertFalse(SyncConstants.DEFAULT_MATCH_KEYS.isEmpty(), "默认匹配键被清空了，上面那句成为无效断言");
    }

    @Test
    @DisplayName("入站同步的更新路径里没有一处写 uuid：只在新建时采用，已存在的用户不改写")
    void anInboundSyncCanNeverRewriteAnExistingUsersUuid() throws IOException {
        String body = methodBody("private Long updateFromSource(");

        assertFalse(body.contains("setUuid"),
                "updateFromSource 里出现了 setUuid。uuid 是跨系统关联的锚点，被同步改写等于把这个人的"
                        + "历史数据整体搬到另一个标识上：已签发的令牌、审计记录、账号关联与令牌台账"
                        + "会同时指向另一个用户，而每一处形式上都还是合法的。"
                        + "要承接上游的 UUID，只能在 createFromSource 建号时补写那一次");
        assertTrue(body.contains("updateById"),
                "扫描没命中真正的写入语句，updateFromSource 的结构变了 —— 上面那句断言已经成为无效断言");
    }

    @Test
    @DisplayName("上面那条扫描不是无效断言：新建路径上确实有 setUuid，且它就在 createFromSource 里")
    void theCreatePathDoesCarryTheUuid() throws IOException {
        String source = Files.readString(locate(USER_SERVICE), StandardCharsets.UTF_8);
        String createPath = methodBody("private Long createFromSource(");

        assertTrue(createPath.contains("setUuid"),
                "createFromSource 不再补写 uuid 了：入站映射的 uuid 会被静默丢弃，"
                        + "而下拉框里明明能选它");
        // 全仓 nxi_user 的 uuid 只该由两处写入：create() 里生成，createFromSource 里补写同步来的值
        assertEquals(2, countOccurrences(source, "setUuid("),
                "setUuid 的调用点数量变了，请确认新增的那一处不在任何更新路径上: " + USER_SERVICE);
    }

    // ==================== 夹具 ====================

    private static SourceUser sourceUser() {
        return SourceUser.builder()
                .externalId("e-1")
                .username("u-1")
                .mobile("13800000000")
                .rawAttributes(Map.of("src", "V", "objectGUID", "3f9a1c7b6d5e4f20817a6b5c4d3e2f10"))
                .build();
    }

    /** 从签名那一行截到下一个同级成员声明之前，拿到一个方法的正文。 */
    private static String methodBody(String signature) throws IOException {
        String source = Files.readString(locate(USER_SERVICE), StandardCharsets.UTF_8);
        int start = source.indexOf(signature);
        assertTrue(start >= 0, "在 " + USER_SERVICE + " 里找不到 " + signature + "，扫描式断言无法进行");
        int end = nextMemberAfter(source, start + signature.length());
        return source.substring(start, end);
    }

    /** 四个修饰符里取<b>位置最靠前</b>的那一个，否则正文会一直延伸到下一个同类成员为止。 */
    private static int nextMemberAfter(String source, int from) {
        int earliest = source.length();
        for (String marker : List.of("\n    private ", "\n    public ", "\n    protected ", "\n    static ")) {
            int at = source.indexOf(marker, from);
            if (at >= 0 && at < earliest) {
                earliest = at;
            }
        }
        return earliest;
    }

    private static int countOccurrences(String haystack, String needle) {
        int count = 0;
        for (int at = haystack.indexOf(needle); at >= 0; at = haystack.indexOf(needle, at + needle.length())) {
            count++;
        }
        return count;
    }

    private static Path locate(String relative) {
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

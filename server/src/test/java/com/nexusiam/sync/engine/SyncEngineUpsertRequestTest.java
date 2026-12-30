package com.nexusiam.sync.engine;

import com.nexusiam.identity.spi.UserWritePort;
import com.nexusiam.sync.mapping.MappedUser;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code SyncEngine} 组装 {@link UserWritePort.UserUpsertRequest} 时不许漏字段（反射 + 源码扫描）。
 *
 * <p>{@code avatar} 就在这一格上静默断过一次：它一直是 {@code FieldMapper.SUPPORTED_TARGETS} 里的
 * 合法映射目标，映射也确实生效（{@code MappedUser.avatar} 被填上了），但 {@code UserUpsertRequest}
 * 没有这个字段、builder 链上也就没有这一项 —— 头像只落进绑定表 {@code nxi_user_link.avatar}，
 * {@code nxi_user.avatar} 永远是空的。同步报成功、映射诊断页显示「生效 1 项」，而当时界面上
 * 没有任何一处能看出这个差别。（用户列表现在有只读的头像栏，同样的漏字段会当场显示成一个空的
 * 头像圈，但诊断页的「生效 1 项」仍不正确，所以这道扫描式断言仍然要留着。）</p>
 *
 * <p>{@code SyncEngine} 的这段组装要一整个同步上下文才进得去，本工程又刻意不起 Spring 上下文、
 * 不连库，所以用「反射求两个 DTO 的字段名交集 + 扫源码确认 builder 链上逐项都在」这套办法。
 * 交集是自动求的：以后给 {@code MappedUser} 与 {@code UserUpsertRequest} 同时加一个同名字段，
 * 忘了往 builder 链上接，本测试立刻红。</p>
 */
class SyncEngineUpsertRequestTest {

    private static final String BUILDER_HEAD = "UserUpsertRequest request = UserUpsertRequest.builder()";
    private static final String BUILDER_TAIL = ".build();";

    /** 映射结果与写入口同名的字段，一律应当被逐项搬过去。 */
    private static final Set<String> CARRIED = intersectionOf(
            fieldNamesOf(MappedUser.class), fieldNamesOf(UserWritePort.UserUpsertRequest.class));

    @Test
    @DisplayName("MappedUser 与 UserUpsertRequest 同名的字段，builder 链上必须逐项都在")
    void everySharedFieldIsCarriedIntoTheWriteRequest() throws IOException {
        String chain = builderChain();
        Set<String> missing = new LinkedHashSet<>();
        for (String name : CARRIED) {
            if (!Pattern.compile("\\." + Pattern.quote(name) + "\\s*\\(").matcher(chain).find()) {
                missing.add(name);
            }
        }
        assertTrue(missing.isEmpty(),
                "SyncEngine 组装 UserUpsertRequest 时漏掉了这些字段: " + missing
                        + "。映射会把值填进 MappedUser，但值到写入口就断了 —— 同步照报成功、"
                        + "映射诊断照显示生效，库里那一列却永远是空的，界面上看不出差别。");
    }

    @Test
    @DisplayName("avatar 按列宽 512 截断：一个长 URL 不该让整条用户写入失败")
    void avatarIsTruncatedToTheColumnWidth() throws IOException {
        assertTrue(builderChain().contains("truncate(mapped.getAvatar()"),
                "nxi_user.avatar 是 VARCHAR(512)；不截断的话一个超长头像地址会让整条用户写入以 SQL 异常失败，"
                        + "而这个字段是刚接通的，不能一上线就成了同步的新失败源");
    }

    @Test
    @DisplayName("governedFields 取自本轮命中的映射规则，不是空集合也不是全集")
    void governedFieldsComeFromTheMappingRulesThatActuallyFired() throws IOException {
        assertTrue(Pattern.compile("\\.governedFields\\s*\\(\\s*mapped\\.safeMappedTargets\\(\\)\\s*\\)")
                        .matcher(builderChain()).find(),
                "governedFields 是写入口判断「哪些列可以清空」的唯一依据。传空集合等于同步永远清不掉任何一列"
                        + "（缺陷的老形态）；传全集则等于「连接器没 SELECT 这一列」和「源侧真的删了」被混为一谈，"
                        + "一次同步就会把全租户用户的手机号抹平。");
    }

    @Test
    @DisplayName("membershipOrigin 必须接上：它在 MappedUser 上没有同名字段，上面那条扫描抓不到它")
    void theSyncTagsItsOwnMembershipOrigin() throws IOException {
        assertTrue(Pattern.compile("\\.membershipOrigin\\(\\s*UserWritePort\\.originOfSource\\(")
                        .matcher(builderChain()).find(),
                "归属来源分域对同步这一路生效全靠这一项。缺少它，写入口拿的是默认值 MANUAL，"
                        + "于是每一轮同步都会把上游登录建立的 FEDERATION:* 归属行整批删掉；"
                        + "同步报成功、部门树也照常渲染，只有那个人的部门不对。\n"
                        + "它是专门补的一条，不是重复：字段名交集里没有 membershipOrigin，"
                        + "上面那条 everySharedFieldIsCarried 式的扫描根本不会检查它。");
    }

    @Test
    @DisplayName("上面几条不是无效断言：交集里确实有 avatar，扫到的链确实是那一段 builder")
    void theScanIsNotEmpty() throws IOException {
        assertTrue(CARRIED.contains("avatar"), "字段名交集里没有 avatar，反射或 DTO 结构已经变了");
        assertTrue(CARRIED.size() >= 10, "字段名交集只剩 " + CARRIED.size() + " 项，判据已经失效: " + CARRIED);
        String chain = builderChain();
        assertTrue(chain.contains(".username(") && chain.contains(BUILDER_TAIL),
                "扫到的不是 UserUpsertRequest 的 builder 链: " + chain);
        assertFalse(chain.contains("OrgUpsertRequest"), "扫描越界到了组织那一段");
    }

    // ============================== 反射与源码扫描 ==============================

    private static Set<String> fieldNamesOf(Class<?> type) {
        Set<String> names = new LinkedHashSet<>();
        for (Field field : type.getDeclaredFields()) {
            if (!field.isSynthetic() && !Modifier.isStatic(field.getModifiers())) {
                names.add(field.getName());
            }
        }
        assertFalse(names.isEmpty(), type.getSimpleName() + " 上一个实例字段都没反射到");
        return names;
    }

    private static Set<String> intersectionOf(Set<String> a, Set<String> b) {
        Set<String> both = new LinkedHashSet<>(a);
        both.retainAll(b);
        return both;
    }

    /** 截取 {@code UserUpsertRequest.builder()} 到其后第一个 {@code .build();} 之间的那一段。 */
    private static String builderChain() throws IOException {
        List<String> lines = Files.readAllLines(sourceOf(SyncEngine.class), StandardCharsets.UTF_8);
        for (int i = 0; i < lines.size(); i++) {
            if (!lines.get(i).contains(BUILDER_HEAD)) {
                continue;
            }
            StringBuilder chain = new StringBuilder();
            for (int j = i; j < lines.size(); j++) {
                chain.append(lines.get(j)).append('\n');
                if (lines.get(j).contains(BUILDER_TAIL)) {
                    return chain.toString();
                }
            }
            throw new AssertionError("SyncEngine 里的 UserUpsertRequest builder 链没有以 .build(); 收尾");
        }
        throw new AssertionError("SyncEngine 里找不到 " + BUILDER_HEAD + "，扫描式断言无法进行");
    }

    /**
     * 从测试的工作目录往上找 {@code src/main/java/…}。
     *
     * <p>找不到就<b>失败</b>，不静默跳过：静默不执行的扫描式断言不提供任何保证。</p>
     */
    private static Path sourceOf(Class<?> type) {
        String relative = "src/main/java/" + type.getName().replace('.', '/') + ".java";
        Path dir = Path.of("").toAbsolutePath();
        for (int depth = 0; depth < 6 && dir != null; depth++, dir = dir.getParent()) {
            Path candidate = dir.resolve(relative);
            if (Files.exists(candidate)) {
                return candidate;
            }
        }
        throw new AssertionError("找不到源文件 " + relative + "，扫描式断言无法进行");
    }
}

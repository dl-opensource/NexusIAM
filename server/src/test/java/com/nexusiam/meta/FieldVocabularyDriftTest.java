package com.nexusiam.meta;

import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.service.MergeFieldProvider;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.sso.saml.SamlAttributeResolver;
import com.nexusiam.sync.connector.SourceUser;
import com.nexusiam.sync.mapping.FieldMapper;
import com.nexusiam.sync.mapping.MappedUser;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 校验「词表常量」与读取它的代码保持一致。
 *
 * <p>这三份词表同时用于控制台下拉框与保存期校验，而各自对应的运行时逻辑
 * 对无法识别的名字一律<b>不报错</b>：{@code FieldMapper.map} 将无法识别的目标作为扩展属性键写入
 * {@code nxi_user.attributes}，{@code UserService.updateFromSource} 对无法识别的合并字段不予合并，
 * {@code SamlAttributeResolver.values} 对无法识别的字段返回空列表。三种情形在管理界面上
 * 均表现为配置已保存并正常显示但不生效，且不产生指向拼写的错误信息。</p>
 *
 * <p>可执行断言的部分直接执行（映射目标与 SAML 字段），其余扫描源码（合并字段：
 * {@code updateFromSource} 需要完整同步上下文才能进入）。扫描正则只匹配
 * {@code allowed(mergeFields, "…")} 这一种写法，它在 {@code UserService} 中唯一。</p>
 */
class FieldVocabularyDriftTest {

    /** {@code UserService.updateFromSource} 里读合并字段的那一种写法，全文件唯一。 */
    private static final Pattern MERGE_FIELD_CALL = Pattern.compile("allowed\\(mergeFields,\\s*\"([^\"]+)\"\\)");

    private final FieldMapper fieldMapper = new FieldMapper();

    // ============================== 同步合并字段 ==============================

    @Test
    @DisplayName("MERGE_FIELDS 必须与 updateFromSource 里 allowed(mergeFields, …) 的实参逐项相等")
    void mergeFieldsMatchTheCallsThatReadThem() throws IOException {
        Set<String> called = new LinkedHashSet<>();
        Matcher matcher = MERGE_FIELD_CALL.matcher(Files.readString(sourceOf(UserService.class), StandardCharsets.UTF_8));
        while (matcher.find()) {
            called.add(matcher.group(1));
        }
        assertFalse(called.isEmpty(), "扫描没命中任何 allowed(mergeFields, …) 调用，正则或源码结构已经变了");
        assertEquals(called, UserService.MERGE_FIELDS,
                "UserService.MERGE_FIELDS 与 updateFromSource 真正会读的合并字段不一致。"
                        + "词表里多出来的名字永远不会被合并（不报错、不记日志），"
                        + "少掉的名字则既选不到也存不进去。");
    }

    @Test
    @DisplayName("每个合并字段都要能在下拉框里被描述出来")
    void everyMergeFieldIsDescribed() {
        List<IamFieldOption> options = new MergeFieldProvider().options(null);
        assertEquals(new ArrayList<>(UserService.MERGE_FIELDS),
                options.stream().map(IamFieldOption::name).toList(),
                "下拉框里的合并字段与词表不一致，或顺序变了");
        for (IamFieldOption option : options) {
            assertFalse(option.label() == null || option.label().isBlank(),
                    option.name() + " 缺中文显示名");
            assertTrue(option.hint() != null && option.hint().contains("不报错"),
                    option.name() + " 的说明没讲清「写错了不会报错」这件事: " + option.hint());
        }
    }

    // ============================== 字段映射目标 ==============================

    @Test
    @DisplayName("每个映射目标都被 FieldMapper 的 switch 真正接住，而不是落进扩展属性")
    void everySupportedTargetIsHandledByTheMapper() {
        for (String target : FieldMapper.SUPPORTED_TARGETS) {
            MappedUser mapped = fieldMapper.map(sourceUser(), oneRule(target));
            assertEquals(1, mapped.getMappedFieldCount(), target + " 的映射规则没有生效");
            // default 分支将无法识别的目标原样写入 attributes，因此「不在 attributes 中」
            // 等价于 switch 中存在处理该目标的 case
            assertFalse(mapped.safeAttributes().containsKey(target),
                    target + " 在 SUPPORTED_TARGETS 里，但 FieldMapper.map 没有对应的 case，"
                            + "它会被当成扩展属性键写进 nxi_user.attributes，"
                            + "要等到同步该用户时才以「未定义的扩展字段」失败");
        }
    }

    @Test
    @DisplayName("词表外的目标确实落入扩展属性：上一条断言有效")
    void unsupportedTargetFallsThroughToAttributes() {
        MappedUser mapped = fieldMapper.map(sourceUser(), oneRule("noSuchTarget"));
        assertEquals("V", mapped.safeAttributes().get("noSuchTarget"),
                "default 分支行为已变更，上一条测试的判据随之失效，需一并更新");
    }

    @Test
    @DisplayName("映射目标带的 attributes. 前缀与 default 分支用的是同一个字面量")
    void attributesPrefixIsTheOneTheMapperUses() {
        MappedUser mapped = fieldMapper.map(sourceUser(),
                oneRule(FieldMapper.ATTRIBUTES_PREFIX + "cost_center"));
        assertEquals("V", mapped.safeAttributes().get("cost_center"),
                "ATTRIBUTES_PREFIX 与 FieldMapper.map 里剥前缀的写法不是同一个");
    }

    private static Map<String, Object> oneRule(String target) {
        return Map.of("rules", List.of(Map.of("source", "src", "target", target)));
    }

    private static SourceUser sourceUser() {
        return SourceUser.builder()
                .externalId("e-1")
                .username("u-1")
                .rawAttributes(Map.of("src", "V"))
                .build();
    }

    // ============================== SAML 属性源字段 ==============================

    @Test
    @DisplayName("每个 SAML 源字段都能从一个资料齐全的主体上取到值")
    void everySupportedSamlFieldYieldsAValue() {
        UserPrincipal principal = fullPrincipal();
        for (String field : SamlAttributeResolver.SUPPORTED_FIELDS) {
            List<String> values = SamlAttributeResolver.values(principal, field);
            assertFalse(values.isEmpty(),
                    field + " 在 SUPPORTED_FIELDS 里，但 SamlAttributeResolver.values 没有对应的 case，"
                            + "SP 侧永远收不到这个 Attribute，而我方既不报错也不记日志");
            assertTrue(SamlAttributeResolver.isSupportedField(field), field + " 通不过 isSupportedField");
        }
    }

    @Test
    @DisplayName("词表外的 SAML 字段确实取不到值：上一条断言有效")
    void unsupportedSamlFieldYieldsNothing() {
        assertTrue(SamlAttributeResolver.values(fullPrincipal(), "noSuchField").isEmpty(),
                "values 的 default 分支行为已变更，上一条测试的判据随之失效，需一并更新");
    }

    /** 每一项都填上值：只要 switch 里缺一个 case，上面那条断言就能把它揪出来。 */
    private static UserPrincipal fullPrincipal() {
        return UserPrincipal.builder()
                .id(11L)
                .tenantId(7L)
                .tenantCode("acme")
                .username("zhangsan")
                .displayName("张三")
                .email("zhangsan@example.com")
                .mobile("13800000000")
                .avatar("https://cdn.example.com/a.png")
                .locale("zh-CN")
                .principalType("USER")
                .primaryOrgId(3L)
                .primaryOrgName("研发中心")
                .orgIds(List.of(3L))
                .groupCodes(List.of("g1"))
                .roleCodes(List.of("r1"))
                .mfaCompleted(true)
                .lastLoginAt(LocalDateTime.of(2026, 9, 16, 10, 30))
                .build();
    }

    // ============================== 源码定位 ==============================

    /**
     * 从测试的工作目录往上找 {@code src/main/java/…}。
     *
     * <p>surefire 的工作目录就是本模块根目录，正常情况下第一次就命中；
     * 往上找几层是为了在 IDE 里把工作目录设成仓库根时也能跑。</p>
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
        throw new AssertionError("未找到源文件 " + relative + "，扫描式断言无法进行");
    }
}

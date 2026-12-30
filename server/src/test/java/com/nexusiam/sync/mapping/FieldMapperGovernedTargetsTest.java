package com.nexusiam.sync.mapping;

import com.nexusiam.sync.connector.SourceUser;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 映射规则「已声明该字段」与「确实取到值」这两件事必须分开记录（纯 JUnit，无任何桩）。
 *
 * <p>{@code mappedFieldCount} 统计的是后者，用于诊断映射是否生效；
 * {@code mappedTargets} 统计的是前者，是写入口判断哪些列可以清空的唯一依据。
 * 两者的差别落在最关键的一处：源值为空时赋值不应发生（计数不加），
 * 但「规则声明了这一列、而源里已无值」正是本地列应被清空的信号（名字必须进集合）。</p>
 *
 * <p>把记名写在 {@code isBlankValue} 的 {@code continue} 之后是一种静默错误：
 * 映射仍生效、计数仍准确、诊断页看不出任何异常，同步却从此只会往列里写值、
 * 永远不会把列清空。源系统里删除的手机号会一直留在 IAM 里，
 * 继续替一个已离职的用户接收找回口令与登录验证码。</p>
 */
class FieldMapperGovernedTargetsTest {

    private final FieldMapper fieldMapper = new FieldMapper();

    @Test
    @DisplayName("源值为空的规则：不计数、不赋值，但名字必须进 governed——这一格就是清空的全部依据")
    void aBlankSourceValueGovernsTheTargetWithoutCountingAsApplied() {
        MappedUser mapped = fieldMapper.map(sourceUser(), Map.of("rules", List.of(
                Map.of("source", "gone", "target", "mobile"))));

        assertEquals(0, mapped.getMappedFieldCount(), "空值不该被算成一次生效的映射");
        assertEquals(List.of("mobile"), List.copyOf(mapped.safeMappedTargets()),
                "规则点过 mobile，源里取回来是空的 —— 这正是「源侧已经删掉了」，名字漏记就等于永远清不掉");
        assertEquals("13800000000", mapped.getMobile(),
                "空值不该覆盖连接器归一化出来的兜底值，赋值与记名是两件事");
    }

    @Test
    @DisplayName("源属性整条不存在时同样记名：连接器没 SELECT 这一列与 SELECT 出空值在这里无法区分，一律按点了名算")
    void aMissingSourceAttributeStillGovernsTheTarget() {
        MappedUser mapped = fieldMapper.map(sourceUser(), Map.of("rules", List.of(
                Map.of("source", "no_such_column", "target", "employeeNo"))));

        assertEquals(0, mapped.getMappedFieldCount());
        assertTrue(mapped.safeMappedTargets().contains("employeeNo"));
    }

    @Test
    @DisplayName("取到值的规则既计数又记名")
    void anAppliedRuleGovernsAndCounts() {
        MappedUser mapped = fieldMapper.map(sourceUser(), Map.of("rules", List.of(
                Map.of("source", "src", "target", "jobTitle"))));

        assertEquals(1, mapped.getMappedFieldCount());
        assertEquals(List.of("jobTitle"), List.copyOf(mapped.safeMappedTargets()));
        assertEquals("V", mapped.getJobTitle());
    }

    @Test
    @DisplayName("attributes.xxx 一律记成 attributes：扩展属性是整列 JSON，没有「只清掉其中一个键」的语义")
    void attributeSuffixedTargetsAreGovernedAsTheWholeColumn() {
        MappedUser mapped = fieldMapper.map(sourceUser(), Map.of("rules", List.of(
                Map.of("source", "src", "target", FieldMapper.ATTRIBUTES_PREFIX + "cost_center"),
                Map.of("source", "src", "target", FieldMapper.ATTRIBUTES_PREFIX + "department"))));

        assertTrue(mapped.safeMappedTargets().contains("attributes"),
                "记成带后缀的原名会让它永远匹配不上 nxi_user 的任何一列，等于静默失效");
        assertFalse(mapped.safeMappedTargets().contains(FieldMapper.ATTRIBUTES_PREFIX + "cost_center"));
        assertEquals(List.of("attributes"), List.copyOf(mapped.safeMappedTargets()), "两条规则归一成同一个名字");
    }

    @Test
    @DisplayName("同一个目标被两条规则点名只记一次，顺序按规则顺序")
    void governedNamesAreDeduplicatedAndKeepRuleOrder() {
        MappedUser mapped = fieldMapper.map(sourceUser(), Map.of("rules", List.of(
                Map.of("source", "src", "target", "email"),
                Map.of("source", "src", "target", "nickname"),
                Map.of("source", "gone", "target", "email"))));

        assertEquals(List.of("email", "nickname"), List.copyOf(mapped.safeMappedTargets()));
    }

    @Test
    @DisplayName("目标名为空的规则整条跳过：既不计数也不记名，否则一个空字符串就会进清空判据")
    void aRuleWithoutATargetGovernsNothing() {
        MappedUser mapped = fieldMapper.map(sourceUser(), Map.of("rules", List.of(
                Map.of("source", "src", "target", "  "))));

        assertEquals(0, mapped.getMappedFieldCount());
        assertTrue(mapped.safeMappedTargets().isEmpty());
    }

    @Test
    @DisplayName("没有映射规则时 governed 为空——写入口据此绝不清空，与既往行为逐字节一致")
    void noMappingRulesGovernsNothing() {
        assertTrue(fieldMapper.map(sourceUser(), Map.of()).safeMappedTargets().isEmpty(),
                "连接器归一化字段兜底那一档拿不到「哪一列是真的取了空值」的证据，必须一律按「源没提」处理");
        assertTrue(fieldMapper.map(sourceUser(), null).safeMappedTargets().isEmpty());
    }

    @Test
    @DisplayName("连接器兜底路径同样不带 governed 字段")
    void theConnectorFallbackCarriesNoGovernedFields() {
        assertTrue(MappedUser.fromSource(sourceUser()).safeMappedTargets().isEmpty());
    }

    @Test
    @DisplayName("governed 记的名字与规则里写的目标名逐字一致：写入口按字符串匹配，形状一改就静默失效")
    void governedNamesMatchTheRuleTargetVerbatim() {
        for (String target : FieldMapper.SUPPORTED_TARGETS) {
            MappedUser mapped = fieldMapper.map(sourceUser(), Map.of("rules", List.of(
                    Map.of("source", "gone", "target", target))));
            assertEquals(List.of(target), List.copyOf(mapped.safeMappedTargets()),
                    target + " 记名后变了形状，UserService 拿它在 CLEARABLE_USER_FIELDS 里匹配不到任何一列");
        }
        assertFalse(FieldMapper.SUPPORTED_TARGETS.isEmpty(),
                "词表被清空了，上面那个循环一次都没执行，测试通过但未验证任何内容");
    }

    private static SourceUser sourceUser() {
        return SourceUser.builder()
                .externalId("e-1")
                .username("u-1")
                .mobile("13800000000")
                .rawAttributes(Map.of("src", "V"))
                .build();
    }
}

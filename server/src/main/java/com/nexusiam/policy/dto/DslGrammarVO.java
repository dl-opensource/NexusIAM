package com.nexusiam.policy.dto;

import com.nexusiam.policy.dsl.PolicyGrammar;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.util.List;
import java.util.Map;

/**
 * DSL 语法说明。grammar 字段是完整的语法说明字符串，
 * 其余字段是给前端编辑器做自动补全的结构化元数据。
 */
@Data
@Schema(description = "策略 DSL 语法说明")
public class DslGrammarVO implements Serializable {

    @Schema(description = "DSL 版本")
    private String version;

    @Schema(description = "完整语法说明字符串（EBNF + 语义约定 + 示例）")
    private String grammar;

    @Schema(description = "关键字，供编辑器高亮与补全")
    private List<String> keywords;

    @Schema(description = "运算符")
    private List<String> operators;

    @Schema(description = "effect 可选值")
    private List<String> effects;

    @Schema(description = "内置函数签名")
    private List<String> functions;

    @Schema(description = "变量命名空间及可用属性")
    private Map<String, List<String>> namespaces;

    @Schema(description = "结构化条件运算符枚举")
    private List<String> conditionOps;

    @Schema(description = "可直接载入编辑器的示例策略")
    private List<String> examples;

    public static DslGrammarVO current() {
        DslGrammarVO vo = new DslGrammarVO();
        vo.setVersion(PolicyGrammar.VERSION);
        vo.setGrammar(PolicyGrammar.TEXT);
        vo.setKeywords(PolicyGrammar.KEYWORDS);
        vo.setOperators(PolicyGrammar.OPERATORS);
        vo.setEffects(PolicyGrammar.EFFECTS);
        vo.setFunctions(PolicyGrammar.FUNCTIONS);
        vo.setNamespaces(PolicyGrammar.NAMESPACES);
        vo.setConditionOps(java.util.Arrays.stream(ConditionOp.values()).map(Enum::name).toList());
        vo.setExamples(PolicyGrammar.EXAMPLES);
        return vo;
    }
}

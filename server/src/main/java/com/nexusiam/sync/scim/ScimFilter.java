package com.nexusiam.sync.scim;

import java.util.List;

/**
 * SCIM filter 的抽象语法树（RFC 7643 §3.4.2.2）。
 *
 * <p>{@link #path()} 一律是已经归一化为小写、去掉 URN 前缀后的属性路径，
 * 例如 {@code emails.value}、{@code urn:...enterprise:2.0:User.employeeNumber → employeenumber}。
 * 归一化在解析阶段完成，翻译阶段只需查白名单表，因此用户输入永远不会变成 SQL 片段。</p>
 */
public sealed interface ScimFilter {

    /** 二元比较：eq / ne / co / sw / ew / gt / ge / lt / le。 */
    record Compare(String attrPath, String subAttribute, String op, Object value) implements ScimFilter {

        @Override
        public String path() {
            return subAttribute == null ? attrPath : attrPath + "." + subAttribute;
        }
    }

    /** 存在性判断：pr。 */
    record Present(String attrPath, String subAttribute) implements ScimFilter {

        @Override
        public String path() {
            return subAttribute == null ? attrPath : attrPath + "." + subAttribute;
        }
    }

    /**
     * 值路径过滤：{@code emails[type eq "work"]}（存在满足选择器的元素），
     * 以及 {@code emails[type eq "work"].value pr}（该元素的某字段必须有值）。
     *
     * <p><b>契约</b>：{@link #valueFilter} 内部所有 {@link Compare}/{@link Present} 的
     * {@code attrPath} 都是「元素字段名」（{@code type} / {@code value} / {@code primary} / {@code display}），
     * 不是完整 SCIM 属性路径；{@link ScimQueryBuilder} 依此拼 JSON 路径。</p>
     *
     * @param attrName     多值属性名，如 {@code emails}
     * @param valueFilter  方括号内的选择器
     * @param subAttribute 值路径之后紧跟的子属性；为空表示「存在满足选择器的元素」
     */
    record ValuePath(String attrName, ScimFilter valueFilter, String subAttribute) implements ScimFilter {

        @Override
        public String path() {
            return attrName + "[" + valueFilter.path() + "]"
                    + (subAttribute == null ? "" : "." + subAttribute);
        }
    }

    /**
     * 值路径 + 外层比较：{@code emails[type eq "work"].value eq "alice@example.com"}。
     *
     * <p>{@link ValuePath} 只能表达「存在满足选择器的元素」或 {@code ...value pr}，
     * 无法承载外层运算符与比较值，因此单独立一个节点，避免翻译阶段丢失方括号里的约束。</p>
     *
     * @param attrName     多值属性名，如 {@code emails}
     * @param selector     方括号内的选择器，其中的属性名一律是「元素字段名」
     * @param subAttribute 外层比较作用的元素字段，如 {@code value}
     * @param op           外层比较运算符（{@code pr} 不会走到这里）
     * @param value        外层比较值
     */
    record ValuePathCompare(String attrName, ScimFilter selector, String subAttribute,
                            String op, Object value) implements ScimFilter {

        @Override
        public String path() {
            return attrName + "[" + selector.path() + "]." + subAttribute + " " + op + " " + value;
        }
    }

    record Not(ScimFilter inner) implements ScimFilter {

        @Override
        public String path() {
            return "not(" + inner.path() + ")";
        }
    }

    record And(List<ScimFilter> terms) implements ScimFilter {

        @Override
        public String path() {
            return terms.stream().map(ScimFilter::path).reduce((a, b) -> a + " and " + b).orElse("");
        }
    }

    record Or(List<ScimFilter> terms) implements ScimFilter {

        @Override
        public String path() {
            return terms.stream().map(ScimFilter::path).reduce((a, b) -> a + " or " + b).orElse("");
        }
    }

    /** 便于日志与错误信息回显的规范化文本。 */
    String path();
}

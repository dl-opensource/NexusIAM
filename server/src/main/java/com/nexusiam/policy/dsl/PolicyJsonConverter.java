package com.nexusiam.policy.dsl;

import com.nexusiam.policy.dto.ConditionNode;
import com.nexusiam.policy.dto.ConditionOp;
import com.nexusiam.policy.dto.PolicyDefinitionJson;
import com.nexusiam.policy.dto.PolicyTarget;
import com.nexusiam.policy.dsl.ast.Node;
import com.nexusiam.policy.dsl.ast.PolicyDocument;

import java.util.ArrayList;
import java.util.List;

/**
 * 结构化 JSON 策略 ⇄ DSL 文本的双向转换器。
 *
 * <p>两条路径都以 {@link PolicyDocument} 为中间表示，
 * 保证「可视化编辑器改完能看到等价 DSL」与「DSL 写完能回填可视化编辑器」严格等价。</p>
 */
public final class PolicyJsonConverter {

    private PolicyJsonConverter() {
    }

    // ============================== DSL → JSON ==============================

    public static PolicyDefinitionJson fromDsl(String dsl) {
        return fromDocument(PolicyParser.parse(dsl));
    }

    public static PolicyDefinitionJson fromDocument(PolicyDocument doc) {
        PolicyDefinitionJson json = new PolicyDefinitionJson();
        json.setName(doc.getName());
        json.setDescription(doc.getDescription());
        json.setEffect(doc.safeEffect());
        json.setPriority(doc.safePriority());
        json.setEnabled(doc.getEnabled());
        json.setDryRun(doc.getDryRun());
        json.setObligation(doc.getObligation());
        json.setRiskThreshold(doc.getRiskThreshold());
        json.setRiskAction(doc.getRiskAction());
        json.setStepUpFactors(copy(doc.getStepUpFactors()));

        PolicyTarget target = new PolicyTarget();
        target.setResources(copy(doc.getResources()));
        target.setActions(copy(doc.getActions()));
        target.setSubjectTypes(copy(doc.getSubjectTypes()));
        target.setResourceTypes(copy(doc.getResourceTypes()));
        if (!isEmpty(target.getResources()) || !isEmpty(target.getActions())
                || !isEmpty(target.getSubjectTypes()) || !isEmpty(target.getResourceTypes())) {
            json.setTarget(target);
        }
        json.setCondition(fromClauses(doc.getWhenClauses()));
        return json;
    }

    /** 多条 when 子句之间默认 AND，因此折叠为一个根 AND 分组。 */
    private static ConditionNode fromClauses(List<Node> clauses) {
        if (clauses == null || clauses.isEmpty()) {
            return null;
        }
        if (clauses.size() == 1) {
            return fromNode(clauses.get(0));
        }
        ConditionNode root = new ConditionNode();
        root.setLogic("AND");
        List<ConditionNode> children = new ArrayList<>(clauses.size());
        for (Node clause : clauses) {
            children.add(fromNode(clause));
        }
        root.setConditions(children);
        return root;
    }

    public static ConditionNode fromNode(Node node) {
        if (node == null) {
            return null;
        }
        return switch (node) {
            case Node.Binary binary -> fromBinary(binary);
            case Node.Unary unary -> fromUnary(unary);
            case Node.Between between -> fromBetween(between);
            default -> leaf(DslRenderer.render(node), ConditionOp.TRUTHY, null, null, null);
        };
    }

    private static ConditionNode fromBinary(Node.Binary binary) {
        Node.Op op = binary.op();
        if (op == Node.Op.AND || op == Node.Op.OR) {
            ConditionNode group = new ConditionNode();
            group.setLogic(op == Node.Op.OR ? "OR" : "AND");
            List<ConditionNode> children = new ArrayList<>();
            flatten(binary, op, children);
            group.setConditions(children);
            return group;
        }
        ConditionOp conditionOp = toConditionOp(op);
        String left = DslRenderer.render(binary.left());
        if (op == Node.Op.IN_CIDR) {
            return leaf(left, ConditionOp.IN_CIDR, cidrPattern(binary.right()), null, null);
        }
        List<Object> rightList = asLiteralList(binary.right());
        if (rightList != null) {
            return leaf(left, conditionOp, null, rightList, null);
        }
        return leaf(left, conditionOp, literalValue(binary.right()), null, null);
    }

    /** 解析器产出的是左结合二元链，还原成扁平的分组子节点列表。 */
    private static void flatten(Node.Binary binary, Node.Op op, List<ConditionNode> out) {
        Node left = binary.left();
        if (left instanceof Node.Binary lb && lb.op() == op) {
            flatten(lb, op, out);
        } else {
            out.add(fromNode(left));
        }
        Node right = binary.right();
        if (right instanceof Node.Binary rb && rb.op() == op) {
            flatten(rb, op, out);
        } else {
            out.add(fromNode(right));
        }
    }

    private static ConditionNode fromUnary(Node.Unary unary) {
        ConditionNode inner = fromNode(unary.operand());
        if (unary.op() == Node.Op.NOT) {
            inner.setNegate(!inner.negated());
        }
        return inner;
    }

    private static ConditionNode fromBetween(Node.Between between) {
        return leaf(DslRenderer.render(between.value()), ConditionOp.BETWEEN,
                literalValue(between.low()), null, literalValue(between.high()));
    }

    private static ConditionNode leaf(String left, ConditionOp op, Object right,
                                      List<Object> rightList, Object rightHigh) {
        ConditionNode node = new ConditionNode();
        node.setLeft(left);
        node.setOp(op);
        node.setRight(right);
        node.setRightList(rightList);
        node.setRightHigh(rightHigh);
        node.setValueType(inferValueType(right != null ? right : (rightList == null || rightList.isEmpty()
                ? rightHigh : rightList.get(0))));
        return node;
    }

    private static String inferValueType(Object value) {
        if (value == null) {
            return "AUTO";
        }
        if (value instanceof Boolean) {
            return "BOOLEAN";
        }
        if (value instanceof Number) {
            return "NUMBER";
        }
        return "STRING";
    }

    private static Object cidrPattern(Node right) {
        if (right instanceof Node.FunctionCall call && call.args().size() == 1) {
            Node arg = call.args().get(0);
            List<Object> list = asLiteralList(arg);
            if (list != null) {
                return list;
            }
            return literalValue(arg);
        }
        return literalValue(right);
    }

    private static List<Object> asLiteralList(Node node) {
        if (node instanceof Node.ArrayLiteral array) {
            List<Object> values = new ArrayList<>(array.items().size());
            for (Node item : array.items()) {
                values.add(literalValue(item));
            }
            return values;
        }
        return null;
    }

    private static Object literalValue(Node node) {
        return switch (node) {
            case Node.Literal literal -> literal.value();
            case Node.Unary unary when unary.op() == Node.Op.NEG -> {
                Object inner = literalValue(unary.operand());
                yield inner instanceof Number n ? -n.doubleValue() : inner;
            }
            case Node.ArrayLiteral array -> asLiteralList(array);
            case Node.FunctionCall call -> DslRenderer.render(call);
            default -> DslRenderer.render(node);
        };
    }

    // ============================== JSON → DSL ==============================

    public static String toDsl(PolicyDefinitionJson json) {
        return DslRenderer.renderDocument(toDocument(json));
    }

    public static PolicyDocument toDocument(PolicyDefinitionJson json) {
        if (json == null) {
            throw new PolicySyntaxException(DslError.error(1, 1, "结构化策略定义为空"));
        }
        PolicyDocument doc = new PolicyDocument();
        doc.setName(json.getName());
        doc.setDescription(json.getDescription());
        doc.setEffect(normalizeEffect(json.getEffect(), PolicyDocument.EFFECT_ALLOW));
        doc.setPriority(json.getPriority() == null ? 100 : json.getPriority());
        doc.setEnabled(json.getEnabled());
        doc.setDryRun(json.getDryRun());
        doc.setObligation(json.getObligation());
        doc.setRiskThreshold(json.getRiskThreshold());
        doc.setRiskAction(json.getRiskAction() == null
                ? PolicyDocument.EFFECT_STEP_UP
                : normalizeEffect(json.getRiskAction(), PolicyDocument.EFFECT_STEP_UP));
        doc.setStepUpFactors(copy(json.getStepUpFactors()));
        PolicyTarget target = json.getTarget();
        if (target != null) {
            doc.setResources(copy(target.getResources()));
            doc.setActions(copy(target.getActions()));
            doc.setSubjectTypes(copy(target.getSubjectTypes()));
            doc.setResourceTypes(copy(target.getResourceTypes()));
        }
        ConditionNode condition = json.getCondition();
        if (condition != null) {
            doc.getWhenClauses().addAll(toClauses(condition));
        }
        return doc;
    }

    /** 根分组若是 AND，则每个子条件还原为一条独立 when 子句。 */
    private static List<Node> toClauses(ConditionNode root) {
        List<Node> clauses = new ArrayList<>();
        if (root.isGroup() && !root.negated() && "AND".equals(root.logicOrDefault())
                && root.getConditions() != null && !root.getConditions().isEmpty()) {
            for (ConditionNode child : root.getConditions()) {
                clauses.add(toNode(child));
            }
            return clauses;
        }
        clauses.add(toNode(root));
        return clauses;
    }

    public static Node toNode(ConditionNode node) {
        if (node == null) {
            throw new PolicySyntaxException(DslError.error(1, 1, "条件节点为空"));
        }
        Node result = node.isGroup() ? groupToNode(node) : leafToNode(node);
        if (node.negated()) {
            result = new Node.Unary(Node.Op.NOT, result, 1, 1);
        }
        return result;
    }

    private static Node groupToNode(ConditionNode node) {
        List<ConditionNode> children = node.getConditions();
        if (children == null || children.isEmpty()) {
            throw new PolicySyntaxException(DslError.error(1, 1, "分组条件缺少子条件"));
        }
        Node.Op op = "OR".equals(node.logicOrDefault()) ? Node.Op.OR : Node.Op.AND;
        Node combined = toNode(children.get(0));
        for (int i = 1; i < children.size(); i++) {
            combined = new Node.Binary(op, combined, toNode(children.get(i)), 1, 1);
        }
        return combined;
    }

    private static Node leafToNode(ConditionNode node) {
        ConditionOp op = node.getOp() == null ? ConditionOp.EQ : node.getOp();
        if (op == ConditionOp.TRUTHY) {
            return expression(node.getLeft());
        }
        Node left = expression(node.getLeft());
        if (op == ConditionOp.IS_NULL) {
            return new Node.Binary(Node.Op.EQ, left, new Node.Literal(null, 1, 1), 1, 1);
        }
        if (op == ConditionOp.NOT_NULL) {
            return new Node.Binary(Node.Op.NE, left, new Node.Literal(null, 1, 1), 1, 1);
        }
        if (op == ConditionOp.BETWEEN) {
            Node low = literal(node.getRight());
            Node high = literal(node.getRightHigh());
            if (node.getRightHigh() == null) {
                throw new PolicySyntaxException(DslError.error(1, 1,
                        "BETWEEN 运算符需要 right（下界）与 rightHigh（上界）"));
            }
            return new Node.Between(left, low, high, 1, 1);
        }
        if (op == ConditionOp.IN_CIDR) {
            Node pattern = node.getRightList() != null ? literalList(node.getRightList()) : literal(node.getRight());
            Node cidr = new Node.FunctionCall("cidr", List.of(pattern), 1, 1);
            return new Node.Binary(Node.Op.IN_CIDR, left, cidr, 1, 1);
        }
        Node right = node.getRightList() != null ? literalList(node.getRightList()) : literal(node.getRight());
        return new Node.Binary(toNodeOp(op), left, right, 1, 1);
    }

    private static Node expression(String text) {
        if (text == null || text.isBlank()) {
            throw new PolicySyntaxException(DslError.error(1, 1, "条件缺少左值 left"));
        }
        return PolicyParser.parseExpression(text.trim());
    }

    private static Node literal(Object value) {
        return new Node.Literal(value, 1, 1);
    }

    private static Node literalList(List<Object> values) {
        List<Node> items = new ArrayList<>(values.size());
        for (Object value : values) {
            items.add(new Node.Literal(value, 1, 1));
        }
        return new Node.ArrayLiteral(items, 1, 1);
    }

    private static Node.Op toNodeOp(ConditionOp op) {
        return switch (op) {
            case EQ -> Node.Op.EQ;
            case NE -> Node.Op.NE;
            case GT -> Node.Op.GT;
            case GE -> Node.Op.GE;
            case LT -> Node.Op.LT;
            case LE -> Node.Op.LE;
            case IN -> Node.Op.IN;
            case NOT_IN -> Node.Op.NOT_IN;
            case CONTAINS -> Node.Op.CONTAINS;
            case CONTAINS_ANY -> Node.Op.CONTAINS_ANY;
            case CONTAINS_ALL -> Node.Op.CONTAINS_ALL;
            case MATCHES -> Node.Op.MATCHES;
            case NOT_MATCHES -> Node.Op.NOT_MATCHES;
            case IN_CIDR -> Node.Op.IN_CIDR;
            default -> throw new PolicySyntaxException(DslError.error(1, 1, "运算符 " + op + " 需要右值"));
        };
    }

    private static ConditionOp toConditionOp(Node.Op op) {
        return switch (op) {
            case EQ -> ConditionOp.EQ;
            case NE -> ConditionOp.NE;
            case GT -> ConditionOp.GT;
            case GE -> ConditionOp.GE;
            case LT -> ConditionOp.LT;
            case LE -> ConditionOp.LE;
            case IN -> ConditionOp.IN;
            case NOT_IN -> ConditionOp.NOT_IN;
            case CONTAINS -> ConditionOp.CONTAINS;
            case CONTAINS_ANY -> ConditionOp.CONTAINS_ANY;
            case CONTAINS_ALL -> ConditionOp.CONTAINS_ALL;
            case MATCHES -> ConditionOp.MATCHES;
            case NOT_MATCHES -> ConditionOp.NOT_MATCHES;
            case IN_CIDR -> ConditionOp.IN_CIDR;
            default -> ConditionOp.EQ;
        };
    }

    private static String normalizeEffect(String effect, String fallback) {
        if (effect == null || effect.isBlank()) {
            return fallback;
        }
        return effect.trim().toUpperCase(java.util.Locale.ROOT).replace('-', '_');
    }

    private static List<String> copy(List<String> source) {
        return source == null ? new ArrayList<>() : new ArrayList<>(source);
    }

    private static boolean isEmpty(List<?> list) {
        return list == null || list.isEmpty();
    }
}

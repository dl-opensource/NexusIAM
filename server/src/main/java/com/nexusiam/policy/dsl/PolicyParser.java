package com.nexusiam.policy.dsl;

import com.nexusiam.policy.dsl.ast.Node;
import com.nexusiam.policy.dsl.ast.PolicyDocument;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 策略 DSL 递归下降解析器。
 *
 * <p>完整语法见 {@link PolicyGrammar#TEXT}。解析失败时不抛出零散异常，
 * 而是收集全部错误（含行列号）一次性返回，供前端编辑器逐条标注。</p>
 */
public final class PolicyParser {

    private static final Set<String> LIST_KEYS = Set.of(
            "resource", "resources", "action", "actions",
            "subjecttype", "subjecttypes", "resourcetype", "resourcetypes",
            "stepupfactors", "obligations");

    private static final Set<String> STATEMENT_KEYS = Set.of(
            "effect", "priority", "description", "resource", "resources", "action", "actions",
            "subjecttype", "subjecttypes", "resourcetype", "resourcetypes",
            "stepupfactors", "riskthreshold", "riskaction", "dryrun", "enabled", "obligation", "when");

    private final List<Token> tokens;
    private final List<DslError> errors = new ArrayList<>();
    private int pos;

    /**
     * 表达式嵌套深度上限。
     *
     * <p><b>必须在语法层拦截。</b>解析是递归下降的，{@code primary} 的括号与负号、
     * {@code unaryExpr} 的 NOT 都会自递归，而 DSL 正文（{@code PolicyUpsertRequest.definition}）
     * 没有长度上限。数万个左括号会导致栈溢出，抛出 {@link StackOverflowError}——
     * 它是 {@code Error} 而非 {@code Exception}，{@code PolicyEngine} 与登录链路上的
     * {@code catch (Exception)} 均无法捕获，一次策略保存或试算即可终止请求线程。
     * 在此拦截后，它只是一个带行列号的语法错误。</p>
     *
     * <p>计数在 {@code primary} 与 {@code unaryExpr} 两个入口共用：三条递归路径都必经其中之一，
     * 而兄弟操作数顺序进出、不会累加，因此该计数即真实嵌套深度。
     * 200 层足够任何手写策略（每层括号约占 2 层计数），远小于默认栈可承受的深度。</p>
     */
    private static final int MAX_NESTING_DEPTH = 200;

    private int depth;

    private PolicyParser(List<Token> tokens) {
        this.tokens = tokens;
    }

    /** 解析一段 DSL 文本，可包含多条 policy 声明。 */
    public static List<PolicyDocument> parseProgram(String source) {
        PolicyLexer lexer = new PolicyLexer(source);
        List<Token> tokens = lexer.tokenize();
        PolicyParser parser = new PolicyParser(tokens);
        List<PolicyDocument> documents = parser.program();
        if (!parser.errors.isEmpty()) {
            throw new PolicySyntaxException(parser.errors);
        }
        if (documents.isEmpty()) {
            throw new PolicySyntaxException(DslError.error(1, 1,
                    "未找到任何 policy 声明，策略文本必须以 policy \"名称\" { ... } 开头"));
        }
        return documents;
    }

    /** 解析单条策略，多于一条视为错误。 */
    public static PolicyDocument parse(String source) {
        List<PolicyDocument> documents = parseProgram(source);
        if (documents.size() > 1) {
            PolicyDocument extra = documents.get(1);
            throw new PolicySyntaxException(DslError.error(extra.getLine(), extra.getColumn(),
                    "该字段只允许包含一条 policy 声明，检测到 " + documents.size() + " 条"));
        }
        return documents.get(0);
    }

    /** 仅解析一个布尔条件表达式（供 JSON 结构化策略的单条件校验使用）。 */
    public static Node parseExpression(String source) {
        PolicyLexer lexer = new PolicyLexer(source);
        PolicyParser parser = new PolicyParser(lexer.tokenize());
        Node node = null;
        try {
            node = parser.orExpr();
            if (!parser.check(TokenType.EOF)) {
                parser.fail(parser.peek(), "条件表达式结束后存在多余内容");
            }
        } catch (ParseAbort abort) {
            // 错误已收集在 parser.errors 中，统一在下方抛出
        }
        if (node == null && parser.errors.isEmpty()) {
            parser.errors.add(DslError.error(1, 1, "无法解析的条件表达式"));
        }
        if (!parser.errors.isEmpty()) {
            throw new PolicySyntaxException(parser.errors);
        }
        return node;
    }

    // ============================== 语法产生式 ==============================

    private List<PolicyDocument> program() {
        List<PolicyDocument> documents = new ArrayList<>();
        while (!check(TokenType.EOF)) {
            int before = pos;
            try {
                documents.add(policyDeclaration());
            } catch (ParseAbort abort) {
                synchronizeTopLevel();
            }
            if (pos == before) {
                advance();
            }
        }
        return documents;
    }

    private PolicyDocument policyDeclaration() {
        Token head = peek();
        if (!checkIdent("policy")) {
            fail(head, "期望关键字 policy，实际为 " + head.describe());
        }
        advance();
        PolicyDocument doc = new PolicyDocument();
        doc.setLine(head.line());
        doc.setColumn(head.column());
        if (check(TokenType.STRING)) {
            doc.setName(stringValue(consume(TokenType.STRING, "policy 之后应为策略名称字符串")));
        }
        consume(TokenType.LBRACE, "policy 声明缺少 '{'");
        while (!check(TokenType.RBRACE) && !check(TokenType.EOF)) {
            int before = pos;
            try {
                statement(doc);
            } catch (ParseAbort abort) {
                synchronizeStatement();
            }
            if (pos == before) {
                advance();
            }
        }
        if (check(TokenType.RBRACE)) {
            advance();
        } else {
            fail(peek(), "policy 声明缺少结束符 '}'");
        }
        if (doc.getName() == null || doc.getName().isBlank()) {
            errors.add(DslError.error(head.line(), head.column(), "policy 缺少名称"));
        }
        return doc;
    }

    private void statement(PolicyDocument doc) {
        Token key = peek();
        if (!check(TokenType.IDENT)) {
            fail(key, "期望策略属性名（effect/priority/resource/action/when 等），实际为 " + key.describe());
        }
        String name = normalizeKey(key.text());
        if (!STATEMENT_KEYS.contains(name)) {
            fail(key, "未知的策略属性 '" + key.text() + "'，可用属性：" + String.join(", ",
                    "effect", "priority", "description", "resource", "action", "subjectType",
                    "resourceType", "stepUpFactors", "riskThreshold", "riskAction", "obligation",
                    "dryRun", "enabled", "when"));
        }
        advance();
        if ("when".equals(name)) {
            whenStatement(doc);
            return;
        }
        Token separator = peek();
        if (check(TokenType.ASSIGN) || check(TokenType.EQ) || check(TokenType.IN) || check(TokenType.COLON)) {
            advance();
        } else {
            fail(separator, "属性 '" + key.text() + "' 之后应为 '=' ，实际为 " + separator.describe());
        }
        switch (name) {
            case "effect" -> doc.setEffect(effectValue(valueToken()));
            case "priority" -> doc.setPriority((int) numberValue(valueToken(), "priority"));
            case "riskthreshold" -> doc.setRiskThreshold((int) numberValue(valueToken(), "riskThreshold"));
            case "riskaction" -> doc.setRiskAction(effectValue(valueToken()));
            case "description" -> doc.setDescription(stringValue(valueToken()));
            case "obligation" -> doc.setObligation(stringValue(valueToken()));
            case "dryrun" -> doc.setDryRun(booleanValue(valueToken()));
            case "enabled" -> doc.setEnabled(booleanValue(valueToken()));
            case "stepupfactors" -> doc.setStepUpFactors(stringList(name));
            case "resource", "resources" -> doc.setResources(stringList(name));
            case "action", "actions" -> doc.setActions(stringList(name));
            case "subjecttype", "subjecttypes" -> doc.setSubjectTypes(stringList(name));
            case "resourcetype", "resourcetypes" -> doc.setResourceTypes(stringList(name));
            default -> fail(peek(), "属性 '" + key.text() + "' 暂不支持");
        }
    }

    private void whenStatement(PolicyDocument doc) {
        if (check(TokenType.LBRACE)) {
            advance();
            while (!check(TokenType.RBRACE) && !check(TokenType.EOF)) {
                int before = pos;
                try {
                    doc.getWhenClauses().add(orExpr());
                    if (check(TokenType.COMMA)) {
                        advance();
                    }
                } catch (ParseAbort abort) {
                    synchronizeClause();
                }
                if (pos == before) {
                    advance();
                }
            }
            if (check(TokenType.RBRACE)) {
                advance();
            } else {
                fail(peek(), "when 代码块缺少结束符 '}'");
            }
            return;
        }
        doc.getWhenClauses().add(orExpr());
    }

    private Node orExpr() {
        Node left = andExpr();
        while (check(TokenType.OR)) {
            Token op = advance();
            Node right = andExpr();
            left = new Node.Binary(Node.Op.OR, left, right, op.line(), op.column());
        }
        return left;
    }

    private Node andExpr() {
        Node left = unaryExpr();
        while (check(TokenType.AND)) {
            Token op = advance();
            Node right = unaryExpr();
            left = new Node.Binary(Node.Op.AND, left, right, op.line(), op.column());
        }
        return left;
    }

    private Node unaryExpr() {
        enterNesting(peek());
        try {
            if (check(TokenType.NOT)) {
                Token op = advance();
                return new Node.Unary(Node.Op.NOT, unaryExpr(), op.line(), op.column());
            }
            return comparisonExpr();
        } finally {
            depth--;
        }
    }

    private Node comparisonExpr() {
        Node left = primary();
        Token token = peek();
        Node.Op op = switch (token.type()) {
            case EQ -> Node.Op.EQ;
            case NE -> Node.Op.NE;
            case GT -> Node.Op.GT;
            case GE -> Node.Op.GE;
            case LT -> Node.Op.LT;
            case LE -> Node.Op.LE;
            case CONTAINS -> Node.Op.CONTAINS;
            case CONTAINS_ANY -> Node.Op.CONTAINS_ANY;
            case CONTAINS_ALL -> Node.Op.CONTAINS_ALL;
            case MATCHES -> Node.Op.MATCHES;
            default -> null;
        };
        if (op != null) {
            advance();
            Node right = primary();
            return new Node.Binary(op, left, right, token.line(), token.column());
        }
        if (check(TokenType.IN)) {
            advance();
            if (check(TokenType.CIDR)) {
                Token cidr = advance();
                Node pattern = cidrOperand(cidr);
                return new Node.Binary(Node.Op.IN_CIDR, left, pattern, token.line(), token.column());
            }
            Node right = primary();
            return new Node.Binary(Node.Op.IN, left, right, token.line(), token.column());
        }
        if (check(TokenType.NOT)) {
            Token not = advance();
            if (check(TokenType.IN)) {
                advance();
                if (check(TokenType.CIDR)) {
                    Token cidr = advance();
                    return new Node.Unary(Node.Op.NOT,
                            new Node.Binary(Node.Op.IN_CIDR, left, cidrOperand(cidr),
                                    not.line(), not.column()),
                            not.line(), not.column());
                }
                return new Node.Binary(Node.Op.NOT_IN, left, primary(), not.line(), not.column());
            }
            if (check(TokenType.MATCHES)) {
                advance();
                return new Node.Binary(Node.Op.NOT_MATCHES, left, primary(), not.line(), not.column());
            }
            Node.Op negatedSetOp = switch (peek().type()) {
                case CONTAINS -> Node.Op.CONTAINS;
                case CONTAINS_ANY -> Node.Op.CONTAINS_ANY;
                case CONTAINS_ALL -> Node.Op.CONTAINS_ALL;
                default -> null;
            };
            if (negatedSetOp != null) {
                advance();
                return new Node.Unary(Node.Op.NOT,
                        new Node.Binary(negatedSetOp, left, primary(), not.line(), not.column()),
                        not.line(), not.column());
            }
            if (check(TokenType.BETWEEN)) {
                Token between = advance();
                Node low = primary();
                consume(TokenType.AND, "between 表达式缺少 'and' 分隔符");
                Node high = primary();
                return new Node.Unary(Node.Op.NOT,
                        new Node.Between(left, low, high, between.line(), between.column()),
                        not.line(), not.column());
            }
            fail(not, "not 之后应为 in / matches / contains / containsAny / containsAll / between");
        }
        if (check(TokenType.BETWEEN)) {
            Token between = advance();
            Node low = primary();
            consume(TokenType.AND, "between 表达式缺少 'and' 分隔符");
            Node high = primary();
            return new Node.Between(left, low, high, between.line(), between.column());
        }
        return left;
    }

    private Node cidrOperand(Token cidrToken) {
        if (check(TokenType.STRING)) {
            Token literal = advance();
            return new Node.FunctionCall("cidr",
                    List.of(new Node.Literal(stringValue(literal), literal.line(), literal.column())),
                    cidrToken.line(), cidrToken.column());
        }
        if (check(TokenType.LBRACK)) {
            Node array = arrayLiteral();
            return new Node.FunctionCall("cidr", List.of(array), cidrToken.line(), cidrToken.column());
        }
        fail(peek(), "cidr 之后应为网段字符串或网段数组");
        return null;
    }

    private Node primary() {
        Token token = peek();
        enterNesting(token);
        try {
            switch (token.type()) {
                case LPAREN -> {
                    advance();
                    Node inner = orExpr();
                    consume(TokenType.RPAREN, "缺少右括号 ')'");
                    return inner;
                }
                case LBRACK -> {
                    return arrayLiteral();
                }
                case STRING -> {
                    advance();
                    return new Node.Literal(stringValue(token), token.line(), token.column());
                }
                case NUMBER -> {
                    advance();
                    return new Node.Literal(token.value(), token.line(), token.column());
                }
                case TRUE, FALSE -> {
                    advance();
                    return new Node.Literal(token.value(), token.line(), token.column());
                }
                case NULL -> {
                    advance();
                    return new Node.Literal(null, token.line(), token.column());
                }
                case MINUS -> {
                    advance();
                    Node operand = primary();
                    return new Node.Unary(Node.Op.NEG, operand, token.line(), token.column());
                }
                case CIDR -> {
                    if (peek(1).type() == TokenType.LPAREN) {
                        advance();
                        return functionArgs("cidr", token);
                    }
                    fail(token, "cidr 必须以 cidr(\"网段\") 或 in cidr \"网段\" 形式使用");
                }
                case IDENT -> {
                    if (peek(1).type() == TokenType.LPAREN) {
                        advance();
                        return functionArgs(token.text(), token);
                    }
                    return variable();
                }
                default -> fail(token, "无法解析的表达式元素 " + token.describe());
            }
            return null;
        } finally {
            depth--;
        }
    }

    private Node functionArgs(String name, Token nameToken) {
        consume(TokenType.LPAREN, "函数 " + name + " 缺少 '('");
        List<Node> args = new ArrayList<>();
        if (!check(TokenType.RPAREN)) {
            args.add(orExpr());
            while (check(TokenType.COMMA)) {
                advance();
                args.add(orExpr());
            }
        }
        consume(TokenType.RPAREN, "函数 " + name + " 缺少 ')'");
        return new Node.FunctionCall(name.toLowerCase(Locale.ROOT), args, nameToken.line(), nameToken.column());
    }

    private Node arrayLiteral() {
        Token open = consume(TokenType.LBRACK, "缺少 '['");
        List<Node> items = new ArrayList<>();
        if (!check(TokenType.RBRACK)) {
            items.add(orExpr());
            while (check(TokenType.COMMA)) {
                advance();
                if (check(TokenType.RBRACK)) {
                    break;
                }
                items.add(orExpr());
            }
        }
        consume(TokenType.RBRACK, "数组字面量缺少 ']'");
        return new Node.ArrayLiteral(items, open.line(), open.column());
    }

    private Node.Variable variable() {
        Token first = consume(TokenType.IDENT, "期望变量名");
        StringBuilder path = new StringBuilder(first.text());
        while (check(TokenType.DOT)) {
            advance();
            Token part = peek();
            if (check(TokenType.IDENT)) {
                advance();
                path.append('.').append(part.text());
            } else if (part.type() == TokenType.STRING) {
                advance();
                path.append('.').append(stringValue(part));
            } else {
                fail(part, "'.' 之后应为属性名，实际为 " + part.describe());
            }
        }
        List<String> segments = Arrays.asList(path.toString().split("\\."));
        return new Node.Variable(path.toString(), segments, first.line(), first.column());
    }

    // ============================== 元数据取值 ==============================

    private Token valueToken() {
        Token token = peek();
        if (token.type() == TokenType.STRING || token.type() == TokenType.NUMBER
                || token.type() == TokenType.TRUE || token.type() == TokenType.FALSE
                || token.type() == TokenType.NULL || token.type() == TokenType.IDENT) {
            return advance();
        }
        fail(token, "期望一个取值，实际为 " + token.describe());
        return null;
    }

    private List<String> stringList(String key) {
        Token token = peek();
        if (token.type() == TokenType.LBRACK) {
            List<String> values = new ArrayList<>();
            advance();
            if (!check(TokenType.RBRACK)) {
                values.add(stringValue(valueToken()));
                while (check(TokenType.COMMA)) {
                    advance();
                    if (check(TokenType.RBRACK)) {
                        break;
                    }
                    values.add(stringValue(valueToken()));
                }
            }
            consume(TokenType.RBRACK, "数组字面量缺少 ']'");
            return values;
        }
        String raw = stringValue(valueToken());
        if (LIST_KEYS.contains(key) && raw != null && raw.contains(",")) {
            List<String> values = new ArrayList<>();
            for (String part : raw.split(",")) {
                if (!part.isBlank()) {
                    values.add(part.trim());
                }
            }
            return values;
        }
        return raw == null ? new ArrayList<>() : new ArrayList<>(List.of(raw));
    }

    private String stringValue(Token token) {
        if (token == null) {
            return null;
        }
        if (token.type() == TokenType.STRING) {
            return token.value() == null ? token.text() : String.valueOf(token.value());
        }
        if (token.type() == TokenType.IDENT || token.type() == TokenType.NUMBER
                || token.type() == TokenType.TRUE || token.type() == TokenType.FALSE) {
            return token.text();
        }
        fail(token, "期望字符串，实际为 " + token.describe());
        return null;
    }

    private long numberValue(Token token, String field) {
        if (token == null || token.type() != TokenType.NUMBER) {
            fail(token, field + " 应为数字");
        }
        return ((Number) token.value()).longValue();
    }

    private boolean booleanValue(Token token) {
        if (token != null && token.type() == TokenType.NUMBER) {
            return ((Number) token.value()).longValue() != 0;
        }
        String text = stringValue(token);
        return "true".equalsIgnoreCase(text) || "1".equals(text) || "yes".equalsIgnoreCase(text);
    }

    private String effectValue(Token token) {
        String text = stringValue(token);
        if (text == null) {
            fail(token, "effect 取值应为 ALLOW / DENY / STEP_UP");
            return PolicyDocument.EFFECT_ALLOW;
        }
        String normalized = text.trim().toUpperCase(Locale.ROOT).replace('-', '_');
        if (!Set.of("ALLOW", "DENY", "STEP_UP").contains(normalized)) {
            errors.add(DslError.error(token.line(), token.column(),
                    "effect 取值 '" + text + "' 非法，仅支持 ALLOW / DENY / STEP_UP"));
        }
        return normalized;
    }

    private String normalizeKey(String text) {
        return text.replace("_", "").replace("-", "").toLowerCase(Locale.ROOT);
    }

    // ============================== 错误处理与恢复 ==============================

    private void synchronizeTopLevel() {
        while (!check(TokenType.EOF)) {
            if (checkIdent("policy")) {
                return;
            }
            advance();
        }
    }

    private void synchronizeStatement() {
        while (!check(TokenType.EOF) && !check(TokenType.RBRACE)) {
            if (check(TokenType.IDENT) && STATEMENT_KEYS.contains(normalizeKey(peek().text()))) {
                return;
            }
            advance();
        }
    }

    private void synchronizeClause() {
        while (!check(TokenType.EOF) && !check(TokenType.RBRACE)) {
            if (check(TokenType.IDENT) && STATEMENT_KEYS.contains(normalizeKey(peek().text()))) {
                return;
            }
            if (check(TokenType.AND) || check(TokenType.OR)) {
                advance();
                return;
            }
            advance();
        }
    }

    /** 进入一层嵌套；超限按普通语法错误中止，退出时由调用方的 finally 归还深度。 */
    private void enterNesting(Token at) {
        if (++depth > MAX_NESTING_DEPTH) {
            fail(at, "表达式嵌套深度超过上限 " + MAX_NESTING_DEPTH + "，请拆分条件或改用结构化定义");
        }
    }

    private void fail(Token token, String message) {
        Token at = token == null ? peek() : token;
        errors.add(DslError.error(at.line(), at.column(), message));
        throw new ParseAbort();
    }

    private boolean check(TokenType type) {
        return peek().type() == type;
    }

    private boolean checkIdent(String text) {
        return check(TokenType.IDENT) && peek().text().equalsIgnoreCase(text);
    }

    private Token peek() {
        return tokens.get(Math.min(pos, tokens.size() - 1));
    }

    private Token peek(int offset) {
        return tokens.get(Math.min(pos + offset, tokens.size() - 1));
    }

    private Token advance() {
        Token token = peek();
        if (pos < tokens.size() - 1) {
            pos++;
        }
        return token;
    }

    private Token consume(TokenType type, String message) {
        if (!check(type)) {
            fail(peek(), message + "，实际为 " + peek().describe());
        }
        return advance();
    }

    private static final class ParseAbort extends RuntimeException {
        ParseAbort() {
            super(null, null, false, false);
        }
    }
}

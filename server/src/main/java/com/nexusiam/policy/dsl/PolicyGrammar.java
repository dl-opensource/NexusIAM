package com.nexusiam.policy.dsl;

import java.util.List;
import java.util.Map;

/**
 * 策略 DSL 的完整语法说明。作为常量内嵌于代码，
 * 通过 {@code GET /api/v1/policies/dsl-grammar} 暴露给前端策略编辑器做语法提示。
 */
public final class PolicyGrammar {

    private PolicyGrammar() {
    }

    public static final String VERSION = "1.0";

    /** EBNF 形式的完整文法。 */
    public static final String TEXT = """
            NexusIAM Policy DSL v1.0 —— 策略即代码语法说明
            ====================================================

            一、文法（EBNF）
            ----------------------------------------------------
            program        := policyDecl*
            policyDecl     := "policy" STRING? "{" statement* "}"
            statement      := metaStmt | whenStmt
            metaStmt       := metaKey ("=" | ":" | "in") metaValue
            metaKey        := effect | priority | description | resource | resources
                            | action | actions | subjectType | resourceType
                            | stepUpFactors | riskThreshold | riskAction
                            | obligation | dryRun | enabled
            metaValue      := STRING | NUMBER | BOOLEAN | arrayLit
            arrayLit       := "[" [ expr ("," expr)* ] "]"
            whenStmt       := "when" ( "{" clause* "}" | expr )
            clause         := orExpr                       (* 多条 clause 之间隐式 AND *)

            orExpr         := andExpr ( ("or" | "||") andExpr )*
            andExpr        := unaryExpr ( ("and" | "&&") unaryExpr )*
            unaryExpr      := ("not" | "!") unaryExpr | comparison
            comparison     := primary [ compOp primary
                                      | "in" ["cidr"] primary
                                      | "not" ("in" ["cidr"] | "matches" | setOp) primary
                                      | "not" "between" primary "and" primary
                                      | setOp primary
                                      | "between" primary "and" primary ]
            compOp         := "==" | "!=" | "<>" | ">" | ">=" | "<" | "<="
            setOp          := "contains" | "containsAny" | "containsAll" | "matches"
            primary        := "(" orExpr ")" | funcCall | arrayLit | variable
                            | STRING | NUMBER | "true" | "false" | "null" | "-" primary
            funcCall       := IDENT "(" [ orExpr ("," orExpr)* ] ")"
            variable       := IDENT ("." IDENT)*

            注释：# 到行尾、// 到行尾、/* 块注释 */
            字符串：双引号或单引号，支持 \\n \\t \\" \\' \\\\ 转义

            二、运算符优先级（由低到高）
            ----------------------------------------------------
            1. or / ||
            2. and / &&
            3. not / !
            4. == != > >= < <= in "not in" contains containsAny containsAll matches "not matches" between "in cidr"
            5. 一元负号 -
            6. 变量、字面量、函数调用、括号

            三、变量命名空间
            ----------------------------------------------------
            subject.*       主体（用户 / 服务账号 / Agent）
                            id, username, name, type, status, userType, tenantId,
                            roles[], groups[], orgIds[], permissions[], depart,
                            onBehalfOf, delegationId, attributes.<自定义键>
            resource.*      被访问资源
                            id, name, type, owner, tags[], sensitivity, appId,
                            attributes.<自定义键>
            action          操作动词，如 read / write / delete / approve / *
            environment.*   运行时环境
                            ip, geo, country, city, hour, minute, weekday, date,
                            deviceCompliant, trustedDevice, riskScore, riskLevel,
                            authMethod, sessionAge, mfaUsed, userAgent, network,
                            以及调用方传入的任意自定义键
            time.*          当前时间（服务端时钟）
                            now, year, month, dayOfMonth, hour, minute, weekday, date
            request.*       pepSource, traceId, dryRun

            四、内置函数
            ----------------------------------------------------
            cidr("10.0.0.0/8")            构造网段匹配器，配合 in / contains 使用
            cidr(["10.0.0.0/8","172.16.0.0/12"])  多网段，命中任一即可
            count(x)                      集合 / 数组 / 字符串长度，null 记 0
            len(x)                        count 的别名
            lower(x) / upper(x)           大小写转换
            daysBetween(a, b)             两个日期或时间戳相差的天数（绝对值）
            now()                         当前时间
            inTimeRange("09:00","18:00")  当前 environment 时刻是否落在时段内，跨零点自动处理
            onBehalfOf()                  Agent 委派场景下返回被代理用户 ID，未委派返回 null

            五、null 语义（属性缺失保护）
            ----------------------------------------------------
            访问不存在的属性一律返回 null，不抛异常。
            null 参与 ==  时：两侧同为 null 才为 true
            null 参与 !=  时：恰好一侧为 null 才为 true
            null 参与 > >= < <= between in contains matches 时：结果为 false
            因此某个属性没传，只会让依赖它的单条判断为 false，策略不会整体报错。

            六、求值约束与字符串匹配规则
            ----------------------------------------------------
            单次求值的 AST 节点访问步数上限由
            nexusiam.policy.engine.max-evaluation-steps 控制（默认 2000），
            超限的策略判定为 INDETERMINATE 并在 evaluationPath 中说明原因。

            == / != 对字符串大小写敏感；
            in / not in / contains / containsAny / containsAll / matches 对字符串大小写不敏感；
            matches 使用通配符而非正则：* 匹配任意长度字符，? 匹配单个字符。
            左值为集合时，in / matches 按「任一元素命中即为真」判定，
            例如 subject.orgIds in [20, 30]、resource.tags matches "p*"。
            between a and b 是闭区间，且允许反写上下界（between 21 and 9 等价于 between 9 and 21）。
            数字与数字字符串会自动按数值比较（"9" > 8 为 true）。

            七、完整示例
            ----------------------------------------------------
            policy "生产数据库访问" {
              effect = DENY
              priority = 10
              description = "DBA 在非工作时间或非内网操作生产库时直接拒绝"
              resource = "db:prod:*"
              action in ["write", "delete", "*"]
              riskThreshold = 70
              riskAction = DENY

              when {
                subject.roles contains "dba"
                and (environment.ip in cidr "10.0.0.0/8" or environment.geo == "CN")
                and environment.hour between 9 and 21
              }
            }

            policy "高危资源需升级认证" {
              effect = STEP_UP
              priority = 20
              resource = "app:finance:*"
              stepUpFactors = ["MFA", "PASSKEY"]

              when {
                resource.sensitivity == "HIGH"
                or environment.riskScore > 40
                or environment.deviceCompliant == false
              }
            }
            """;

    public static final List<String> KEYWORDS = List.of(
            "policy", "effect", "priority", "description", "resource", "resources",
            "action", "actions", "subjectType", "resourceType", "stepUpFactors",
            "riskThreshold", "riskAction", "obligation", "dryRun", "enabled", "when",
            "and", "or", "not", "in", "cidr", "contains", "containsAny", "containsAll",
            "matches", "between", "true", "false", "null");

    public static final List<String> OPERATORS = List.of(
            "==", "!=", "<>", ">", ">=", "<", "<=", "and", "&&", "or", "||", "not", "!",
            "in", "not in", "in cidr", "contains", "containsAny", "containsAll",
            "matches", "not matches", "between ... and ...");

    public static final List<String> EFFECTS = List.of("ALLOW", "DENY", "STEP_UP");

    public static final List<String> FUNCTIONS = List.of(
            "cidr(pattern)", "cidr([patterns])", "count(x)", "len(x)", "lower(x)", "upper(x)",
            "daysBetween(a,b)", "now()", "inTimeRange(from,to)", "onBehalfOf()");

    public static final Map<String, List<String>> NAMESPACES = Map.of(
            "subject", List.of("id", "username", "name", "type", "status", "userType", "tenantId",
                    "roles", "groups", "orgIds", "permissions", "depart", "department",
                    "onBehalfOf", "delegationId", "attributes"),
            "resource", List.of("id", "name", "type", "owner", "tags", "sensitivity", "appId", "attributes"),
            "environment", List.of("ip", "geo", "country", "city", "hour", "minute", "weekday", "date",
                    "deviceCompliant", "trustedDevice", "riskScore", "riskLevel", "authMethod",
                    "sessionAge", "mfaUsed", "userAgent", "network"),
            "time", List.of("now", "year", "month", "dayOfMonth", "hour", "minute", "weekday", "date"),
            "request", List.of("pepSource", "traceId", "dryRun"),
            "action", List.of());

    public static final List<String> EXAMPLES = List.of(
            """
            policy "只读访客" {
              effect = ALLOW
              priority = 100
              resource = "app:portal:*"
              action = "read"
            }""",
            """
            policy "生产库写操作限制" {
              effect = DENY
              priority = 10
              resource = "db:prod:*"
              action in ["write", "delete"]
              when {
                not (subject.roles contains "dba")
                or environment.ip not in cidr "10.0.0.0/8"
                or environment.hour not between 9 and 21
              }
            }""",
            """
            policy "高敏资源要求设备合规" {
              effect = STEP_UP
              priority = 20
              resource = "*"
              stepUpFactors = ["MFA"]
              when {
                resource.sensitivity in ["HIGH", "CRITICAL"] or environment.deviceCompliant == false
              }
            }""",
            """
            policy "Agent 委派范围" {
              effect = DENY
              priority = 5
              subjectType = "AGENT"
              when {
                onBehalfOf() == null or subject.roles not containsAll ["agent", "delegated"]
              }
            }""",
            """
            policy "职责分离：申请人不得自审" {
              effect = DENY
              priority = 1
              resource = "approval:*"
              action = "approve"
              when { resource.owner == subject.username }
            }""");
}

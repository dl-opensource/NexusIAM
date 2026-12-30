package com.nexusiam.sync.scim;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.toolkit.support.SFunction;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserGroupEntity;
import com.nexusiam.identity.support.UserStatusFlow;
import com.nexusiam.sync.scim.ScimAttributeIndex.Kind;
import com.nexusiam.sync.scim.ScimAttributeIndex.Target;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Consumer;

/**
 * 把 {@link ScimFilterParser} 产出的 AST 翻译成 MyBatis-Plus 查询条件（RFC 7644 §3.4.2.2）。
 *
 * <h2>SQL 注入防线</h2>
 * <ol>
 *   <li>属性名只用来<b>查白名单</b>（{@link ScimAttributeIndex}），命不中直接 400 {@code invalidFilter}；
 *       出现在 SQL 文本里的表名 / 列名 / JSON 路径 / JSON 字段名全部是本仓库里的字面量常量。</li>
 *   <li>比较值一律通过 {@code wrapper.apply("... {0} ...", value)} 的占位符下发，
 *       MyBatis-Plus 会替换成 {@code #{ew.paramNameValuePairs.MPGENVALn}} 预编译参数，永不拼接。</li>
 *   <li>运算符来自解析器的枚举白名单；{@code LIKE} 额外做 {@code %/_/!} 转义并显式声明
 *       {@code ESCAPE '!'}，避免用户输入变成通配符。</li>
 * </ol>
 *
 * <h2>多值属性</h2>
 * {@code emails / phoneNumbers / ims / photos / addresses / roles / entitlements /
 * x509Certificates} 存在 {@code nxi_user.extra} 的 {@code $.scim.*} 数组里，
 * 统一用 {@code JSON_TABLE} 展开成关系行再判断，因此
 * {@code emails[type eq "work" and primary eq true].value sw "alice"} 这种「同一元素内多条件」
 * 也能正确求值，不会退化成跨元素的错误匹配。{@code emails.value} / {@code phoneNumbers.value}
 * 另外冗余在 {@code email} / {@code mobile} 列上，等值与模糊匹配先走列（可用索引）再 OR 上 JSON。
 *
 * <h2>已知取舍</h2>
 * <ul>
 *   <li>多值属性上的 {@code gt/ge/lt/le} 没有良定义的全序语义，返回 400 {@code invalidFilter}；
 *       但值路径内部的同一比较是允许的（在 JSON_TABLE 投影列上按字符串序比较）。</li>
 *   <li>{@code members.value} / {@code members.$ref} 只支持 {@code eq / ne / pr}。</li>
 * </ul>
 */
public final class ScimQueryBuilder {

    /** {@code nxi_user} 上承载 SCIM 扩展报文的 JSON 列名（字面量，非用户输入）。 */
    private static final String EXTRA = "extra";

    /** LIKE 的转义符，SQL 里显式声明 {@code ESCAPE '!'}。 */
    private static final char ESCAPE = '!';

    /** 表名全是字面量；成员子查询需要相关引用（MyBatis-Plus 不给主表起别名）。 */
    private static final String GROUP_TABLE = "nxi_user_group";
    private static final String GROUP_MEMBER_TABLE = "nxi_group_member";
    private static final String USER_TABLE = "nxi_user";
    private static final String USER_ORG_TABLE = "nxi_user_org";
    private static final String ORG_TABLE = "nxi_org";

    /** JSON_TABLE 投影别名，固定字面量。 */
    private static final String JT_ALIAS = "scim_jt";

    private static final String GROUP_SUPPORTED =
            "id, displayName, members, members.value, members.$ref, members.display, meta.created, meta.lastModified";

    private static final Set<String> COMPARE_OPS = Set.of("eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le");

    private ScimQueryBuilder() {
    }

    /** 资源类型：决定查哪张白名单表。 */
    private enum Resource {
        USER, GROUP
    }

    /**
     * 条件下发接口。把两种实体的 wrapper 抽掉，翻译逻辑只写一份；
     * 所有 {@code apply} 的 SQL 片段都由本类拼装，调用方无法注入。
     */
    private interface Cond {

        void apply(String sql, Object... params);

        void and(Consumer<Cond> nested);

        void or(Consumer<Cond> nested);

        void not(Consumer<Cond> nested);
    }

    private record UserCond(LambdaQueryWrapper<UserEntity> wrapper) implements Cond {

        @Override
        public void apply(String sql, Object... params) {
            wrapper.apply(sql, params);
        }

        @Override
        public void and(Consumer<Cond> nested) {
            wrapper.and(w -> nested.accept(new UserCond(w)));
        }

        @Override
        public void or(Consumer<Cond> nested) {
            wrapper.or(w -> nested.accept(new UserCond(w)));
        }

        @Override
        public void not(Consumer<Cond> nested) {
            wrapper.not(w -> nested.accept(new UserCond(w)));
        }
    }

    private record GroupCond(LambdaQueryWrapper<UserGroupEntity> wrapper) implements Cond {

        @Override
        public void apply(String sql, Object... params) {
            wrapper.apply(sql, params);
        }

        @Override
        public void and(Consumer<Cond> nested) {
            wrapper.and(w -> nested.accept(new GroupCond(w)));
        }

        @Override
        public void or(Consumer<Cond> nested) {
            wrapper.or(w -> nested.accept(new GroupCond(w)));
        }

        @Override
        public void not(Consumer<Cond> nested) {
            wrapper.not(w -> nested.accept(new GroupCond(w)));
        }
    }

    /**
     * JSON_TABLE 里的一个元素字段谓词。
     *
     * @param field 白名单规范化后的 JSON 键名（如 {@code value} / {@code type} / {@code $ref}）
     * @param op    {@code eq ne co sw ew gt ge lt le pr isnull notnull}
     * @param value 已按 {@code op} 处理好的绑定值（模糊匹配已带 {@code %} 且已转义）
     */
    private record Pred(String field, String op, Object value) {
    }

    // ============================== 入口 ==============================

    /** 构造一个带租户隔离的用户查询 wrapper，{@code filter} 可为 null。 */
    public static LambdaQueryWrapper<UserEntity> userWrapper(long tenantId, ScimFilter filter) {
        LambdaQueryWrapper<UserEntity> wrapper = new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getTenantId, tenantId);
        if (filter != null) {
            translate(new UserCond(wrapper), filter, Resource.USER);
        }
        return wrapper;
    }

    /** 构造一个带租户隔离的用户组查询 wrapper，{@code filter} 可为 null。 */
    public static LambdaQueryWrapper<UserGroupEntity> groupWrapper(long tenantId, ScimFilter filter) {
        LambdaQueryWrapper<UserGroupEntity> wrapper = new LambdaQueryWrapper<UserGroupEntity>()
                .eq(UserGroupEntity::getTenantId, tenantId);
        if (filter != null) {
            translate(new GroupCond(wrapper), filter, Resource.GROUP);
        }
        return wrapper;
    }

    /**
     * 应用 {@code sortBy} / {@code sortOrder}。排序列取自白名单，未登记的属性返回
     * 400 {@code invalidSyntax}（RFC 7644 §3.12）；再补一个 {@code id} 次序键保证分页稳定。
     */
    public static void applyUserSort(LambdaQueryWrapper<UserEntity> wrapper, String sortBy, String sortOrder) {
        String normalized = ScimFilterParser.normalizeAttribute(sortBy);
        boolean descending = descending(sortOrder);
        SFunction<UserEntity, ?> column = null;
        if (normalized != null && !normalized.isBlank()) {
            column = ScimAttributeIndex.userSort(normalized);
            if (column == null) {
                throw ScimException.invalidSyntax("sortBy does not reference a supported User attribute: " + sortBy);
            }
        }
        if (column == null) {
            column = UserEntity::getId;
        } else if ("id".equals(normalized)) {
            column = null;
        }
        if (column == null) {
            if (descending) {
                wrapper.orderByDesc(UserEntity::getId);
            } else {
                wrapper.orderByAsc(UserEntity::getId);
            }
            return;
        }
        if (descending) {
            wrapper.orderByDesc(column).orderByDesc(UserEntity::getId);
        } else {
            wrapper.orderByAsc(column).orderByAsc(UserEntity::getId);
        }
    }

    /** Group 版排序，规则同 {@link #applyUserSort}。 */
    public static void applyGroupSort(LambdaQueryWrapper<UserGroupEntity> wrapper, String sortBy, String sortOrder) {
        String normalized = ScimFilterParser.normalizeAttribute(sortBy);
        boolean descending = descending(sortOrder);
        SFunction<UserGroupEntity, ?> column = null;
        if (normalized != null && !normalized.isBlank()) {
            column = ScimAttributeIndex.groupSort(normalized);
            if (column == null) {
                throw ScimException.invalidSyntax("sortBy does not reference a supported Group attribute: " + sortBy);
            }
        }
        if (column == null || "id".equals(normalized)) {
            if (descending) {
                wrapper.orderByDesc(UserGroupEntity::getId);
            } else {
                wrapper.orderByAsc(UserGroupEntity::getId);
            }
            return;
        }
        if (descending) {
            wrapper.orderByDesc(column).orderByDesc(UserGroupEntity::getId);
        } else {
            wrapper.orderByAsc(column).orderByAsc(UserGroupEntity::getId);
        }
    }

    /** {@code sortOrder} 解析：ascending（默认）/ descending，其它值一律 400 invalidSyntax。 */
    public static boolean descending(String sortOrder) {
        if (sortOrder == null || sortOrder.isBlank()) {
            return false;
        }
        String value = sortOrder.trim().toLowerCase(Locale.ROOT);
        return switch (value) {
            case "descending", "desc" -> true;
            case "ascending", "asc" -> false;
            default -> throw ScimException.invalidSyntax(
                    "sortOrder must be 'ascending' or 'descending', got: " + sortOrder);
        };
    }

    // ============================== AST → SQL ==============================

    private static void translate(Cond cond, ScimFilter filter, Resource resource) {
        switch (filter) {
            case ScimFilter.And and -> {
                for (ScimFilter term : and.terms()) {
                    translate(cond, term, resource);
                }
            }
            case ScimFilter.Or or -> {
                List<ScimFilter> terms = or.terms();
                ScimFilter first = terms.get(0);
                cond.and(inner -> translate(inner, first, resource));
                for (int i = 1; i < terms.size(); i++) {
                    ScimFilter term = terms.get(i);
                    cond.or(inner -> translate(inner, term, resource));
                }
            }
            case ScimFilter.Not not -> cond.not(inner -> translate(inner, not.inner(), resource));
            default -> translateAtom(cond, filter, resource);
        }
    }

    private static void translateAtom(Cond cond, ScimFilter atom, Resource resource) {
        switch (atom) {
            case ScimFilter.Compare compare -> compare(cond, compare, resource);
            case ScimFilter.Present present -> present(cond, present, resource);
            case ScimFilter.ValuePath valuePath -> valuePath(cond, valuePath.attrName(), valuePath.valueFilter(),
                    valuePath.subAttribute(), null, null, resource);
            case ScimFilter.ValuePathCompare compare -> valuePath(cond, compare.attrName(), compare.selector(),
                    compare.subAttribute(), compare.op(), compare.value(), resource);
            default -> throw ScimException.invalidFilter("Unsupported filter expression: " + atom.path());
        }
    }

    // ============================== 比较 ==============================

    private static void compare(Cond cond, ScimFilter.Compare compare, Resource resource) {
        String path = compare.path();
        String op = requireCompareOp(compare.op(), path);
        if (resource == Resource.GROUP && groupMemberCompare(cond, path, op, compare.value())) {
            return;
        }
        if (resource == Resource.USER && userRelationCompare(cond, path, op, compare.value())) {
            return;
        }
        Target target = resolve(path, resource);
        if (target == null) {
            throw ScimException.invalidFilter(unsupportedDetail(path, resource));
        }
        if (target.kind() == Kind.ACTIVE) {
            activeCompare(cond, op, compare.value());
            return;
        }
        Object value = coerce(target, compare.value(), path);
        if (value == null) {
            nullCompare(cond, target, op, path);
            return;
        }
        if (target.column() != null && target.arrayPath() != null) {
            compoundCompare(cond, target, op, value, path);
            return;
        }
        if (target.arrayPath() != null) {
            arrayCompare(cond, target, op, value, path);
            return;
        }
        if (target.jsonPath() != null) {
            jsonScalarCompare(cond, target, op, value);
            return;
        }
        columnCompare(cond, target.column(), op, value);
    }

    private static String requireCompareOp(String op, String path) {
        if (op != null && COMPARE_OPS.contains(op)) {
            return op;
        }
        throw ScimException.invalidFilter("Unsupported operator '" + op + "' on attribute '" + path + "'");
    }

    /** {@code active} 落在 {@code status} 列上：true ⇒ ACTIVE，false ⇒ 任何非 ACTIVE 状态。 */
    private static void activeCompare(Cond cond, String op, Object raw) {
        Boolean flag = ScimGuard.asBoolean(raw);
        if (flag == null) {
            throw ScimException.invalidFilter("'active' must be compared with a boolean, got: " + raw);
        }
        String active = UserStatusFlow.ACTIVE;
        switch (op) {
            case "eq" -> cond.apply(flag.booleanValue() ? "status = {0}" : "(status IS NULL OR status <> {0})", active);
            case "ne" -> cond.apply(flag.booleanValue() ? "(status IS NULL OR status <> {0})" : "status = {0}", active);
            default -> throw ScimException.invalidFilter("Operator '" + op + "' is not supported on 'active'");
        }
    }

    /** 普通列比较。列名来自白名单字面量，值走占位符。 */
    private static void columnCompare(Cond cond, String column, String op, Object value) {
        switch (op) {
            case "eq" -> cond.apply(column + " = {0}", value);
            case "ne" -> cond.apply("(" + column + " IS NULL OR " + column + " <> {0})", value);
            case "co", "sw", "ew" -> cond.apply(column + " LIKE {0} ESCAPE '!'", like(value, op));
            case "gt" -> cond.apply(column + " > {0}", value);
            case "ge" -> cond.apply(column + " >= {0}", value);
            case "lt" -> cond.apply(column + " < {0}", value);
            case "le" -> cond.apply(column + " <= {0}", value);
            default -> throw ScimException.invalidFilter("Unsupported operator: " + op);
        }
    }

    /** {@code extra} 里的标量 JSON 属性比较。 */
    private static void jsonScalarCompare(Cond cond, Target target, String op, Object value) {
        String expr = "JSON_UNQUOTE(JSON_EXTRACT(" + EXTRA + ", '" + target.jsonPath() + "'))";
        switch (op) {
            case "eq" -> cond.apply(expr + " = {0}", value);
            case "ne" -> cond.apply("(" + expr + " IS NULL OR " + expr + " <> {0})", value);
            case "co", "sw", "ew" -> cond.apply(expr + " LIKE {0} ESCAPE '!'", like(value, op));
            case "gt" -> cond.apply(expr + " > {0}", value);
            case "ge" -> cond.apply(expr + " >= {0}", value);
            case "lt" -> cond.apply(expr + " < {0}", value);
            case "le" -> cond.apply(expr + " <= {0}", value);
            default -> throw ScimException.invalidFilter("Unsupported operator: " + op);
        }
    }

    /**
     * 只有 JSON 数组落点的多值属性（{@code ims.value}、{@code addresses.locality} 等）。
     * 数组之间没有全序语义，排序类运算符直接拒绝。
     */
    private static void arrayCompare(Cond cond, Target target, String op, Object value, String path) {
        if (isOrdering(op)) {
            throw ScimException.invalidFilter("Operator '" + op
                    + "' is not supported on the multi-valued attribute '" + path + "'");
        }
        if ("ne".equals(op)) {
            Pred positive = elementPred(target.elementField(), "eq", value, path);
            cond.not(inner -> emitJsonTable(inner, target.arrayPath(), List.of(positive)));
            return;
        }
        emitJsonTable(cond, target.arrayPath(), List.of(elementPred(target.elementField(), op, value, path)));
    }

    /**
     * 列 + JSON 数组双写属性（{@code emails.value} → {@code email} 列，
     * {@code phoneNumbers.value} → {@code mobile} 列）。
     * 等值 / 模糊匹配先命中列（可走索引），再 OR 上 JSON 展开结果。
     */
    private static void compoundCompare(Cond cond, Target target, String op, Object value, String path) {
        if (isOrdering(op)) {
            // 数组内元素没有全序语义，退化成只比较冗余列
            columnCompare(cond, target.column(), op, value);
            return;
        }
        if ("ne".equals(op)) {
            Pred positive = elementPred(target.elementField(), "eq", value, path);
            cond.not(inner -> compoundMatch(inner, target, "eq", positive));
            return;
        }
        compoundMatch(cond, target, op, elementPred(target.elementField(), op, value, path));
    }

    /** {@code positive} 必须是 {@code eq} / {@code co} / {@code sw} / {@code ew} 之一的正向谓词。 */
    private static void compoundMatch(Cond cond, Target target, String op, Pred positive) {
        String column = target.column();
        List<Object> params = new ArrayList<>(2);
        String columnSql;
        if ("eq".equals(op)) {
            columnSql = column + " = {0}";
            params.add(positive.value());
        } else {
            columnSql = column + " LIKE {0} ESCAPE '!'";
            params.add(positive.value());
        }
        params.add(positive.value());
        String jsonSql = jsonTableExists(target.arrayPath(), List.of(positive), 1);
        cond.apply("(" + columnSql + " OR " + jsonSql + ")", params.toArray());
    }

    /** 与 {@code null} 字面量比较：只有 eq / ne 有意义。 */
    private static void nullCompare(Cond cond, Target target, String op, String path) {
        String expr;
        if (target.jsonPath() != null) {
            expr = "JSON_EXTRACT(" + EXTRA + ", '" + target.jsonPath() + "')";
        } else if (target.column() != null) {
            expr = target.column();
        } else {
            throw ScimException.invalidValue(
                    "null comparison is not supported on the multi-valued attribute '" + path + "'");
        }
        switch (op) {
            case "eq" -> cond.apply(expr + " IS NULL");
            case "ne" -> cond.apply(expr + " IS NOT NULL");
            default -> throw ScimException.invalidValue(
                    "Only 'eq' and 'ne' support a null comparison value, got: " + op);
        }
    }

    private static boolean isOrdering(String op) {
        return "gt".equals(op) || "ge".equals(op) || "lt".equals(op) || "le".equals(op);
    }

    // ============================== 存在性 ==============================

    private static void present(Cond cond, ScimFilter.Present present, Resource resource) {
        String path = present.path();
        if (resource == Resource.GROUP) {
            if (isMembersPath(path)) {
                cond.apply(memberExistsSql(null, null));
                return;
            }
            Target target = ScimAttributeIndex.groupTarget(path);
            if (target == null) {
                throw ScimException.invalidFilter(unsupportedDetail(path, resource));
            }
            cond.apply(target.column() + " IS NOT NULL");
            return;
        }
        String attribute = path.contains(".") ? path.substring(0, path.indexOf('.')) : path;
        if (ScimAttributeIndex.isUserRelational(attribute)) {
            cond.apply(userRelationExistsSql("orgids".equals(attribute), null, null));
            return;
        }
        Target target = resolve(path, Resource.USER);
        if (target == null) {
            throw ScimException.invalidFilter(unsupportedDetail(path, resource));
        }
        if (target.arrayPath() != null) {
            List<Pred> preds = List.of(new Pred(target.elementField(), "pr", null));
            if (target.column() == null) {
                emitJsonTable(cond, target.arrayPath(), preds);
                return;
            }
            String column = target.column();
            cond.apply("((" + column + " IS NOT NULL AND " + column + " <> '') OR "
                    + jsonTableExists(target.arrayPath(), preds, 0) + ")");
            return;
        }
        if (target.jsonPath() != null) {
            cond.apply("JSON_EXTRACT(" + EXTRA + ", '" + target.jsonPath() + "') IS NOT NULL");
            return;
        }
        if (target.kind() == Kind.STRING) {
            cond.apply("(" + target.column() + " IS NOT NULL AND " + target.column() + " <> '')");
            return;
        }
        cond.apply(target.column() + " IS NOT NULL");
    }

    // ============================== 值路径 ==============================

    /**
     * {@code emails[type eq "work"]} / {@code emails[type eq "work"].value pr} /
     * {@code emails[type eq "work"].value eq "alice@example.com"} 全部落到同一个 JSON_TABLE 谓词上，
     * 保证「多个条件必须命中同一个数组元素」。
     */
    private static void valuePath(Cond cond, String attrName, ScimFilter selector, String subAttribute,
                                  String op, Object value, Resource resource) {
        if (resource == Resource.GROUP) {
            throw ScimException.invalidFilter("valuePath filters are not supported on Group resources");
        }
        String arrayPath = ScimAttributeIndex.userArrayPath(attrName);
        if (arrayPath == null) {
            throw ScimException.invalidFilter("'" + attrName + "' is not a multi-valued User attribute");
        }
        List<Pred> preds = new ArrayList<>();
        if (selector != null) {
            flattenSelector(attrName, selector, preds);
        }
        if (subAttribute != null) {
            String field = elementField(attrName, subAttribute);
            String path = attrName + "[...]." + subAttribute;
            if (op == null) {
                preds.add(new Pred(field, "pr", null));
            } else {
                preds.add(elementPred(field, requireCompareOp(op, path), value, path));
            }
        }
        if (preds.isEmpty()) {
            throw ScimException.invalidFilter("Empty valuePath selector on '" + attrName + "'");
        }
        emitJsonTable(cond, arrayPath, preds);
    }

    private static void flattenSelector(String attrName, ScimFilter selector, List<Pred> preds) {
        switch (selector) {
            case ScimFilter.And and -> {
                for (ScimFilter term : and.terms()) {
                    flattenSelector(attrName, term, preds);
                }
            }
            case ScimFilter.Compare compare -> {
                String field = elementField(attrName, compare.path());
                String path = attrName + "[]." + field;
                preds.add(elementPred(field, requireCompareOp(compare.op(), path), compare.value(), path));
            }
            case ScimFilter.Present present ->
                    preds.add(new Pred(elementField(attrName, present.path()), "pr", null));
            default -> throw ScimException.invalidFilter("Only 'and'-combined comparisons are supported inside '"
                    + attrName + "[...]', got: " + selector.path());
        }
    }

    /**
     * 生成一个元素字段谓词：布尔字段转成真正的 boolean，模糊匹配加上转义后的通配符，
     * {@code null} 字面量降级成 {@code isnull} / {@code notnull}。
     */
    private static Pred elementPred(String field, String op, Object value, String path) {
        if ("pr".equals(op)) {
            return new Pred(field, "pr", null);
        }
        if (value == null) {
            return switch (op) {
                case "eq" -> new Pred(field, "isnull", null);
                case "ne" -> new Pred(field, "notnull", null);
                default -> throw ScimException.invalidValue(
                        "Only 'eq' and 'ne' support a null comparison value on '" + path + "'");
            };
        }
        Object bound;
        if (ScimAttributeIndex.isBooleanElementField(field)) {
            Boolean flag = ScimGuard.asBoolean(value);
            if (flag == null) {
                throw ScimException.invalidFilter("'" + path + "' must be compared with a boolean, got: " + value);
            }
            bound = flag;
        } else {
            bound = String.valueOf(value);
        }
        return switch (op) {
            case "co", "sw", "ew" -> new Pred(field, op, like(bound, op));
            default -> new Pred(field, op, bound);
        };
    }

    /** 元素字段名归一化；不在白名单里就拒绝，绝不把原文拼进 JSON 路径。 */
    private static String elementField(String attrName, String rawField) {
        String field = rawField == null ? null : rawField.toLowerCase(Locale.ROOT);
        String prefix = attrName + ".";
        if (field != null && field.startsWith(prefix)) {
            field = field.substring(prefix.length());
        }
        String canonical = ScimAttributeIndex.elementField(field);
        if (canonical == null) {
            throw ScimException.invalidFilter("Unsupported sub-attribute '" + rawField + "' on '" + attrName + "'");
        }
        return canonical;
    }

    // ============================== JSON_TABLE ==============================

    /** 生成 JSON_TABLE 存在性子查询，并把绑定值按占位符顺序追加到 {@code params}。 */
    private static void emitJsonTable(Cond cond, String arrayPath, List<Pred> preds) {
        List<Object> params = new ArrayList<>();
        cond.apply(jsonTableSql(arrayPath, preds, 0, params), params.toArray());
    }

    /**
     * 只生成 SQL 文本，占位符下标从 {@code startIdx} 开始；
     * 绑定值由调用方自己收集（用于和其它条件共用一个 {@code apply} 调用）。
     */
    private static String jsonTableExists(String arrayPath, List<Pred> preds, int startIdx) {
        return jsonTableSql(arrayPath, preds, startIdx, new ArrayList<>());
    }

    private static String jsonTableSql(String arrayPath, List<Pred> preds, int startIdx, List<Object> params) {
        Set<String> fields = new LinkedHashSet<>();
        preds.forEach(pred -> fields.add(pred.field()));
        StringBuilder columns = new StringBuilder();
        for (String field : fields) {
            if (!columns.isEmpty()) {
                columns.append(", ");
            }
            columns.append(columnDef(field));
        }
        StringBuilder where = new StringBuilder();
        int index = startIdx;
        for (Pred pred : preds) {
            if (!where.isEmpty()) {
                where.append(" AND ");
            }
            String column = "`" + pred.field() + "`";
            switch (pred.op()) {
                case "pr", "notnull" -> where.append(column).append(" IS NOT NULL");
                case "isnull" -> where.append(column).append(" IS NULL");
                case "eq" -> {
                    params.add(pred.value());
                    where.append(column).append(" = {").append(index++).append('}');
                }
                case "ne" -> {
                    params.add(pred.value());
                    where.append('(').append(column).append(" IS NULL OR ").append(column)
                            .append(" <> {").append(index++).append("})");
                }
                case "co", "sw", "ew" -> {
                    params.add(pred.value());
                    where.append(column).append(" LIKE {").append(index++).append("} ESCAPE '!'");
                }
                case "gt", "ge", "lt", "le" -> {
                    params.add(pred.value());
                    where.append(column).append(' ').append(sqlOperator(pred.op()))
                            .append(" {").append(index++).append('}');
                }
                default -> throw ScimException.invalidFilter("Unsupported operator in valuePath: " + pred.op());
            }
        }
        return "(" + EXTRA + " IS NOT NULL AND EXISTS (SELECT 1 FROM JSON_TABLE(" + EXTRA + ", '"
                + arrayPath + "[*]' COLUMNS (" + columns + ")) AS " + JT_ALIAS + " WHERE " + where + "))";
    }

    private static String sqlOperator(String op) {
        return switch (op) {
            case "gt" -> ">";
            case "ge" -> ">=";
            case "lt" -> "<";
            case "le" -> "<=";
            default -> throw ScimException.invalidFilter("Unsupported operator: " + op);
        };
    }

    /** JSON_TABLE 的列定义；列名与 JSON 路径都取自白名单规范化结果。 */
    private static String columnDef(String field) {
        String path = "$ref".equals(field) ? "$.\"$ref\"" : "$." + field;
        if (ScimAttributeIndex.isBooleanElementField(field)) {
            return "`" + field + "` BOOLEAN PATH '" + path + "'";
        }
        int length = switch (field) {
            case "value", "$ref", "formatted", "streetAddress" -> 2048;
            default -> 255;
        };
        return "`" + field + "` VARCHAR(" + length + ") PATH '" + path + "'";
    }

    // ============================== User.orgIds / User.groups ==============================

    /**
     * 关系表承载的多值属性：{@code orgIds} → {@code nxi_user_org}，{@code groups} → {@code nxi_group_member}。
     * 返回 {@code false} 表示不是这两类路径，交给白名单翻译。
     */
    private static boolean userRelationCompare(Cond cond, String path, String op, Object value) {
        String attribute = path.contains(".") ? path.substring(0, path.indexOf('.')) : path;
        if (!ScimAttributeIndex.isUserRelational(attribute)) {
            return false;
        }
        String field = path.length() == attribute.length() ? "" : path.substring(attribute.length() + 1);
        boolean orgIds = "orgids".equals(attribute);
        switch (field) {
            case "" -> {
                requireEqOrNe(op, path);
                String sql = userRelationExistsSql(orgIds, null, null);
                emitRelation(cond, sql, op, null);
            }
            case "value", "$ref" -> {
                requireEqOrNe(op, path);
                Long id = relatedId(value, field, path);
                emitRelation(cond, userRelationExistsSql(orgIds, orgIds ? "org_id" : "group_id", "="), op, id);
            }
            case "display" -> {
                if (isOrdering(op)) {
                    throw ScimException.invalidFilter("Operator '" + op + "' is not supported on '" + path + "'");
                }
                boolean equality = "eq".equals(op) || "ne".equals(op);
                Object bound = equality ? String.valueOf(value) : like(value, op);
                emitRelation(cond, userRelationExistsSql(orgIds, "name", equality ? "=" : "LIKE"), op, bound);
            }
            default -> throw ScimException.invalidFilter("Unsupported User attribute: " + path);
        }
        return true;
    }

    /** {@code eq} 直接下发，{@code ne} 包一层 NOT；{@code value} 为 null 表示纯存在性判断。 */
    private static void emitRelation(Cond cond, String sql, String op, Object value) {
        if ("ne".equals(op)) {
            if (value == null) {
                cond.not(inner -> inner.apply(sql));
            } else {
                cond.not(inner -> inner.apply(sql, value));
            }
            return;
        }
        if (value == null) {
            cond.apply(sql);
        } else {
            cond.apply(sql, value);
        }
    }

    /**
     * 生成 User 侧的关系存在性子查询。表名 / 列名全是字面量，值走 {@code {0}}。
     * {@code targetColumn} 为 null 时只判断「有没有关联行」。
     */
    private static String userRelationExistsSql(boolean orgIds, String targetColumn, String operator) {
        StringBuilder from = new StringBuilder();
        StringBuilder where = new StringBuilder();
        if (orgIds) {
            from.append(USER_ORG_TABLE).append(" uo");
            where.append("uo.user_id = ").append(USER_TABLE).append(".id");
            if ("name".equals(targetColumn)) {
                from.append(" JOIN ").append(ORG_TABLE).append(" ro ON ro.id = uo.org_id AND ro.deleted = 0");
            }
        } else {
            from.append(GROUP_MEMBER_TABLE).append(" gm");
            where.append("gm.user_id = ").append(USER_TABLE).append(".id");
            if ("name".equals(targetColumn)) {
                from.append(" JOIN ").append(GROUP_TABLE).append(" rg ON rg.id = gm.group_id AND rg.deleted = 0");
            }
        }
        if (targetColumn == null) {
            return "EXISTS (SELECT 1 FROM " + from + " WHERE " + where + ')';
        }
        String predicate;
        if ("name".equals(targetColumn)) {
            String nameColumn = orgIds ? "ro.name" : "rg.name";
            predicate = "LIKE".equals(operator)
                    ? nameColumn + " LIKE {0} ESCAPE '!'"
                    : nameColumn + ' ' + operator + " {0}";
        } else {
            predicate = (orgIds ? "uo.org_id " : "gm.group_id ") + operator + " {0}";
        }
        return "EXISTS (SELECT 1 FROM " + from + " WHERE " + where + " AND " + predicate + ')';
    }

    /** {@code orgIds.value} / {@code orgIds.$ref} / {@code groups.value} 都要解析成正整数 id。 */
    private static Long relatedId(Object value, String field, String path) {
        Long direct = ScimGuard.asLong(value);
        if (direct != null && direct > 0) {
            return direct;
        }
        if ("$ref".equals(field) && value != null) {
            String text = String.valueOf(value);
            int slash = text.lastIndexOf('/');
            Long fromRef = ScimGuard.asLong(slash >= 0 ? text.substring(slash + 1) : text);
            if (fromRef != null && fromRef > 0) {
                return fromRef;
            }
        }
        throw ScimException.invalidValue("'" + path + "' must reference a numeric id, got: " + value);
    }

    // ============================== Group.members ==============================

    private static boolean isMembersPath(String path) {
        return "members".equals(path) || path.startsWith("members.");
    }

    /**
     * Group 的成员关系存在 {@code nxi_group_member}，用相关子查询过滤。
     * 返回 {@code false} 表示这不是 members 路径，交给普通列翻译。
     */
    private static boolean groupMemberCompare(Cond cond, String path, String op, Object value) {
        if (!isMembersPath(path)) {
            return false;
        }
        String field = path.substring("members".length());
        if (!field.isEmpty()) {
            field = field.substring(1);
        }
        switch (field) {
            case "" -> {
                requireEqOrNe(op, path);
                String sql = memberExistsSql(null, null);
                if ("eq".equals(op)) {
                    cond.apply(sql);
                } else {
                    cond.not(inner -> inner.apply(sql));
                }
            }
            case "value", "$ref" -> {
                requireEqOrNe(op, path);
                Long userId = memberUserId(value, field, path);
                String sql = memberExistsSql("user_id", "=");
                if ("eq".equals(op)) {
                    cond.apply(sql, userId);
                } else {
                    cond.not(inner -> inner.apply(sql, userId));
                }
            }
            case "display" -> {
                if (isOrdering(op)) {
                    throw ScimException.invalidFilter("Operator '" + op + "' is not supported on '" + path + "'");
                }
                boolean equality = "eq".equals(op) || "ne".equals(op);
                Object bound = equality ? String.valueOf(value) : like(value, op);
                String sql = memberExistsSql("display_name", equality ? "=" : "LIKE");
                if ("ne".equals(op)) {
                    cond.not(inner -> inner.apply(sql, bound));
                } else {
                    cond.apply(sql, bound);
                }
            }
            default -> throw ScimException.invalidFilter("Unsupported Group attribute: " + path);
        }
        return true;
    }

    private static void requireEqOrNe(String op, String path) {
        if (!"eq".equals(op) && !"ne".equals(op)) {
            throw ScimException.invalidFilter("Operator '" + op + "' is not supported on '" + path
                    + "', only eq / ne / pr are");
        }
    }

    /**
     * 生成成员存在性子查询。{@code userColumn} 为 null 时只判断「有没有成员」；
     * 否则按用户 id 或显示名过滤。表名与列名全是字面量，只有值走 {@code {0}} 占位符。
     */
    private static String memberExistsSql(String userColumn, String operator) {
        StringBuilder sql = new StringBuilder("EXISTS (SELECT 1 FROM ").append(GROUP_MEMBER_TABLE).append(" gm");
        if ("display_name".equals(userColumn)) {
            sql.append(" JOIN ").append(USER_TABLE).append(" mu ON mu.id = gm.user_id AND mu.deleted = 0");
        }
        sql.append(" WHERE gm.group_id = ").append(GROUP_TABLE).append(".id");
        if (userColumn == null) {
            return sql.append(')').toString();
        }
        if ("user_id".equals(userColumn)) {
            return sql.append(" AND gm.user_id ").append(operator).append(" {0})").toString();
        }
        if ("LIKE".equals(operator)) {
            return sql.append(" AND mu.display_name LIKE {0} ESCAPE '!')").toString();
        }
        return sql.append(" AND mu.display_name ").append(operator).append(" {0})").toString();
    }

    /** {@code members.value} / {@code members.$ref} 都必须解析成正整数用户 id。 */
    private static Long memberUserId(Object value, String field, String path) {
        Long direct = ScimGuard.asLong(value);
        if (direct != null && direct > 0) {
            return direct;
        }
        if ("$ref".equals(field) && value != null) {
            String text = String.valueOf(value);
            int slash = text.lastIndexOf('/');
            Long fromRef = ScimGuard.asLong(slash >= 0 ? text.substring(slash + 1) : text);
            if (fromRef != null && fromRef > 0) {
                return fromRef;
            }
        }
        throw ScimException.invalidValue("'" + path + "' must reference a numeric user id, got: " + value);
    }

    // ============================== 公共小工具 ==============================

    /** 白名单查找：先查静态表，再按「多值属性 . 元素字段」动态解析。 */
    private static Target resolve(String path, Resource resource) {
        if (resource == Resource.GROUP) {
            return ScimAttributeIndex.groupTarget(path);
        }
        Target target = ScimAttributeIndex.userTarget(path);
        if (target != null) {
            return target;
        }
        int dot = path.lastIndexOf('.');
        if (dot > 0 && dot < path.length() - 1) {
            String attribute = path.substring(0, dot);
            String field = ScimAttributeIndex.elementField(path.substring(dot + 1));
            String arrayPath = field == null ? null : ScimAttributeIndex.userArrayPath(attribute);
            if (arrayPath != null) {
                return Target.array(path, arrayPath, field);
            }
        }
        return null;
    }

    private static Object coerce(Target target, Object value, String path) {
        if (value == null) {
            return null;
        }
        return switch (target.kind()) {
            case ID -> {
                Long id = ScimGuard.asLong(value);
                if (id == null) {
                    throw ScimException.invalidValue(
                            "'" + path + "' must be compared with a numeric id, got: " + value);
                }
                yield id;
            }
            case DATETIME -> ScimGuard.asDateTime(value);
            case DATE -> ScimGuard.asDate(value);
            case ACTIVE -> ScimGuard.asBoolean(value);
            case STRING -> String.valueOf(value);
        };
    }

    private static String like(Object value, String op) {
        String escaped = escapeLike(String.valueOf(value));
        return switch (op) {
            case "co" -> "%" + escaped + "%";
            case "sw" -> escaped + "%";
            case "ew" -> "%" + escaped;
            default -> escaped;
        };
    }

    /** 转义 LIKE 通配符与转义符本身，配合 {@code ESCAPE '!'} 使用。 */
    private static String escapeLike(String value) {
        StringBuilder builder = new StringBuilder(value.length() + 8);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == ESCAPE || c == '%' || c == '_') {
                builder.append(ESCAPE);
            }
            builder.append(c);
        }
        return builder.toString();
    }

    private static String unsupportedDetail(String path, Resource resource) {
        if (resource == Resource.GROUP) {
            return "Unsupported filter attribute '" + path + "' on Group. Supported: " + GROUP_SUPPORTED;
        }
        return "Unsupported filter attribute '" + path + "' on User. Supported: "
                + ScimAttributeIndex.userFilterablePaths()
                + ", orgIds, orgIds.value, orgIds.$ref, orgIds.display, groups, groups.value, groups.$ref,"
                + " groups.display";
    }
}

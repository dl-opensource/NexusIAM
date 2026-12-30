package com.nexusiam.sync.connector;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * DATABASE 身份源的 SQL 与 JDBC 连接串守卫。
 *
 * <p>这里的规则会发到<b>客户方的权威库</b>上执行，而且语句全文由租户管理员在配置里手写，
 * 所以它是安全边界，不是格式偏好。保存期（{@code SourceConfigValidator.requireSelectStatement}）
 * 与运行期（{@code DatabaseConnector.requireReadOnly}）都调本类：分成两份实现会导致
 * 「保存时通过、同步时在客户库上执行未校验的语句」。</p>
 *
 * <p>四条规则各自的理由：</p>
 * <ol>
 *   <li><b>只允许单条只读查询</b>：以 {@code SELECT}/{@code WITH}/{@code (} 开头，且不含分号。
 *       分号那一条在开了 {@code allowMultiQueries} 的驱动上不是形式问题，而是后面那段确实会执行。</li>
 *   <li><b>拒绝 {@code INTO OUTFILE}/{@code INTO DUMPFILE}</b>：{@code SELECT} 开头、
 *       没有分号、形式上完全只读，但它是 MySQL 在<b>数据库服务器</b>上写文件；
 *       配上 {@code FILE} 权限的账号，这一步通常即向 web 目录写入 shell。</li>
 *   <li><b>拒绝加锁子句</b>（{@code FOR UPDATE}、{@code LOCK IN SHARE MODE}、{@code FOR SHARE}、
 *       {@code FOR KEY SHARE}）：同步是周期性批量扫描，持排他锁扫描客户的业务表
 *       会使一次同步阻塞生产库的写入。只读扫描不应有锁语义。</li>
 *   <li><b>拒绝数据修改型 CTE</b>：{@code WITH} 既然被允许，就得承认 PostgreSQL 的
 *       {@code WITH x AS (INSERT ... RETURNING *) SELECT * FROM x} 也是「以 WITH 开头的合法查询」
 *       —— 它会真的写数据。因此只对 {@code WITH} 开头的语句再扫一遍写关键字。</li>
 * </ol>
 *
 * <p>扫描前先把字符串字面量、引用标识符与注释整体去掉（见 {@link #stripNonCode}）：
 * 否则 {@code WHERE remark = '请执行 delete 掉旧版本'} 会被当成写语句拒绝，
 * 而 {@code SELECT `update` FROM t}（反引号里是个列名）同样会被误判。
 * 去掉这些内容之后，剩下的独立关键字才是「SQL 结构里的关键字」。</p>
 *
 * <p>{@link #urlViolation} 管另一侧：JDBC 连接串的参数会让<b>驱动</b>在连上之后做额外的事——
 * MySQL 的 {@code autoDeserialize}/{@code queryInterceptors} 是典型的反序列化 RCE 入口，
 * {@code allowLoadLocalInfile} 让服务端把本地任意文件发给数据库端，
 * H2 的 {@code INIT=RUNSCRIPT FROM 'http://…'} 则是连接后即执行一段远程脚本。
 * 这些参数没有任何一个是身份源需要的。</p>
 */
public final class JdbcSourceGuard {

    /** 只读语句允许的开头，与历史行为一致。 */
    private static final Pattern READ_PREFIX = Pattern.compile("^(select|with|\\()");

    /** MySQL 在数据库服务器上写文件的子句。 */
    private static final Pattern FILE_WRITE = Pattern.compile("\\binto\\s+(outfile|dumpfile)\\b");

    /** 加锁子句：MySQL / PostgreSQL / Oracle 的写法都覆盖到。 */
    private static final Pattern LOCK_CLAUSE = Pattern.compile(
            "\\bfor\\s+(no\\s+key\\s+)?(update|share)\\b|\\block\\s+in\\s+share\\s+mode\\b");

    /** 数据修改型 CTE 里的写关键字，只在语句以 {@code WITH} 开头时扫描。 */
    private static final Pattern WRITE_KEYWORD = Pattern.compile("\\b(insert|update|delete|merge)\\b");

    /**
     * JDBC 连接串里禁止出现的驱动参数。
     *
     * <p>判据是 {@code [&;?]参数名=}，所以 {@code autoDeserialize=false} 也会被拒：
     * 参数名出现在连接串里就说明有人在配置驱动行为，而身份源只需要
     * 主机、端口、库名、字符集与超时。留一个「值等于 false 才放行」的判断，
     * 等于让攻击面随驱动的解析细节一起变（不同驱动对同一个参数的取值解析并不一致）。</p>
     */
    private static final Set<String> FORBIDDEN_URL_PARAMS = forbiddenUrlParams();

    private JdbcSourceGuard() {
    }

    /**
     * 判定一条读取语句；允许时返回 {@code null}，否则返回可直接拼进报错文本的原因短语。
     *
     * @param sql 原始语句（允许带首尾空白与结尾分号，调用方按各自语义处理）
     */
    public static String queryViolation(String sql) {
        if (sql == null || sql.isBlank()) {
            // 「缺不缺语句」是必填校验的事，本方法只管形态，不给它加第二重职责
            return null;
        }
        String executable = executableCommentViolation(sql);
        if (executable != null) {
            return executable;
        }
        String code = stripNonCode(sql).toLowerCase(Locale.ROOT);
        if (code.isEmpty()) {
            return null;
        }
        if (!READ_PREFIX.matcher(code).find()) {
            return "只允许 SELECT / WITH 查询语句，禁止写入或 DDL";
        }
        if (code.indexOf(';') >= 0) {
            return "不允许包含分号（禁止多语句拼接）";
        }
        if (FILE_WRITE.matcher(code).find()) {
            return "不允许 INTO OUTFILE / INTO DUMPFILE：那是在数据库服务器上写文件，"
                    + "配合 FILE 权限的账号可以直接落地可执行脚本";
        }
        if (LOCK_CLAUSE.matcher(code).find()) {
            return "不允许加锁子句（FOR UPDATE / FOR SHARE / LOCK IN SHARE MODE）："
                    + "同步是周期性批量扫描，给业务表加行锁会直接堵住源系统的写入";
        }
        if (code.startsWith("with") && WRITE_KEYWORD.matcher(code).find()) {
            return "WITH 语句里不允许包含 INSERT / UPDATE / DELETE / MERGE："
                    + "PostgreSQL 的数据修改型 CTE 会以「看着是查询」的形式真的写数据";
        }
        return null;
    }

    /**
     * 拒绝 MySQL/MariaDB 的可执行注释：{@code /*!}、{@code /*!50000}、{@code /*M!} 这三种开头。
     *
     * <p>这类注释的内容会被数据库<b>真的执行</b>，而 {@link #stripNonCode} 会把整段注释抹成空格——
     * 于是守卫校验的是「去掉注释后的语句」、客户库执行的是「带注释的语句」，只读校验被整个绕过
     * （{@code SELECT /*!50000 INTO OUTFILE '/var/www/shell.php' *&#47; 1} 看着是纯查询）。
     * 与 {@code stripNonCode} 同样引号感知：字面量/引用标识符里的 {@code /*!} 只是文本，不会被执行，故放行；
     * 普通注释整段跳过，行注释里的 {@code /*!} 也不在执行位置。</p>
     */
    private static String executableCommentViolation(String sql) {
        int i = 0;
        while (i < sql.length()) {
            char c = sql.charAt(i);
            char next = i + 1 < sql.length() ? sql.charAt(i + 1) : '\0';
            if (c == '\'' || c == '"' || c == '`') {
                i = closingQuote(sql, i, c);
                continue;
            }
            if (c == '-' && next == '-') {
                i = indexOfNewline(sql, i);
                continue;
            }
            if (c == '/' && next == '*') {
                int after = i + 2;
                char marker = after < sql.length() ? sql.charAt(after) : '\0';
                boolean executable = marker == '!'
                        || ((marker == 'M' || marker == 'm')
                        && after + 1 < sql.length() && sql.charAt(after + 1) == '!');
                if (executable) {
                    return "不允许 MySQL/MariaDB 可执行注释（/*! ... */ 或 /*M! ... */）："
                            + "注释内容会被数据库真的执行，而守卫校验的是去掉注释后的语句，等于绕过只读校验";
                }
                int closer = sql.indexOf("*/", i + 2);
                i = closer < 0 ? sql.length() : closer + 2;
                continue;
            }
            i++;
        }
        return null;
    }

    /**
     * 判定 JDBC 连接串；允许时返回 {@code null}，否则返回原因短语（含命中的参数名）。
     *
     * <p>报错文本里只出现参数名，不回显连接串——连接串常带口令，
     * 而这句话会被写进同步明细与控制台报错。</p>
     */
    public static String urlViolation(String url) {
        if (url == null || url.isBlank()) {
            return null;
        }
        String lower = url.toLowerCase(Locale.ROOT);
        Set<String> hit = new LinkedHashSet<>();
        for (String param : FORBIDDEN_URL_PARAMS) {
            Matcher matcher = Pattern.compile("[&;?]" + Pattern.quote(param) + "\\s*=").matcher(lower);
            if (matcher.find()) {
                hit.add(param);
            }
        }
        if (hit.isEmpty()) {
            return null;
        }
        return "JDBC 连接串含有身份源不需要的驱动参数 " + hit
                + "：这类参数会让驱动在连接后实例化任意类、反序列化结果集、"
                + "把服务端本地文件送出去或执行远程脚本（H2 的 INIT=RUNSCRIPT），"
                + "等于把应用服务器交给被连接的那一侧；请只保留主机、端口、库名、字符集与超时参数";
    }

    /**
     * 去掉字符串字面量、引用标识符与注释，只留下 SQL 结构本身。
     *
     * <p>替换位置一律用空格补齐，因此 {@code select} 与 {@code from} 之间不会因为删掉内容而粘连，
     * 关键字边界判断（{@code \\b}）才能保持准确。</p>
     */
    static String stripNonCode(String sql) {
        StringBuilder out = new StringBuilder(sql.length());
        int i = 0;
        while (i < sql.length()) {
            char c = sql.charAt(i);
            char next = i + 1 < sql.length() ? sql.charAt(i + 1) : '\0';
            int end;
            if (c == '-' && next == '-') {
                end = indexOfNewline(sql, i);
            } else if (c == '/' && next == '*') {
                int closer = sql.indexOf("*/", i + 2);
                end = closer < 0 ? sql.length() : closer + 2;
            } else if (c == '\'' || c == '"' || c == '`') {
                end = closingQuote(sql, i, c);
            } else {
                out.append(c);
                i++;
                continue;
            }
            // 删掉的内容用等长空格补回，下标必须前进到 end：
            // 用「补了几个空格」当新下标会让带注释的 SQL 陷入死循环
            out.append(" ".repeat(end - i));
            i = end;
        }
        return out.toString().trim();
    }

    /** 找到与 {@code start} 处引号配对的结束位置（含结束引号）；没有配对时吃到串尾。 */
    private static int closingQuote(String sql, int start, char quote) {
        int i = start + 1;
        while (i < sql.length()) {
            char c = sql.charAt(i);
            if (c == '\\' && quote != '`' && i + 1 < sql.length()) {
                // 反斜杠转义：\' 不是结束引号（MySQL 默认允许这种写法）
                i += 2;
                continue;
            }
            if (c == quote) {
                if (i + 1 < sql.length() && sql.charAt(i + 1) == quote) {
                    // SQL 标准的双写引号表示一个引号字符，不是结束
                    i += 2;
                    continue;
                }
                return i + 1;
            }
            i++;
        }
        return sql.length();
    }

    private static int indexOfNewline(String sql, int from) {
        int nl = sql.indexOf('\n', from);
        return nl < 0 ? sql.length() : nl;
    }

    private static Set<String> forbiddenUrlParams() {
        Set<String> params = new LinkedHashSet<>();
        // MySQL / MariaDB Connector-J：反序列化与本地文件
        params.add("autodeserialize");
        params.add("deserializetimestamp");
        params.add("allowloadlocalinfile");
        params.add("allowurlinlocalinfile");
        params.add("allowloadlocalinfileinpath");
        params.add("uselocalinfileread");
        params.add("queryinterceptors");
        params.add("statementinterceptors");
        params.add("exceptioninterceptors");
        // 连接生命周期拦截器同样是任意类实例化入口；allowMultiQueries 会让分号后那段语句真的执行
        params.add("connectionlifecycleinterceptors");
        params.add("allowmultiqueries");
        params.add("propertiestransform");
        params.add("socketfactory");
        params.add("valuefactory");
        params.add("metadatapath");
        params.add("logger");
        params.add("loggerconfigurationfile");
        params.add("serverconfig");
        // H2：连上就跑一段脚本（可以从 http:// 取）
        params.add("init");
        params.add("runscript");
        // PostgreSQL：sslsocketfactory 同样是任意类实例化入口
        params.add("sslsocketfactory");
        params.add("sslfactory");
        params.add("loggerfile");
        return Collections.unmodifiableSet(params);
    }
}

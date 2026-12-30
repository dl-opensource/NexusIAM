package com.nexusiam.sync.connector;

import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.sync.SyncConstants;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * CSV 文件身份源连接器。
 *
 * <p>数据来源三选一，优先级 {@code csvContent}（内存/上传缓冲）→ {@code filePath}（服务器本地路径）→
 * {@code fileUrl}（http/https 远程下载）。分隔符、引号符、转义符、注释符、字符集、是否含表头均可配置，
 * 解析基于 commons-csv。</p>
 *
 * <p>{@code filePath} 是<b>管理员写的一个路径</b>，而服务端会把文件内容当成 CSV 读进来、
 * 把每一列原样放进用户属性——不加约束时，填 {@code /etc/passwd}、{@code /proc/self/environ}
 * 或应用自己的 {@code application.yml} 就是一次服务端任意文件读，内容还会顺着同步明细往外冒。
 * 因此这一类来源被钉在 {@code nexusiam.identity-source.csv.base-dir}（缺省跟随 {@code nexusiam.data-dir}）下面，
 * 相对路径按该目录解析，绝对路径规范化后必须仍在该目录内。</p>
 *
 * <p>列名映射交给 {@code FieldMapper}：每行都会把「表头名 → 单元格值」原样放进
 * {@link SourceUser#getRawAttributes()}，因此 field_mapping 里直接写 CSV 的表头名即可
 * （无表头时列名为 {@code col1..colN}，或用 {@code columns} 配置显式命名）。
 * 未配置映射时，连接器按常见中英文表头做一次尽力识别。</p>
 *
 * <p>组织来自 {@code orgColumns}（多级部门路径列）或 {@code orgColumn}（单列，可按
 * {@code orgSeparator} 拆多值 / {@code orgPathSeparator} 拆层级），据此构建部门树。</p>
 */
@Slf4j
@Component
public class CsvConnector extends HttpConnectorSupport {

    public static final int DEFAULT_PAGE_SIZE = 1000;
    public static final int DEFAULT_MAX_RECORDS = 200000;
    public static final long DEFAULT_MAX_FILE_BYTES = 64L * 1024 * 1024;

    /** 游标状态位：已解析出的 CSV 文本，避免翻页时重复读盘 / 重复下载。 */
    private static final String STATE_CONTENT = "resolvedContent";

    /**
     * {@code filePath} 的允许范围。缺省跟 {@code nexusiam.data-dir}（与 KEK 文件同一目录），
     * 因为那是本应用唯一一个「运维会往里放数据文件」的位置；
     * 确实需要读别处的目录时由运维显式改这一项，而不是把校验关掉。
     */
    @Value("${nexusiam.identity-source.csv.base-dir:${nexusiam.data-dir:data}}")
    private String csvBaseDir = "data";

    private static final List<String> DEFAULT_EXTERNAL_ID_COLUMNS =
            List.of("externalId", "external_id", "employeeId", "employee_id", "employeeNo", "employee_no",
                    "staffId", "staff_id", "id", "工号", "员工编号", "唯一标识");
    private static final List<String> DEFAULT_USERNAME_COLUMNS =
            List.of("username", "userName", "user_name", "account", "loginName", "login_name", "uid",
                    "用户名", "账号", "登录名");
    private static final List<String> DEFAULT_DISPLAY_NAME_COLUMNS =
            List.of("displayName", "display_name", "name", "fullName", "full_name", "realName", "real_name",
                    "姓名", "名称", "真实姓名");
    private static final List<String> DEFAULT_EMAIL_COLUMNS =
            List.of("email", "mail", "eMail", "workEmail", "work_email", "邮箱", "电子邮箱", "邮件");
    private static final List<String> DEFAULT_MOBILE_COLUMNS =
            List.of("mobile", "phone", "phoneNumber", "phone_number", "telephone", "telephoneNumber",
                    "手机", "手机号", "电话");
    private static final List<String> DEFAULT_STATUS_COLUMNS =
            List.of("status", "state", "accountStatus", "account_status", "enabled", "active", "状态", "启用");
    private static final List<String> DEFAULT_NICKNAME_COLUMNS =
            List.of("nickname", "nickName", "nick_name", "alias", "昵称", "别名");
    private static final List<String> DEFAULT_EMPLOYEE_NO_COLUMNS =
            List.of("employeeNo", "employee_no", "employeeNumber", "employee_number", "jobNumber", "job_number",
                    "工号", "员工号");
    private static final List<String> DEFAULT_JOB_TITLE_COLUMNS =
            List.of("jobTitle", "job_title", "title", "position", "职位", "岗位", "职务");
    private static final List<String> DEFAULT_HIRE_DATE_COLUMNS =
            List.of("hireDate", "hire_date", "entryDate", "entry_date", "joinDate", "join_date",
                    "入职日期", "入职时间");
    private static final List<String> DEFAULT_LAST_MODIFIED_COLUMNS =
            List.of("lastModified", "last_modified", "updatedAt", "updated_at", "modifyTime", "modify_time",
                    "更新时间", "修改时间");
    private static final Set<String> ACTIVE_WORDS =
            Set.of("active", "enabled", "enable", "normal", "true", "1", "y", "yes", "在职", "启用", "正常", "有效");
    private static final Set<String> SUSPENDED_WORDS =
            Set.of("disabled", "disable", "inactive", "frozen", "locked", "resigned", "terminated", "false",
                    "0", "n", "no", "停用", "禁用", "离职", "冻结", "锁定", "无效");

    @Override
    public String type() {
        return SyncConstants.TYPE_CSV;
    }

    @Override
    public ConnectorCapabilities capabilities() {
        return new ConnectorCapabilities(true, true, true, false, false, false, true);
    }

    // ============================== 自检 ==============================

    @Override
    public void testConnection(SourceConfig cfg) {
        String content = resolveContent(cfg);
        try (CSVParser parser = CSVParser.parse(content, format(cfg))) {
            List<String> columns = parser.getHeaderNames();
            log.debug("CSV 自检成功 sourceId={} columns={} bytes={}",
                    cfg.getSourceId(), columns, content.getBytes(charset(cfg)).length);
            if (columns.isEmpty() && cfg.list("columns", new ArrayList<>()).isEmpty()) {
                throw ConnectorException.connectFailed("CSV 未配置表头且未提供 columns 列名，无法解析", null);
            }
        } catch (IOException e) {
            throw ConnectorException.connectFailed("CSV 解析失败: " + safeMessage(e), e);
        }
    }

    // ============================== 拉取 ==============================

    @Override
    public PullResult pullFull(SourceConfig cfg, PullCursor cursor) {
        return pull(cfg, cursor, null);
    }

    @Override
    public PullResult pullIncremental(SourceConfig cfg, Instant since, PullCursor cursor) {
        return pull(cfg, cursor, since);
    }

    /** 一次调用只返回一页（默认 1000 行），翻页由 SyncEngine 依据 hasMore + cursor 驱动。 */
    private PullResult pull(SourceConfig cfg, PullCursor cursor, Instant since) {
        PullCursor state = cursor == null ? PullCursor.first(pageSize(cfg)) : cursor;
        if (state.getPageSize() <= 0) {
            state.setPageSize(pageSize(cfg));
        }
        int pageSize = state.getPageSize();
        long offset = Math.max(0, (state.getPageNum() - 1) * (long) pageSize);
        int maxRecords = Math.max(1, cfg.intVal("maxRecords", DEFAULT_MAX_RECORDS));

        List<Map<String, Object>> rows = new ArrayList<>();
        boolean hasMore = false;
        boolean truncated = false;
        long consumed = 0;
        Object cached = state.getState().get(STATE_CONTENT);
        String content = cached instanceof String text ? text : resolveContent(cfg);
        if (cached == null) {
            state.getState().put(STATE_CONTENT, content);
        }
        try (CSVParser parser = CSVParser.parse(content, format(cfg))) {
            Iterator<CSVRecord> it = parser.iterator();
            while (it.hasNext()) {
                CSVRecord record = it.next();
                if (consumed++ < offset) {
                    continue;
                }
                if (rows.size() >= pageSize) {
                    hasMore = true;
                    break;
                }
                rows.add(toAttributes(record, parser));
                if (consumed >= maxRecords) {
                    // 命中上限后再探一行：区分「恰好读满、文件已尽」与「文件里还有更多、被截断」。
                    // 截断轮 hasMore 仍为 false 让翻页收尾，但引擎据此拒绝删除检测、不推进水位。
                    truncated = it.hasNext();
                    if (truncated) {
                        log.warn("CSV 身份源读取达到 maxRecords 上限 {}，源侧仍有未读记录，已截断 sourceId={}",
                                maxRecords, cfg.getSourceId());
                    }
                    break;
                }
            }
        } catch (IOException e) {
            throw ConnectorException.record("CSV 解析失败: " + safeMessage(e), e);
        }

        List<SourceUser> users = new ArrayList<>();
        List<List<String>> orgPaths = new ArrayList<>();
        int skipped = 0;
        for (Map<String, Object> row : rows) {
            SourceUser user = toSourceUser(cfg, row);
            if (user.getExternalId() == null && user.getUsername() == null) {
                skipped++;
                continue;
            }
            if (since != null && user.getLastModified() != null && user.getLastModified().isBefore(since)) {
                continue;
            }
            users.add(user);
            orgPaths.add(orgPathOf(cfg, row));
        }
        if (skipped > 0) {
            log.warn("CSV 有 {} 行既无外部标识也无用户名，已跳过 sourceId={}", skipped, cfg.getSourceId());
        }
        List<SourceOrg> orgs = attachOrgs(cfg, users, orgPaths);

        String watermark = advanceWatermark(state.getWatermark(), users, since);
        state.setWatermark(watermark);
        state.setHasMore(hasMore);
        state.setPageNum(state.getPageNum() + 1);

        return PullResult.builder()
                .users(users)
                .orgs(orgs)
                .cursor(state)
                .hasMore(hasMore)
                .truncated(truncated)
                .readCount(rows.size() + orgs.size())
                .watermark(watermark)
                .build();
    }

    /**
     * 供导入预览使用：返回列名、前若干行样例与总行数，不做任何落库。
     *
     * @param limit 样例行上限，&lt;=0 表示不限
     */
    public CsvPreview preview(SourceConfig cfg, int limit) {
        List<String> columns = new ArrayList<>();
        List<Map<String, Object>> rows = new ArrayList<>();
        int total = 0;
        try (CSVParser parser = CSVParser.parse(resolveContent(cfg), format(cfg))) {
            columns.addAll(parser.getHeaderNames());
            for (CSVRecord record : parser) {
                total++;
                if (limit <= 0 || rows.size() < limit) {
                    rows.add(toAttributes(record, parser));
                }
            }
        } catch (IOException e) {
            throw ConnectorException.record("CSV 解析失败: " + safeMessage(e), e);
        }
        return new CsvPreview(columns, rows, total, limit > 0 && total > limit);
    }

    /** 探测 CSV 的列名，用于前端渲染字段映射表单。 */
    public List<String> detectColumns(SourceConfig cfg) {
        try (CSVParser parser = CSVParser.parse(resolveContent(cfg), format(cfg))) {
            List<String> columns = new ArrayList<>(parser.getHeaderNames());
            if (!columns.isEmpty()) {
                return columns;
            }
            for (CSVRecord record : parser) {
                for (int i = 0; i < record.size(); i++) {
                    columns.add("col" + (i + 1));
                }
                return columns;
            }
            return columns;
        } catch (IOException e) {
            throw ConnectorException.record("CSV 解析失败: " + safeMessage(e), e);
        }
    }

    /** 预览结果。 */
    public record CsvPreview(List<String> columns, List<Map<String, Object>> rows, int totalRows, boolean truncated) {

        public CsvPreview {
            columns = columns == null ? new ArrayList<>() : columns;
            rows = rows == null ? new ArrayList<>() : rows;
        }
    }

    // ============================== 内容获取 ==============================

    /** 依次尝试 csvContent / filePath / fileUrl。凭据不会出现在返回内容或日志里。 */
    public String resolveContent(SourceConfig cfg) {
        String inline = cfg.str("csvContent", cfg.str("content"));
        if (inline != null) {
            return stripBom(inline);
        }
        String path = cfg.str("filePath", cfg.str("path", cfg.str("file", cfg.str("fileName"))));
        if (path != null) {
            return readFromFile(cfg, path);
        }
        String url = cfg.str("fileUrl", cfg.str("url", cfg.str("downloadUrl")));
        if (url != null) {
            return readFromUrl(cfg, url);
        }
        throw ConnectorException.connectFailed("CSV 身份源缺少 csvContent / filePath / fileUrl 配置", null);
    }

    private String readFromFile(SourceConfig cfg, String path) {
        Path file = resolveInBaseDir(path);
        if (!Files.isRegularFile(file)) {
            throw ConnectorException.connectFailed("CSV 文件不存在或不是普通文件: " + file.getFileName(), null);
        }
        try {
            long size = Files.size(file);
            long max = cfg.longVal("maxFileBytes", DEFAULT_MAX_FILE_BYTES);
            if (size > max) {
                throw ConnectorException.connectFailed(
                        "CSV 文件过大: " + size + " 字节，超过上限 " + max + " 字节", null);
            }
            return stripBom(Files.readString(file, charset(cfg)));
        } catch (IOException e) {
            throw ConnectorException.connectFailed("CSV 文件读取失败: " + safeMessage(e), e);
        }
    }

    private String readFromUrl(SourceConfig cfg, String url) {
        URI target;
        try {
            target = URI.create(url.trim());
        } catch (IllegalArgumentException e) {
            throw ConnectorException.connectFailed("CSV 下载地址非法", e);
        }
        String scheme = target.getScheme() == null ? "" : target.getScheme().toLowerCase(Locale.ROOT);
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            throw ConnectorException.connectFailed("CSV 下载地址仅支持 http/https 协议", null);
        }
        // fileUrl 是管理员填的外部目标，进门先过一道闸；
        // 它自己发的重定向则由传输层按同样的强度重跑每一跳（见 restClient 里的 label 参数）
        guardEndpoint(url, "fileUrl");
        String token = cfg.str("bearerToken", cfg.str("token"));
        RestClient client = restClient(cfg, null, "fileUrl");
        try {
            String body = client.get()
                    .uri(target)
                    .headers(headers -> {
                        headers.setAccept(List.of(MediaType.TEXT_PLAIN, MediaType.APPLICATION_OCTET_STREAM,
                                MediaType.ALL));
                        if (token != null) {
                            headers.setBearerAuth(token);
                        }
                    })
                    .retrieve()
                    .body(String.class);
            return stripBom(body == null ? "" : body);
        } catch (RestClientException e) {
            throw translate(e);
        }
    }

    private String stripBom(String content) {
        if (content != null && !content.isEmpty() && content.charAt(0) == '\uFEFF') {
            return content.substring(1);
        }
        return content == null ? "" : content;
    }

    /**
     * 把 {@code filePath} 限定在 {@link #csvBaseDir} 内，并返回可直接打开的路径。
     *
     * <p>用 {@code toRealPath()} 而不是 {@code normalize()} 做最终判据：规范化只消除 {@code ..}，
     * 软链接可以把一个形式上位于目录内的路径指向目录外。代价是文件必须真实存在，
     * 而不存在的文件本来也不可同步。</p>
     *
     * <p>报错里只说目录不说解析后的真实路径：这一句会回到控制台，而「该文件存在但不在这里」
     * 本身就是对服务端文件系统的探测反馈。</p>
     *
     * <p>只约束本地文件这一条路径：<i>csvContent</i> inline 给内容、本来就没有路径，
     * <i>fileUrl</i> 则交给 {@link SyncEndpointGuard} 按地址判，两者不在同一个边界里。</p>
     */
    private Path resolveInBaseDir(String path) {
        String text = path.trim();
        if (text.indexOf('\0') >= 0) {
            throw ConnectorException.connectFailed("CSV 文件路径含非法字符", null);
        }
        Path base;
        Path candidate;
        try {
            base = realBaseDir();
            candidate = Paths.get(text);
            // 相对路径按基目录解析：管理员在容器里写 "hr.csv"，不该依赖进程的工作目录
            candidate = candidate.isAbsolute() ? candidate : base.resolve(candidate);
            candidate = candidate.toRealPath();
        } catch (IOException e) {
            throw ConnectorException.connectFailed("CSV 文件不存在或无法解析: " + Paths.get(text).getFileName(), e);
        }
        if (!candidate.startsWith(base)) {
            throw ConnectorException.connectFailed("CSV 文件必须放在服务器允许的目录内："
                    + "当前 filePath 解析到了基目录之外，请把文件放到 " + base + " 下（可由运维通过"
                    + " nexusiam.identity-source.csv.base-dir 调整该目录），或改用 fileUrl 从受控的 HTTP 地址下载", null);
        }
        return candidate;
    }

    /**
     * 基目录的真实路径。
     *
     * <p>必须和候选路径用同一种形态比较：候选走了 {@code toRealPath()}，基目录只 {@code normalize()} 的话，
     * 一个把数据目录做成软链接的部署（{@code /app/data -> /mnt/nfs/data} 是容器里的常规做法）
     * 会让 {@code startsWith} 永远不成立，<b>每一次</b> CSV 读取都被当成路径穿越拒绝。</p>
     *
     * <p>目录还不存在时退回规范化后的绝对路径：那说明还没有文件可读，
     * 让候选路径那一步去给出「文件不存在」这个更准确的结论。</p>
     */
    private Path realBaseDir() {
        Path configured = Paths.get(csvBaseDir == null || csvBaseDir.isBlank() ? "data" : csvBaseDir.trim())
                .toAbsolutePath().normalize();
        try {
            return configured.toRealPath();
        } catch (IOException e) {
            return configured;
        }
    }

    // ============================== 解析配置 ==============================

    private CSVFormat format(SourceConfig cfg) {
        CSVFormat.Builder builder = CSVFormat.DEFAULT.builder()
                .setDelimiter(delimiter(cfg))
                .setIgnoreEmptyLines(true)
                .setIgnoreSurroundingSpaces(true)
                .setTrim(cfg.boolVal("trim", true))
                .setAllowMissingColumnNames(true)
                .setAllowDuplicateHeaderNames(true);
        Character quote = character(cfg.str("quoteChar", cfg.str("quote", "\"")));
        if (quote != null) {
            builder.setQuote(quote);
        }
        Character escape = character(cfg.str("escapeChar", cfg.str("escape", "\\")));
        builder.setEscape(escape);
        Character comment = character(cfg.str("commentChar", cfg.str("comment")));
        if (comment != null) {
            builder.setCommentMarker(comment);
        }
        List<String> columns = cfg.list("columns", new ArrayList<>());
        if (cfg.boolVal("hasHeader", true)) {
            // 空 header 数组 = 用首行做表头并跳过该行
            builder.setHeader();
        } else if (!columns.isEmpty()) {
            builder.setHeader(columns.toArray(new String[0]));
        }
        return builder.build();
    }

    private char delimiter(SourceConfig cfg) {
        String value = cfg.str("delimiter", cfg.str("separator", ","));
        return switch (value.toUpperCase(Locale.ROOT)) {
            case "TAB", "\\T" -> '\t';
            case "SEMICOLON" -> ';';
            case "PIPE" -> '|';
            case "COMMA" -> ',';
            case "SPACE" -> ' ';
            default -> unescapeChar(value, ',');
        };
    }

    private char unescapeChar(String value, char defaultValue) {
        if (value == null || value.isEmpty()) {
            return defaultValue;
        }
        if (value.length() == 2 && value.charAt(0) == '\\') {
            return switch (value.charAt(1)) {
                case 't' -> '\t';
                case 'n' -> '\n';
                case 'r' -> '\r';
                case '0' -> '\0';
                default -> value.charAt(1);
            };
        }
        return value.charAt(0);
    }

    /** {@code none} / {@code off} 表示关闭该字符。 */
    private Character character(String value) {
        if (value == null) {
            return null;
        }
        String text = value.trim();
        if (text.isEmpty() || "none".equalsIgnoreCase(text) || "off".equalsIgnoreCase(text)) {
            return null;
        }
        return unescapeChar(text, text.charAt(0));
    }

    private Charset charset(SourceConfig cfg) {
        String name = cfg.str("charset", cfg.str("encoding", "UTF-8"));
        try {
            return Charset.forName(name);
        } catch (RuntimeException e) {
            log.warn("CSV charset={} 不被支持，回退 UTF-8", name);
            return StandardCharsets.UTF_8;
        }
    }

    private int pageSize(SourceConfig cfg) {
        return Math.max(1, cfg.intVal("pageSize", DEFAULT_PAGE_SIZE));
    }

    private Map<String, Object> toAttributes(CSVRecord record, CSVParser parser) {
        List<String> header = parser.getHeaderNames();
        Map<String, Object> attributes = new LinkedHashMap<>();
        for (int i = 0; i < record.size(); i++) {
            String key = i < header.size() ? header.get(i) : null;
            if (key == null || key.isBlank()) {
                key = "col" + (i + 1);
            }
            // 重名列只保留第一列，避免后值覆盖前值
            attributes.putIfAbsent(key, record.get(i));
        }
        return attributes;
    }

    // ============================== 行 -> SourceUser ==============================

    private SourceUser toSourceUser(SourceConfig cfg, Map<String, Object> row) {
        String externalId = firstValue(cfg, row, "externalIdColumns", DEFAULT_EXTERNAL_ID_COLUMNS);
        String username = firstValue(cfg, row, "usernameColumns", DEFAULT_USERNAME_COLUMNS);
        String displayName = firstValue(cfg, row, "displayNameColumns", DEFAULT_DISPLAY_NAME_COLUMNS);
        String status = normalizeStatus(cfg, firstValue(cfg, row, "statusColumns", DEFAULT_STATUS_COLUMNS));
        return SourceUser.builder()
                .externalId(externalId != null ? externalId : username)
                .username(username != null ? username : externalId)
                .displayName(displayName)
                .realName(displayName)
                .email(firstValue(cfg, row, "emailColumns", DEFAULT_EMAIL_COLUMNS))
                .mobile(firstValue(cfg, row, "mobileColumns", DEFAULT_MOBILE_COLUMNS))
                .nickname(firstValue(cfg, row, "nicknameColumns", DEFAULT_NICKNAME_COLUMNS))
                .employeeNo(firstValue(cfg, row, "employeeNoColumns", DEFAULT_EMPLOYEE_NO_COLUMNS))
                .jobTitle(firstValue(cfg, row, "jobTitleColumns", DEFAULT_JOB_TITLE_COLUMNS))
                .hireDate(firstValue(cfg, row, "hireDateColumns", DEFAULT_HIRE_DATE_COLUMNS))
                .status(status)
                .orgExternalIds(new ArrayList<>())
                .groupExternalIds(new ArrayList<>())
                .rawAttributes(row)
                .lastModified(parseInstant(cfg,
                        firstValue(cfg, row, "lastModifiedColumns", DEFAULT_LAST_MODIFIED_COLUMNS)))
                .build();
    }

    private String normalizeStatus(SourceConfig cfg, String raw) {
        if (raw == null) {
            return cfg.str("defaultStatus", "ACTIVE").toUpperCase(Locale.ROOT);
        }
        String value = raw.trim().toLowerCase(Locale.ROOT);
        if (ACTIVE_WORDS.contains(value)) {
            return "ACTIVE";
        }
        if (SUSPENDED_WORDS.contains(value)) {
            return "SUSPENDED";
        }
        Map<String, String> mapping = statusMapping(cfg);
        String mapped = mapping.get(raw.trim());
        if (mapped == null) {
            mapped = mapping.get(value);
        }
        if (mapped != null) {
            return mapped;
        }
        return cfg.str("defaultStatus", "ACTIVE").toUpperCase(Locale.ROOT);
    }

    /** 自定义状态词表：{@code config.statusMapping = { "试用期": "ACTIVE", "退休": "SUSPENDED" }}。 */
    private Map<String, String> statusMapping(SourceConfig cfg) {
        Map<String, String> result = new LinkedHashMap<>();
        cfg.map("statusMapping").forEach((key, value) -> {
            if (key != null && value != null && !String.valueOf(value).isBlank()) {
                result.put(key, String.valueOf(value).trim().toUpperCase(Locale.ROOT));
            }
        });
        return result;
    }

    private Instant parseInstant(SourceConfig cfg, String value) {
        if (value == null) {
            return null;
        }
        Instant instant = ScimResponseParser.parseInstant(value);
        if (instant != null) {
            return instant;
        }
        String pattern = cfg.str("lastModifiedPattern");
        if (pattern != null) {
            try {
                return LocalDateTime.parse(value, DateTimeFormatter.ofPattern(pattern)).toInstant(ZoneOffset.UTC);
            } catch (RuntimeException e) {
                log.debug("CSV 时间列 {} 无法按 {} 解析", value, pattern);
            }
        }
        return null;
    }

    /** 先按配置列名精确取，取不到再遍历常见列名；列名匹配忽略大小写与首尾空白。 */
    private String firstValue(SourceConfig cfg, Map<String, Object> row, String configKey, List<String> defaults) {
        List<String> candidates = cfg.list(configKey, defaults);
        for (String candidate : candidates) {
            String value = lookup(row, candidate);
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    private String lookup(Map<String, Object> row, String column) {
        if (column == null || column.isBlank()) {
            return null;
        }
        Object direct = row.get(column);
        if (direct != null) {
            String text = String.valueOf(direct).trim();
            return text.isEmpty() ? null : text;
        }
        for (Map.Entry<String, Object> entry : row.entrySet()) {
            if (entry.getKey() != null && entry.getKey().trim().equalsIgnoreCase(column.trim())) {
                if (entry.getValue() == null) {
                    return null;
                }
                String text = String.valueOf(entry.getValue()).trim();
                return text.isEmpty() ? null : text;
            }
        }
        return null;
    }

    // ============================== 组织树 ==============================

    /** 解析该行对应的部门路径（自顶向下）。 */
    private List<String> orgPathOf(SourceConfig cfg, Map<String, Object> row) {
        List<String> path = new ArrayList<>();
        List<String> pathColumns = cfg.list("orgColumns", new ArrayList<>());
        if (!pathColumns.isEmpty()) {
            for (String column : pathColumns) {
                String value = lookup(row, column);
                if (value != null) {
                    path.add(value);
                }
            }
            return path;
        }
        String singleColumn = cfg.str("orgColumn", cfg.str("departmentColumn", cfg.str("deptColumn")));
        if (singleColumn == null) {
            return path;
        }
        String value = lookup(row, singleColumn);
        if (value == null) {
            return path;
        }
        String pathSeparator = cfg.str("orgPathSeparator", cfg.str("departmentPathSeparator"));
        if (pathSeparator != null) {
            for (String segment : value.split(Pattern.quote(pathSeparator))) {
                if (!segment.isBlank()) {
                    path.add(segment.trim());
                }
            }
            return path;
        }
        String separator = cfg.str("orgSeparator", cfg.str("departmentSeparator"));
        if (separator == null) {
            path.add(value);
            return path;
        }
        for (String segment : value.split(Pattern.quote(separator))) {
            if (!segment.isBlank() && !path.contains(segment.trim())) {
                path.add(segment.trim());
            }
        }
        return path;
    }

    /**
     * 依据部门路径构建组织树，并把叶子组织的 externalId 回填到用户的 orgExternalIds。
     * 返回的列表已按「父在前、子在后」排序，可直接交给 SyncEngine 顺序创建。
     */
    private List<SourceOrg> attachOrgs(SourceConfig cfg, List<SourceUser> users, List<List<String>> orgPaths) {
        Map<String, SourceOrg> orgs = new LinkedHashMap<>();
        for (int i = 0; i < users.size(); i++) {
            SourceUser user = users.get(i);
            List<String> path = i < orgPaths.size() ? orgPaths.get(i) : List.of();
            if (path == null || path.isEmpty()) {
                continue;
            }
            List<String> cleaned = new ArrayList<>();
            for (String segment : path) {
                if (segment != null && !segment.isBlank()) {
                    cleaned.add(segment.trim());
                }
            }
            if (cleaned.isEmpty()) {
                continue;
            }
            for (int depth = 0; depth < cleaned.size(); depth++) {
                List<String> prefix = cleaned.subList(0, depth + 1);
                final String externalId = orgExternalIdOf(prefix);
                final String parentId = depth == 0
                        ? rootParentExternalId(cfg)
                        : orgExternalIdOf(prefix.subList(0, depth));
                final String orgName = cleaned.get(depth);
                final int sortNo = orgs.size();
                final int level = depth;
                orgs.computeIfAbsent(externalId, key -> SourceOrg.builder()
                        .externalId(key)
                        .parentExternalId(parentId)
                        .code(orgCode(key, orgName))
                        .name(orgName)
                        .type(level == 0 ? "COMPANY" : "DEPARTMENT")
                        .sortNo(sortNo)
                        .rawAttributes(new LinkedHashMap<>())
                        .build());
            }
            user.setOrgExternalIds(new ArrayList<>(List.of(orgExternalIdOf(cleaned))));
        }
        return new ArrayList<>(orgs.values());
    }

    /** CSV 组织树可选挂在某个既有 IAM 组织下（config.orgParentExternalId）。 */
    private String rootParentExternalId(SourceConfig cfg) {
        return cfg.str("orgParentExternalId");
    }

    private String orgExternalIdOf(List<String> path) {
        String joined = String.join("/", path);
        return joined.length() <= 128 ? joined : "csv:" + CodecUtils.sha256Hex(joined).substring(0, 32);
    }

    /** {@code nxi_org.code} 每租户唯一且限长 64，用「可读前缀 + 12 位摘要」保证稳定唯一。 */
    private String orgCode(String externalId, String name) {
        String digest = CodecUtils.sha256Hex(externalId == null ? "" : externalId.toLowerCase(Locale.ROOT));
        String slug = slug(name);
        String prefix = slug.length() > 40 ? slug.substring(0, 40) : slug;
        String code = prefix.isEmpty() ? "csv_" + digest.substring(0, 12) : prefix + "_" + digest.substring(0, 12);
        return code.length() > 64 ? code.substring(0, 64) : code;
    }

    private String slug(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder builder = new StringBuilder();
        for (char c : value.trim().toLowerCase(Locale.ROOT).toCharArray()) {
            if (Character.isLetterOrDigit(c)) {
                builder.append(c);
            } else if (builder.length() > 0 && builder.charAt(builder.length() - 1) != '_') {
                builder.append('_');
            }
        }
        String slug = builder.toString();
        while (slug.endsWith("_")) {
            slug = slug.substring(0, slug.length() - 1);
        }
        return slug;
    }

    /**
     * 推进增量水位：取本批记录里最大的修改时间；
     * CSV 没有可用修改时间列时退回上次水位，首次则用本次同步的起始时刻兜底。
     */
    private String advanceWatermark(String current, List<SourceUser> users, Instant since) {
        Instant max = ScimResponseParser.parseInstant(current);
        for (SourceUser user : users) {
            if (user.getLastModified() != null && (max == null || user.getLastModified().isAfter(max))) {
                max = user.getLastModified();
            }
        }
        if (max != null) {
            return max.toString();
        }
        if (current != null) {
            return current;
        }
        return (since != null ? since : Instant.now()).toString();
    }
}

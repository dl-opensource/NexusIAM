package com.nexusiam.audit;

import com.fasterxml.jackson.core.type.TypeReference;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.TraceContext;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.config.AsyncConfig;
import com.nexusiam.crypto.SmCryptoService;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * 审计服务：append-only 写入 + 哈希链防篡改。
 *
 * <p>使用 JdbcTemplate 直接写库，刻意绕开 MyBatis-Plus 的逻辑删除与租户拦截，
 * 以保证审计记录一旦写入就无法被业务代码修改或删除。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AuditService {

    private static final String GENESIS_HASH = "0".repeat(64);
    private static final int MAX_CHAIN_RETRY = 5;

    private final JdbcTemplate jdbcTemplate;
    private final SmCryptoService smCryptoService;

    @Value("${nexusiam.audit.hash-algorithm:SM3}")
    private String hashAlgorithm;

    private final ConcurrentHashMap<Long, ReentrantLock> chainLocks = new ConcurrentHashMap<>();

    private static final String INSERT_SQL = """
            INSERT INTO nxi_audit_log
            (seq_no, tenant_id, trace_id, event_id, category, event_type, action, result, severity,
             actor_type, actor_id, actor_name, actor_ip, actor_geo, actor_device, actor_user_agent,
             target_type, target_id, target_name, app_id, resource, detail, before_value, after_value,
             error_code, error_message, prev_hash, record_hash, chain_verified, chain_version, created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """;

    /** 异步落库，业务主流程不阻塞。 */
    @Async(AsyncConfig.EXECUTOR_AUDIT)
    public void record(AuditEvent event) {
        try {
            recordSync(event);
        } catch (Exception e) {
            log.error("async audit record failed: eventType={}, err={}", event.getEventType(), e.getMessage());
        }
    }

    /** 同步落库，用于登录失败、权限变更等必须强一致的场景。 */
    public Long recordSync(AuditEvent event) {
        AuditEvent filled = enrich(event);
        long tenantId = filled.getTenantId() == null ? TenantContext.PLATFORM_TENANT_ID : filled.getTenantId();
        // 参与哈希的必须是即将入库的值：租户 ID 回写解析结果，超长字段按列宽先截断。
        // 否则校验端从库中读回截断后的短值，重算哈希不匹配，完整的链会被判定为已篡改。
        filled.setTenantId(tenantId);
        filled.setTargetName(truncate(filled.getTargetName(), 255));
        filled.setResource(truncate(filled.getResource(), 512));
        filled.setErrorMessage(truncate(filled.getErrorMessage(), 1024));
        filled.setTraceId(truncate(filled.getTraceId(), 64));
        filled.setActorGeo(truncate(filled.getActorGeo(), 128));
        filled.setActorDevice(truncate(filled.getActorDevice(), 128));
        filled.setActorUserAgent(truncate(filled.getActorUserAgent(), 512));
        ReentrantLock lock = chainLocks.computeIfAbsent(tenantId, k -> new ReentrantLock());
        lock.lock();
        try {
            for (int attempt = 0; attempt < MAX_CHAIN_RETRY; attempt++) {
                long seq = nextSeqNo(tenantId);
                String prevHash = lastHash(tenantId);
                String payload = prevHash + "|" + seq + "|" + filled.canonicalPayload();
                String recordHash = digest(payload);
                try {
                    jdbcTemplate.update(INSERT_SQL,
                            seq,
                            tenantId,
                            filled.getTraceId(),
                            filled.getEventId(),
                            name(filled.getCategory()),
                            filled.getEventType(),
                            filled.getAction(),
                            name(filled.getResult(), AuditResult.SUCCESS),
                            name(filled.getSeverity(), AuditSeverity.INFO),
                            filled.getActorType(),
                            filled.getActorId(),
                            filled.getActorName(),
                            filled.getActorIp(),
                            filled.getActorGeo(),
                            filled.getActorDevice(),
                            filled.getActorUserAgent(),
                            filled.getTargetType(),
                            filled.getTargetId(),
                            filled.getTargetName(),
                            filled.getAppId(),
                            filled.getResource(),
                            JsonUtils.toJson(filled.getDetail()),
                            JsonUtils.toJson(filled.getBeforeValue()),
                            JsonUtils.toJson(filled.getAfterValue()),
                            filled.getErrorCode(),
                            filled.getErrorMessage(),
                            prevHash,
                            recordHash,
                            1,
                            AuditChainPayload.CURRENT_VERSION,
                            filled.getOccurredAt());
                    Long id = jdbcTemplate.queryForObject("SELECT LAST_INSERT_ID()", Long.class);
                    return id;
                } catch (DuplicateKeyException e) {
                    log.debug("audit chain seq conflict for tenant {}, retry {}", tenantId, attempt + 1);
                }
            }
            log.error("audit record failed after {} retries for tenant {}", MAX_CHAIN_RETRY, tenantId);
            return null;
        } finally {
            lock.unlock();
        }
    }

    private AuditEvent enrich(AuditEvent event) {
        if (event.getEventId() == null || event.getEventId().isBlank()) {
            event.setEventId(CodecUtils.uuid());
        }
        // created_at 是 DATETIME(3)：入库前先截断到毫秒。LocalDateTime.now() 带微秒，
        // MySQL 会四舍五入，若哈希的是截断前的值，校验端回读后必然不匹配。
        event.setOccurredAt(AuditCanonical.toColumnPrecision(
                event.getOccurredAt() == null ? LocalDateTime.now() : event.getOccurredAt()));
        if (event.getTraceId() == null || event.getTraceId().isBlank()) {
            event.setTraceId(TraceContext.currentTraceId());
        }
        if (event.getTenantId() == null) {
            // 审计归属实际操作的数据所在租户：平台管理员切换到租户 B 后，
            // 记在物理租户 A 下的记录在 B 的审计页中无法查到，该次操作因此不可追溯
            event.setTenantId(TenantContext.effectiveTenantId());
        }
        if (TenantContext.isActingAsTenant()) {
            // 该行落在目标租户的审计链中，actor 是真实身份（下面的 SecurityContext 回落），
            // 但必须记录其平台管理员身份而非本租户管理员身份：否则租户管理员在审计页看到
            // 未知账号修改本租户用户时，无法判断权限来源，也无法区分内部越权与平台侧介入
            event.addDetail("actingTenantId", TenantContext.actingTenantId());
            // 归属租户取自主体而不是物理租户：平台管理员在「租户等值断言」上是豁免的，
            // 他可以带着一个指向别处的 X-Tenant-Code 发起请求，物理租户因此不等于他自己的租户。
            // 这两个字段要回答「谁从哪个租户切到了这里」，取错就等于给审计链留下一个假身份来源
            event.addDetail("actorHomeTenantId", SecurityUtils.homeTenantId());
        }
        if (event.getActorType() == null) {
            event.setActorType(TenantContext.principalType());
        }
        if (event.getActorId() == null && TenantContext.userId() != null) {
            event.setActorId(String.valueOf(TenantContext.userId()));
        }
        if (event.getActorName() == null) {
            event.setActorName(TenantContext.username());
        }
        if (event.getActorIp() == null) {
            event.setActorIp(TenantContext.ip());
        }
        if (event.getActorDevice() == null) {
            event.setActorDevice(TenantContext.deviceFingerprint());
        }
        // TenantResolveFilter 在认证之前已填充 TenantContext，其中没有登录主体，
        // 仅依赖上述赋值会使会话用户触发的审计全部记为 ANONYMOUS，合规上无法确定操作者。
        // 此处回落到 SecurityContext；显式设置过 actor 的调用方（登录、会话、角色授予）不受影响。
        // TenantContext.principalType() 返回字面量 "ANONYMOUS" 而不是 null，因此同样视为未解析。
        boolean actorTypeUnresolved = event.getActorType() == null || "ANONYMOUS".equals(event.getActorType());
        if (event.getActorName() == null || event.getActorId() == null
                || actorTypeUnresolved || event.getActorDevice() == null) {
            SecurityUtils.currentPrincipal().ifPresent(principal -> {
                if (actorTypeUnresolved && principal.getPrincipalType() != null) {
                    event.setActorType(principal.getPrincipalType());
                }
                if (event.getActorId() == null && principal.getId() != null) {
                    event.setActorId(String.valueOf(principal.getId()));
                }
                if (event.getActorName() == null) {
                    event.setActorName(principal.getUsername());
                }
                if (event.getActorDevice() == null) {
                    event.setActorDevice(principal.getDeviceFingerprint());
                }
            });
        }
        if (event.getCategory() == null) {
            event.setCategory(AuditCategory.SYSTEM);
        }
        if (event.getResult() == null) {
            event.setResult(AuditResult.SUCCESS);
        }
        if (event.getSeverity() == null) {
            event.setSeverity(defaultSeverity(event.getResult()));
        }
        if (event.getAction() == null) {
            event.setAction(event.getEventType());
        }
        return event;
    }

    private AuditSeverity defaultSeverity(AuditResult result) {
        return switch (result) {
            case SUCCESS -> AuditSeverity.INFO;
            case FAILURE -> AuditSeverity.WARN;
            case DENIED -> AuditSeverity.ERROR;
        };
    }

    private long nextSeqNo(long tenantId) {
        Long seq = jdbcTemplate.queryForObject(
                "SELECT COALESCE(MAX(seq_no), 0) + 1 FROM nxi_audit_log WHERE tenant_id = ?",
                Long.class, tenantId);
        return seq == null ? 1L : seq;
    }

    private String lastHash(long tenantId) {
        List<String> hashes = jdbcTemplate.queryForList(
                "SELECT record_hash FROM nxi_audit_log WHERE tenant_id = ? ORDER BY seq_no DESC LIMIT 1",
                String.class, tenantId);
        return hashes.isEmpty() ? GENESIS_HASH : hashes.get(0);
    }

    private String digest(String payload) {
        if ("SM3".equalsIgnoreCase(hashAlgorithm)) {
            return CodecUtils.hex(smCryptoService.sm3(payload.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        }
        return CodecUtils.sha256Hex(payload);
    }

    private String name(Enum<?> value) {
        return value == null ? null : value.name();
    }

    private String name(Enum<?> value, Enum<?> fallback) {
        return (value == null ? fallback : value).name();
    }

    private String truncate(String value, int max) {
        if (value == null || value.length() <= max) {
            return value;
        }
        return value.substring(0, max);
    }

    // ============================== 检索 ==============================

    public PageResult<AuditRecord> search(AuditQuery query) {
        StringBuilder where = new StringBuilder(" WHERE 1=1 ");
        List<Object> args = new ArrayList<>();
        appendConditions(where, args, query);

        Long total = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM nxi_audit_log" + where, Long.class, args.toArray());
        long pageNum = query.getPageNum() < 1 ? 1 : query.getPageNum();
        long pageSize = query.getPageSize() < 1 ? 20 : Math.min(query.getPageSize(), 500);

        List<Object> pageArgs = new ArrayList<>(args);
        pageArgs.add((pageNum - 1) * pageSize);
        pageArgs.add(pageSize);
        List<AuditRecord> records = jdbcTemplate.query(
                "SELECT * FROM nxi_audit_log" + where + " ORDER BY seq_no DESC LIMIT ?, ?",
                AUDIT_ROW_MAPPER, pageArgs.toArray());
        return PageResult.of(records, total == null ? 0 : total, pageNum, pageSize);
    }

    public List<AuditRecord> list(AuditQuery query, int limit) {
        StringBuilder where = new StringBuilder(" WHERE 1=1 ");
        List<Object> args = new ArrayList<>();
        appendConditions(where, args, query);
        args.add(Math.min(limit, 5000));
        return jdbcTemplate.query("SELECT * FROM nxi_audit_log" + where + " ORDER BY seq_no DESC LIMIT ?",
                AUDIT_ROW_MAPPER, args.toArray());
    }

    /** 按主键读取单条记录；租户不匹配一律当作不存在，避免用 id 跨租户试探。 */
    public AuditRecord get(Long tenantId, Long id) {
        long tenant = tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
        List<AuditRecord> records = jdbcTemplate.query(
                "SELECT * FROM nxi_audit_log WHERE id = ? AND tenant_id = ?", AUDIT_ROW_MAPPER, id, tenant);
        return records.isEmpty() ? null : records.get(0);
    }

    private void appendConditions(StringBuilder where, List<Object> args, AuditQuery query) {
        if (query == null) {
            return;
        }
        if (query.getTenantId() != null) {
            where.append(" AND tenant_id = ? ");
            args.add(query.getTenantId());
        }
        if (query.getKeyword() != null && !query.getKeyword().isBlank()) {
            where.append(" AND (event_type LIKE ? OR action LIKE ? OR actor_name LIKE ? OR target_name LIKE ? OR actor_ip LIKE ?) ");
            String like = "%" + query.getKeyword().trim() + "%";
            args.add(like);
            args.add(like);
            args.add(like);
            args.add(like);
            args.add(like);
        }
        if (query.getCategories() != null && !query.getCategories().isEmpty()) {
            where.append(" AND category IN (").append(placeholders(query.getCategories().size())).append(") ");
            query.getCategories().forEach(c -> args.add(c.name()));
        }
        if (query.getEventTypes() != null && !query.getEventTypes().isEmpty()) {
            where.append(" AND event_type IN (").append(placeholders(query.getEventTypes().size())).append(") ");
            args.addAll(query.getEventTypes());
        }
        if (query.getResults() != null && !query.getResults().isEmpty()) {
            where.append(" AND result IN (").append(placeholders(query.getResults().size())).append(") ");
            query.getResults().forEach(r -> args.add(r.name()));
        }
        if (query.getMinSeverities() != null && !query.getMinSeverities().isEmpty()) {
            where.append(" AND severity IN (").append(placeholders(query.getMinSeverities().size())).append(") ");
            query.getMinSeverities().forEach(s -> args.add(s.name()));
        }
        if (query.getActorType() != null && !query.getActorType().isBlank()) {
            where.append(" AND actor_type = ? ");
            args.add(query.getActorType());
        }
        if (query.getActorId() != null && !query.getActorId().isBlank()) {
            where.append(" AND actor_id = ? ");
            args.add(query.getActorId());
        }
        if (query.getActorIp() != null && !query.getActorIp().isBlank()) {
            where.append(" AND actor_ip = ? ");
            args.add(query.getActorIp());
        }
        if (query.getTargetType() != null && !query.getTargetType().isBlank()) {
            where.append(" AND target_type = ? ");
            args.add(query.getTargetType());
        }
        if (query.getTargetId() != null && !query.getTargetId().isBlank()) {
            where.append(" AND target_id = ? ");
            args.add(query.getTargetId());
        }
        if (query.getAppId() != null) {
            where.append(" AND app_id = ? ");
            args.add(query.getAppId());
        }
        if (query.getFrom() != null) {
            where.append(" AND created_at >= ? ");
            args.add(query.getFrom());
        }
        if (query.getTo() != null) {
            where.append(" AND created_at <= ? ");
            args.add(query.getTo());
        }
    }

    private String placeholders(int count) {
        return String.join(",", Collections.nCopies(count, "?"));
    }

    // ============================== 完整性校验 ==============================

    /**
     * 校验指定租户的哈希链完整性。任何一条记录被改写、删除或插入都会导致校验失败。
     */
    public ChainVerificationResult verifyChain(Long tenantId, int maxRecords) {
        long tenant = tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
        List<AuditRecord> records = jdbcTemplate.query(
                "SELECT * FROM nxi_audit_log WHERE tenant_id = ? ORDER BY seq_no ASC LIMIT ?",
                AUDIT_ROW_MAPPER, tenant, Math.min(maxRecords, 100000));
        ChainVerificationResult result = new ChainVerificationResult();
        result.setTenantId(tenant);
        result.setTotalChecked(records.size());
        String expectedPrev = GENESIS_HASH;
        for (AuditRecord record : records) {
            String recomputed = digest(expectedPrev + "|" + record.getSeqNo() + "|" + rebuildPayload(record));
            if (!recomputed.equals(record.getRecordHash()) || !expectedPrev.equals(record.getPrevHash())) {
                result.setValid(false);
                result.setFirstBrokenSeqNo(record.getSeqNo());
                result.setFirstBrokenEventId(record.getEventId());
                result.setMessage("哈希链在第 " + record.getSeqNo() + " 条记录处断裂，审计数据可能已被篡改");
                return result;
            }
            expectedPrev = record.getRecordHash();
        }
        result.setValid(true);
        result.setHeadHash(expectedPrev);
        result.setMessage("哈希链完整，共校验 " + records.size() + " 条记录");
        return result;
    }

    /**
     * 从数据库已落库的字段重建规范化载荷，字段清单与顺序由 {@link AuditChainPayload} 统一持有，
     * 并按行上的 {@code chain_version} 选版本：v1 存量行仍用 20 字段旧载荷校验。
     *
     * <p>时间与 JSON 都走 {@link AuditCanonical}：校验端看到的是 MySQL 存下来的值
     * （DATETIME(3) 已截断微秒，JSON 列已重排对象键），写入端必须按同一规则
     * 规范化，否则每一条记录都会被判定为断裂。</p>
     */
    private String rebuildPayload(AuditRecord r) {
        return AuditChainPayload.of(r);
    }

    /**
     * 统计某租户自 from 起的事件数；eventType 为空则统计全部类型。
     *
     * <p>租户过滤是强制的：这两个计数方法服务于统计看板与行为基线，一旦漏掉 tenant_id，
     * 租户管理员看到的就是全平台的量，基线学到的也是别人的行为。</p>
     */
    public long countSince(Long tenantId, LocalDateTime from, String eventType) {
        long tenant = tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
        if (eventType == null || eventType.isBlank()) {
            Long count = jdbcTemplate.queryForObject(
                    "SELECT COUNT(*) FROM nxi_audit_log WHERE tenant_id = ? AND created_at >= ?",
                    Long.class, tenant, from);
            return count == null ? 0 : count;
        }
        Long count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM nxi_audit_log WHERE tenant_id = ? AND created_at >= ? AND event_type = ?",
                Long.class, tenant, from, eventType);
        return count == null ? 0 : count;
    }

    /** 按给定列分组统计某租户自 from 起的事件数，列名只接受白名单内的取值。 */
    public Map<String, Long> countGroupBy(Long tenantId, String column, LocalDateTime from) {
        List<String> allowed = List.of("category", "event_type", "result", "severity", "actor_ip", "actor_type");
        if (!allowed.contains(column)) {
            throw new IllegalArgumentException("unsupported group column: " + column);
        }
        long tenant = tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
        List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                "SELECT " + column + " AS k, COUNT(*) AS c FROM nxi_audit_log"
                        + " WHERE tenant_id = ? AND created_at >= ? GROUP BY " + column,
                tenant, from);
        Map<String, Long> result = new java.util.LinkedHashMap<>();
        for (Map<String, Object> row : rows) {
            result.put(String.valueOf(row.get("k")), ((Number) row.get("c")).longValue());
        }
        return result;
    }

    /**
     * 按应用聚合的用量：总事件数、按事件类型、按结果、按天。供「应用管理 → 用量」抽屉与 CSV 导出。
     *
     * <p><b>租户与应用两个过滤都是强制的。</b>只按 app_id 过滤不足：app_id 来自
     * {@code nxi_app} 的自增主键，而审计行中的 app_id 由写入方在写入时解析，
     * 平台管理员代操作与跨租户同步都可能使同一数值出现在其它租户的流水中。
     * 缺少 tenant_id 条件时，租户管理员导出用量会读到其它租户的事件。</p>
     *
     * <p>统计依据是审计而非令牌台账（{@code nxi_oidc_token_record}）：台账只有 OIDC 家族的
     * 应用才有行，SAML / CAS / JWT / PROXY 应用没有行，按台账统计会使这些应用的用量恒为 0。
     * 审计覆盖全部协议，且 {@code app_id} 由 {@code OidcTokenRecordService} 与 SSO 链路显式写入。</p>
     *
     * @param from 起始时刻（含）。按天聚合用 {@code DATE(created_at)}，与本工程其余四处趋势查询同一写法
     */
    public AppUsage appUsage(Long tenantId, Long appId, LocalDateTime from) {
        long tenant = tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
        Long total = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM nxi_audit_log WHERE tenant_id = ? AND app_id = ? AND created_at >= ?",
                Long.class, tenant, appId, from);
        return new AppUsage(total == null ? 0L : total,
                appGroupBy(tenant, appId, from, "event_type"),
                appGroupBy(tenant, appId, from, "result"),
                appGroupBy(tenant, appId, from, "DATE(created_at)"));
    }

    /**
     * {@link #appUsage} 的分组查询。分组表达式只由调用方在本类内部给出（三个固定字面量），
     * 不接受外部传入的列名——与 {@link #countGroupBy} 的白名单是同一个理由，
     * 但这里连白名单都不需要：入口根本不暴露这个参数。
     */
    private Map<String, Long> appGroupBy(long tenant, Long appId, LocalDateTime from, String expression) {
        List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                "SELECT " + expression + " AS k, COUNT(*) AS c FROM nxi_audit_log"
                        + " WHERE tenant_id = ? AND app_id = ? AND created_at >= ?"
                        + " GROUP BY " + expression + " ORDER BY c DESC",
                tenant, appId, from);
        Map<String, Long> result = new java.util.LinkedHashMap<>();
        for (Map<String, Object> row : rows) {
            Object key = row.get("k");
            if (key == null) {
                continue;
            }
            result.put(String.valueOf(key), ((Number) row.get("c")).longValue());
        }
        return result;
    }

    /** 按应用聚合的用量快照。三个 Map 的键都已排序（按计数降序），按天那份由调用方重排成时间序。 */
    public record AppUsage(long total, Map<String, Long> byEventType, Map<String, Long> byResult,
                           Map<String, Long> byDay) {
    }

    private static final RowMapper<AuditRecord> AUDIT_ROW_MAPPER = (ResultSet rs, int rowNum) -> mapRow(rs);

    private static AuditRecord mapRow(ResultSet rs) throws SQLException {
        AuditRecord r = new AuditRecord();
        r.setId(rs.getLong("id"));
        r.setSeqNo(rs.getLong("seq_no"));
        r.setTenantId(rs.getLong("tenant_id"));
        r.setTraceId(rs.getString("trace_id"));
        r.setEventId(rs.getString("event_id"));
        r.setCategory(rs.getString("category"));
        r.setEventType(rs.getString("event_type"));
        r.setAction(rs.getString("action"));
        r.setResult(rs.getString("result"));
        r.setSeverity(rs.getString("severity"));
        r.setActorType(rs.getString("actor_type"));
        r.setActorId(rs.getString("actor_id"));
        r.setActorName(rs.getString("actor_name"));
        r.setActorIp(rs.getString("actor_ip"));
        r.setActorGeo(rs.getString("actor_geo"));
        r.setActorDevice(rs.getString("actor_device"));
        r.setActorUserAgent(rs.getString("actor_user_agent"));
        r.setTargetType(rs.getString("target_type"));
        r.setTargetId(rs.getString("target_id"));
        r.setTargetName(rs.getString("target_name"));
        long appId = rs.getLong("app_id");
        r.setAppId(rs.wasNull() ? null : appId);
        r.setResource(rs.getString("resource"));
        r.setDetail(parseJson(rs.getString("detail")));
        r.setBeforeValue(parseJsonValue(rs.getString("before_value")));
        r.setAfterValue(parseJsonValue(rs.getString("after_value")));
        r.setErrorCode(rs.getString("error_code"));
        r.setErrorMessage(rs.getString("error_message"));
        r.setPrevHash(rs.getString("prev_hash"));
        r.setRecordHash(rs.getString("record_hash"));
        r.setChainVerified(rs.getInt("chain_verified") == 1);
        r.setChainVersion(rs.getInt("chain_version"));
        java.sql.Timestamp ts = rs.getTimestamp("created_at");
        r.setCreatedAt(ts == null ? null : ts.toLocalDateTime());
        return r;
    }

    private static Map<String, Object> parseJson(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        return JsonUtils.parse(json, new TypeReference<>() {
        });
    }

    /** before/after 由调用方决定形状（Map、JSON 字符串、数组都可能），按 Map 解析会把非对象静默读成 null。 */
    private static Object parseJsonValue(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        return JsonUtils.parse(json, Object.class);
    }

    @Data
    public static class ChainVerificationResult {
        private Long tenantId;
        private boolean valid;
        private int totalChecked;
        private Long firstBrokenSeqNo;
        private String firstBrokenEventId;
        private String headHash;
        private String message;
    }
}

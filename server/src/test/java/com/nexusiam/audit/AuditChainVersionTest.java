package com.nexusiam.audit;

import com.fasterxml.jackson.core.type.TypeReference;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.crypto.SmCryptoService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.test.util.ReflectionTestUtils;

import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 审计哈希链的字段覆盖面与 {@code chain_version} 分版本校验。
 *
 * <p>v1 载荷只覆盖 20 个字段，{@code trace_id / actor_geo / actor_device / actor_user_agent /
 * before_value / after_value} 入库但不参与哈希。仅覆盖 20 个字段时<b>篡改校验仍会通过</b>：
 * 将 {@code after_value} 中的「授予 ADMIN 角色」改为「授予 USER」，{@code verifyChain} 仍报「哈希链完整」，
 * 而该列是事后追责的唯一证据。因此本类的判据不是链校验通过，而是
 * <b>修改这六个字段中的任意一个都必须判定链断裂</b>，且断点定位到该条记录。</p>
 *
 * <p>期望载荷在本类<b>手写</b>字段名与顺序（不复用 {@code AuditChainPayload}），避免两端同时漂移时
 * 测试随之失效。同时固定格式升级不破坏历史：v1 存量行仍按 20 字段旧载荷校验，
 * 而将 v2 行的 {@code chain_version} 改回 1 以绕过新字段覆盖时，哈希仍不匹配。</p>
 */
class AuditChainVersionTest {

    private static final long TENANT = 7L;
    private static final long SEQ = 1L;
    private static final String GENESIS = "0".repeat(64);
    private static final LocalDateTime OCCURRED_AT = LocalDateTime.of(2026, 9, 17, 10, 30, 45, 123_000_000);

    private JdbcTemplate jdbcTemplate;
    private AuditService service;

    @BeforeEach
    void setUp() {
        jdbcTemplate = mock(JdbcTemplate.class);
        service = new AuditService(jdbcTemplate, mock(SmCryptoService.class));
        // 用 SHA-256 分支：期望哈希可以在测试里独立算出来，不必依赖国密实现
        ReflectionTestUtils.setField(service, "hashAlgorithm", "SHA-256");
    }

    @Test
    @DisplayName("v2 行按 26 字段载荷校验通过：写入端与校验端共用同一份字段清单与顺序")
    void aVersion2RowVerifiesAgainstTheHandWrittenExtendedPayload() {
        AuditEvent event = event();
        AuditRecord row = storedRow(event, 2);
        givenChain(row);

        AuditService.ChainVerificationResult result = service.verifyChain(TENANT, 100);

        assertThat(result.isValid()).isTrue();
        assertThat(result.getTotalChecked()).isEqualTo(1);
        assertThat(result.getHeadHash()).isEqualTo(row.getRecordHash());
        assertThat(event.canonicalPayload()).isEqualTo(extendedPayload(row));
        assertThat(AuditChainPayload.of(row)).isEqualTo(extendedPayload(row));
        assertThat(event.canonicalPayload()).isEqualTo(AuditChainPayload.of(row));
    }

    @ParameterizedTest(name = "[{index}] 篡改 {0}")
    @ValueSource(strings = {"traceId", "actorGeo", "actorDevice", "actorUserAgent", "beforeValue", "afterValue"})
    @DisplayName("此前不参与哈希的六个字段：改任意一个都必须判断裂，并定位到那一条")
    void tamperingAnyOfTheSixPreviouslyUncoveredFieldsBreaksTheChain(String field) {
        AuditRecord row = storedRow(event(), 2);
        tamper(row, field);
        givenChain(row);

        AuditService.ChainVerificationResult result = service.verifyChain(TENANT, 100);

        assertThat(result.isValid())
                .as("%s 入库但不参与哈希时，删除授权证据后校验仍报「完整」", field)
                .isFalse();
        assertThat(result.getFirstBrokenSeqNo()).isEqualTo(SEQ);
        assertThat(result.getFirstBrokenEventId()).isEqualTo("evt-1");
        assertThat(result.getMessage()).contains("篡改");
    }

    @Test
    @DisplayName("存量 v1 行仍按 20 字段旧载荷校验通过：补列与格式升级不会把整条历史链判成被篡改")
    void legacyVersion1RowsStillVerifyWithThe20FieldPayload() {
        AuditRecord row = storedRow(event(), 1);
        givenChain(row);

        AuditService.ChainVerificationResult result = service.verifyChain(TENANT, 100);

        assertThat(result.isValid()).isTrue();
        assertThat(result.getHeadHash()).isEqualTo(row.getRecordHash());
        assertThat(row.getRecordHash()).isEqualTo(CodecUtils.sha256Hex(GENESIS + "|" + SEQ + "|" + legacyPayload(row)));
        assertThat(row.getRecordHash()).isNotEqualTo(CodecUtils.sha256Hex(GENESIS + "|" + SEQ + "|" + extendedPayload(row)));
    }

    @Test
    @DisplayName("chain_version 为空的行视作 v1：补列前写入的记录无需回填即可校验")
    void aNullChainVersionIsTreatedAsLegacy() {
        AuditRecord row = storedRow(event(), 1);
        row.setChainVersion(null);
        givenChain(row);

        assertThat(service.verifyChain(TENANT, 100).isValid()).isTrue();
    }

    @Test
    @DisplayName("v1 行的旧字段仍被覆盖：改 actor_name 判断裂（旧格式不是「什么都不校验」）")
    void tamperingALegacyFieldStillBreaksAVersion1Row() {
        AuditRecord row = storedRow(event(), 1);
        row.setActorName("mallory");
        givenChain(row);

        AuditService.ChainVerificationResult result = service.verifyChain(TENANT, 100);

        assertThat(result.isValid()).isFalse();
        assertThat(result.getFirstBrokenSeqNo()).isEqualTo(SEQ);
    }

    @Test
    @DisplayName("把 v2 行的 chain_version 降回 1 想绕过新字段覆盖：哈希仍对不上，判断裂")
    void downgradingTheVersionOfAVersion2RowDoesNotHideTampering() {
        AuditRecord row = storedRow(event(), 2);
        row.setChainVersion(1);
        row.setAfterValue(Map.of("roles", List.of("USER")));
        givenChain(row);

        assertThat(service.verifyChain(TENANT, 100).isValid()).isFalse();
    }

    @Test
    @DisplayName("写入端：chain_version 落 2，超长字段先按列宽截断再哈希，哈希覆盖的就是入库那一份值")
    void theWritePathStampsVersion2AndHashesExactlyWhatIsStored() {
        stubInsertPath();
        AuditEvent event = event();
        event.setTraceId("t".repeat(100));
        event.setActorGeo("g".repeat(200));
        event.setActorDevice("d".repeat(200));
        event.setActorUserAgent("u".repeat(600));
        event.setTargetName("n".repeat(300));
        event.setResource("r".repeat(600));
        event.setErrorMessage("e".repeat(1100));

        Long id = service.recordSync(event);

        assertThat(id).isEqualTo(99L);
        ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
        // 可变参数位上必须用数组类型的 captor：单个 Object captor 只匹配「恰好一个」可变参数
        ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
        verify(jdbcTemplate).update(sql.capture(), args.capture());
        List<Object> values = Arrays.asList(args.getValue());
        String statement = sql.getValue();
        assertThat(statement).contains("chain_version");
        assertThat(statement.chars().filter(c -> c == '?').count()).isEqualTo(31L);
        assertThat(columnsOf(statement)).hasSize(31);
        assertThat(columnsOf(statement).get(29)).isEqualTo("chain_version");
        assertThat(values).hasSize(31);
        assertThat(values.get(28)).isEqualTo(1);
        assertThat(values.get(29)).isEqualTo(2);
        assertThat((String) values.get(2)).hasSize(64);
        assertThat((String) values.get(13)).hasSize(128);
        assertThat((String) values.get(14)).hasSize(128);
        assertThat((String) values.get(15)).hasSize(512);
        assertThat((String) values.get(18)).hasSize(255);
        assertThat((String) values.get(20)).hasSize(512);
        assertThat((String) values.get(25)).hasSize(1024);

        AuditRecord stored = recordFromInsertArgs(values);
        assertThat(stored.getChainVersion()).isEqualTo(2);
        assertThat(stored.getRecordHash())
                .as("哈希必须覆盖截断后的入库值，否则完好的链会被校验端误判成篡改")
                .isEqualTo(CodecUtils.sha256Hex(GENESIS + "|" + SEQ + "|" + extendedPayload(stored)));
    }

    @Test
    @DisplayName("回读端：mapRow 取出 chain_version，before/after 按任意 JSON 形状解析（数组不再被读成 null）")
    void theRowMapperReadsChainVersionAndNonObjectJson() throws Exception {
        AuditRecord expected = rowFromDatabase(2);
        ResultSet rs = resultSet(2, expected.getRecordHash());
        AtomicReference<AuditRecord> mapped = new AtomicReference<>();
        givenResultSet(rs, mapped);

        AuditService.ChainVerificationResult result = service.verifyChain(TENANT, 100);

        assertThat(result.isValid()).isTrue();
        assertThat(mapped.get().getChainVersion()).isEqualTo(2);
        assertThat(mapped.get().getAfterValue()).isInstanceOf(Map.class);
        assertThat(JsonUtils.toJson(mapped.get().getAfterValue())).contains("ADMIN");
        assertThat(mapped.get().getBeforeValue()).isInstanceOf(Map.class);
        assertThat(mapped.get().getRecordHash()).isEqualTo(expected.getRecordHash());
    }

    @Test
    @DisplayName("回读端：库里 chain_version=1 的存量行走旧载荷，同样校验通过")
    void theRowMapperFeedsLegacyRowsToTheLegacyPayload() throws Exception {
        AuditRecord expected = rowFromDatabase(1);
        ResultSet rs = resultSet(1, expected.getRecordHash());
        AtomicReference<AuditRecord> mapped = new AtomicReference<>();
        givenResultSet(rs, mapped);

        assertThat(service.verifyChain(TENANT, 100).isValid()).isTrue();
        assertThat(mapped.get().getChainVersion()).isEqualTo(1);
    }

    // ============================== 期望载荷（手写字段名与顺序） ==============================

    /** v1 的 20 个字段，顺序即历史链的顺序；这里刻意不复用 AuditChainPayload。 */
    private static String legacyPayload(AuditRecord r) {
        StringBuilder sb = new StringBuilder();
        field(sb, "tenantId", r.getTenantId());
        field(sb, "eventId", r.getEventId());
        field(sb, "category", r.getCategory());
        field(sb, "eventType", r.getEventType());
        field(sb, "action", r.getAction());
        field(sb, "result", r.getResult());
        field(sb, "severity", r.getSeverity());
        field(sb, "actorType", r.getActorType());
        field(sb, "actorId", r.getActorId());
        field(sb, "actorName", r.getActorName());
        field(sb, "actorIp", r.getActorIp());
        field(sb, "targetType", r.getTargetType());
        field(sb, "targetId", r.getTargetId());
        field(sb, "targetName", r.getTargetName());
        field(sb, "appId", r.getAppId());
        field(sb, "resource", r.getResource());
        field(sb, "errorCode", r.getErrorCode());
        field(sb, "errorMessage", r.getErrorMessage());
        field(sb, "occurredAt", AuditCanonical.time(r.getCreatedAt()));
        field(sb, "detail", AuditCanonical.json(r.getDetail()));
        return sb.toString();
    }

    /** v2 在 v1 之后追加的六个字段。 */
    private static String extendedPayload(AuditRecord r) {
        StringBuilder sb = new StringBuilder(legacyPayload(r));
        field(sb, "traceId", r.getTraceId());
        field(sb, "actorGeo", r.getActorGeo());
        field(sb, "actorDevice", r.getActorDevice());
        field(sb, "actorUserAgent", r.getActorUserAgent());
        field(sb, "beforeValue", AuditCanonical.json(r.getBeforeValue()));
        field(sb, "afterValue", AuditCanonical.json(r.getAfterValue()));
        return sb.toString();
    }

    private static void field(StringBuilder sb, String name, Object value) {
        sb.append(name).append('=').append(value == null ? "" : String.valueOf(value)).append('|');
    }

    // ============================== 桩与断言辅助 ==============================

    private static AuditEvent event() {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("riskScore", 80);
        detail.put("geo", "CN");
        return AuditEvent.builder()
                .tenantId(TENANT)
                .traceId("trace-abc")
                .eventId("evt-1")
                .category(AuditCategory.AUTHORIZATION)
                .eventType("role.granted")
                .action("role.granted")
                .result(AuditResult.SUCCESS)
                .severity(AuditSeverity.WARN)
                .actorType("USER")
                .actorId("42")
                .actorName("alice")
                .actorIp("203.0.113.9")
                .actorGeo("CN-Shanghai")
                .actorDevice("fp-1")
                .actorUserAgent("Mozilla/5.0")
                .targetType("ROLE")
                .targetId("9")
                .targetName("ADMIN")
                .appId(3L)
                .resource("/api/v1/roles/9/grant")
                .detail(detail)
                .beforeValue(Map.of("roles", List.of("USER")))
                .afterValue(Map.of("roles", List.of("ADMIN", "USER")))
                .occurredAt(OCCURRED_AT)
                .build();
    }

    /** 把事件折算成「库里回读出来的那一行」，并按指定版本算出 record_hash。 */
    private static AuditRecord storedRow(AuditEvent e, int version) {
        AuditRecord r = new AuditRecord();
        r.setId(SEQ);
        r.setSeqNo(SEQ);
        r.setTenantId(e.getTenantId());
        r.setTraceId(e.getTraceId());
        r.setEventId(e.getEventId());
        r.setCategory(e.getCategory().name());
        r.setEventType(e.getEventType());
        r.setAction(e.getAction());
        r.setResult(e.getResult().name());
        r.setSeverity(e.getSeverity().name());
        r.setActorType(e.getActorType());
        r.setActorId(e.getActorId());
        r.setActorName(e.getActorName());
        r.setActorIp(e.getActorIp());
        r.setActorGeo(e.getActorGeo());
        r.setActorDevice(e.getActorDevice());
        r.setActorUserAgent(e.getActorUserAgent());
        r.setTargetType(e.getTargetType());
        r.setTargetId(e.getTargetId());
        r.setTargetName(e.getTargetName());
        r.setAppId(e.getAppId());
        r.setResource(e.getResource());
        r.setDetail(e.getDetail());
        r.setBeforeValue(e.getBeforeValue());
        r.setAfterValue(e.getAfterValue());
        r.setErrorCode(e.getErrorCode());
        r.setErrorMessage(e.getErrorMessage());
        r.setPrevHash(GENESIS);
        r.setChainVerified(true);
        r.setChainVersion(version);
        r.setCreatedAt(e.getOccurredAt());
        r.setRecordHash(CodecUtils.sha256Hex(GENESIS + "|" + SEQ + "|"
                + (version == 1 ? legacyPayload(r) : extendedPayload(r))));
        return r;
    }

    /** 回读端那一行的独立期望值：detail 的键序按 MySQL 重排后的样子给，before/after 带数组。 */
    private static AuditRecord rowFromDatabase(int version) {
        AuditRecord r = new AuditRecord();
        r.setId(SEQ);
        r.setSeqNo(SEQ);
        r.setTenantId(TENANT);
        r.setTraceId("trace-abc");
        r.setEventId("evt-1");
        r.setCategory("AUTHORIZATION");
        r.setEventType("role.granted");
        r.setAction("role.granted");
        r.setResult("SUCCESS");
        r.setSeverity("WARN");
        r.setActorType("USER");
        r.setActorId("42");
        r.setActorName("alice");
        r.setActorIp("203.0.113.9");
        r.setActorGeo("CN-Shanghai");
        r.setActorDevice("fp-1");
        r.setActorUserAgent("Mozilla/5.0");
        r.setTargetType("ROLE");
        r.setTargetId("9");
        r.setTargetName("ADMIN");
        r.setResource("/api/v1/roles/9/grant");
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("geo", "CN");
        detail.put("riskScore", 80);
        r.setDetail(detail);
        r.setBeforeValue(Map.of("roles", List.of("USER")));
        r.setAfterValue(Map.of("roles", List.of("ADMIN", "USER")));
        r.setPrevHash(GENESIS);
        r.setChainVerified(true);
        r.setChainVersion(version);
        r.setCreatedAt(OCCURRED_AT);
        r.setRecordHash(CodecUtils.sha256Hex(GENESIS + "|" + SEQ + "|"
                + (version == 1 ? legacyPayload(r) : extendedPayload(r))));
        return r;
    }

    private static ResultSet resultSet(int version, String recordHash) throws Exception {
        ResultSet rs = mock(ResultSet.class);
        when(rs.getLong("id")).thenReturn(SEQ);
        when(rs.getLong("seq_no")).thenReturn(SEQ);
        when(rs.getLong("tenant_id")).thenReturn(TENANT);
        when(rs.getString("trace_id")).thenReturn("trace-abc");
        when(rs.getString("event_id")).thenReturn("evt-1");
        when(rs.getString("category")).thenReturn("AUTHORIZATION");
        when(rs.getString("event_type")).thenReturn("role.granted");
        when(rs.getString("action")).thenReturn("role.granted");
        when(rs.getString("result")).thenReturn("SUCCESS");
        when(rs.getString("severity")).thenReturn("WARN");
        when(rs.getString("actor_type")).thenReturn("USER");
        when(rs.getString("actor_id")).thenReturn("42");
        when(rs.getString("actor_name")).thenReturn("alice");
        when(rs.getString("actor_ip")).thenReturn("203.0.113.9");
        when(rs.getString("actor_geo")).thenReturn("CN-Shanghai");
        when(rs.getString("actor_device")).thenReturn("fp-1");
        when(rs.getString("actor_user_agent")).thenReturn("Mozilla/5.0");
        when(rs.getString("target_type")).thenReturn("ROLE");
        when(rs.getString("target_id")).thenReturn("9");
        when(rs.getString("target_name")).thenReturn("ADMIN");
        when(rs.getString("resource")).thenReturn("/api/v1/roles/9/grant");
        when(rs.getString("detail")).thenReturn("{\"geo\":\"CN\",\"riskScore\":80}");
        when(rs.getString("before_value")).thenReturn("{\"roles\":[\"USER\"]}");
        when(rs.getString("after_value")).thenReturn("{\"roles\":[\"ADMIN\",\"USER\"]}");
        when(rs.getString("prev_hash")).thenReturn(GENESIS);
        when(rs.getString("record_hash")).thenReturn(recordHash);
        when(rs.getInt("chain_verified")).thenReturn(1);
        when(rs.getInt("chain_version")).thenReturn(version);
        when(rs.getTimestamp("created_at")).thenReturn(Timestamp.valueOf(OCCURRED_AT));
        // app_id 为 NULL：mapRow 靠 wasNull 区分「0」与「没有应用」
        when(rs.wasNull()).thenReturn(true);
        return rs;
    }

    private void givenResultSet(ResultSet rs, AtomicReference<AuditRecord> mapped) {
        when(jdbcTemplate.query(anyString(), org.mockito.ArgumentMatchers.<RowMapper<AuditRecord>>any(), any(), any()))
                .thenAnswer(call -> {
                    RowMapper<AuditRecord> mapper = call.getArgument(1);
                    AuditRecord record = mapper.mapRow(rs, 0);
                    mapped.set(record);
                    return List.of(record);
                });
    }

    private void givenChain(AuditRecord... rows) {
        when(jdbcTemplate.query(anyString(), org.mockito.ArgumentMatchers.<RowMapper<AuditRecord>>any(), any(), any()))
                .thenReturn(List.of(rows));
    }

    private void stubInsertPath() {
        when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any())).thenReturn(SEQ);
        when(jdbcTemplate.queryForList(anyString(), eq(String.class), any())).thenReturn(List.of());
        when(jdbcTemplate.queryForObject("SELECT LAST_INSERT_ID()", Long.class)).thenReturn(99L);
    }

    private static void tamper(AuditRecord row, String field) {
        switch (field) {
            case "traceId" -> row.setTraceId("trace-attacker");
            case "actorGeo" -> row.setActorGeo("US-Ashburn");
            case "actorDevice" -> row.setActorDevice("fp-attacker");
            case "actorUserAgent" -> row.setActorUserAgent("curl/8.0");
            case "beforeValue" -> row.setBeforeValue(Map.of("roles", List.of("USER", "ADMIN")));
            case "afterValue" -> row.setAfterValue(Map.of("roles", List.of("USER")));
            default -> throw new IllegalArgumentException("unknown field " + field);
        }
    }

    private static List<String> columnsOf(String insertSql) {
        String columns = insertSql.substring(insertSql.indexOf('(') + 1, insertSql.indexOf(')'));
        List<String> names = new ArrayList<>();
        for (String column : columns.split(",")) {
            names.add(column.trim());
        }
        return names;
    }

    /** 按 INSERT 的列序把参数还原成一行，用来核对「哈希覆盖的正是入库那一份值」。 */
    private static AuditRecord recordFromInsertArgs(List<Object> args) {
        AuditRecord r = new AuditRecord();
        r.setSeqNo((Long) args.get(0));
        r.setTenantId((Long) args.get(1));
        r.setTraceId((String) args.get(2));
        r.setEventId((String) args.get(3));
        r.setCategory((String) args.get(4));
        r.setEventType((String) args.get(5));
        r.setAction((String) args.get(6));
        r.setResult((String) args.get(7));
        r.setSeverity((String) args.get(8));
        r.setActorType((String) args.get(9));
        r.setActorId((String) args.get(10));
        r.setActorName((String) args.get(11));
        r.setActorIp((String) args.get(12));
        r.setActorGeo((String) args.get(13));
        r.setActorDevice((String) args.get(14));
        r.setActorUserAgent((String) args.get(15));
        r.setTargetType((String) args.get(16));
        r.setTargetId((String) args.get(17));
        r.setTargetName((String) args.get(18));
        r.setAppId((Long) args.get(19));
        r.setResource((String) args.get(20));
        r.setDetail(JsonUtils.parse((String) args.get(21), new TypeReference<Map<String, Object>>() {
        }));
        r.setBeforeValue(JsonUtils.parse((String) args.get(22), Object.class));
        r.setAfterValue(JsonUtils.parse((String) args.get(23), Object.class));
        r.setErrorCode((String) args.get(24));
        r.setErrorMessage((String) args.get(25));
        r.setPrevHash((String) args.get(26));
        r.setRecordHash((String) args.get(27));
        r.setChainVerified((Integer) args.get(28) == 1);
        r.setChainVersion((Integer) args.get(29));
        r.setCreatedAt((LocalDateTime) args.get(30));
        return r;
    }
}
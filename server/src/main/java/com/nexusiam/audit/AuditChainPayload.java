package com.nexusiam.audit;

import java.util.List;
import java.util.function.Function;

/**
 * 哈希链载荷的字段清单：写入端 {@link AuditEvent#canonicalPayload()} 与校验端
 * {@code AuditService#rebuildPayload} 共用这一份名字与顺序，两端独立实现会产生不一致。
 *
 * <p>{@code since} 是字段进入链的版本。v1 只有前 20 个字段，v2 补上
 * trace/geo/device/userAgent/before/after。这六个字段入库但不参与 v1 哈希，
 * 修改它们（例如删除 after_value 中的「授予管理员角色」）后 v1 校验仍会通过。
 * 存量行按 {@code chain_version} 回到 v1 载荷校验，格式升级不会将整条历史链判定为已篡改。</p>
 */
final class AuditChainPayload {

    static final int LEGACY_VERSION = 1;
    static final int CURRENT_VERSION = 2;

    private record Field(String name, int since,
                         Function<AuditEvent, Object> fromEvent,
                         Function<AuditRecord, Object> fromRecord) {
    }

    private static final List<Field> FIELDS = List.of(
            new Field("tenantId", LEGACY_VERSION, AuditEvent::getTenantId, AuditRecord::getTenantId),
            new Field("eventId", LEGACY_VERSION, AuditEvent::getEventId, AuditRecord::getEventId),
            new Field("category", LEGACY_VERSION, e -> name(e.getCategory()), AuditRecord::getCategory),
            new Field("eventType", LEGACY_VERSION, AuditEvent::getEventType, AuditRecord::getEventType),
            new Field("action", LEGACY_VERSION, AuditEvent::getAction, AuditRecord::getAction),
            new Field("result", LEGACY_VERSION, e -> name(e.getResult()), AuditRecord::getResult),
            new Field("severity", LEGACY_VERSION, e -> name(e.getSeverity()), AuditRecord::getSeverity),
            new Field("actorType", LEGACY_VERSION, AuditEvent::getActorType, AuditRecord::getActorType),
            new Field("actorId", LEGACY_VERSION, AuditEvent::getActorId, AuditRecord::getActorId),
            new Field("actorName", LEGACY_VERSION, AuditEvent::getActorName, AuditRecord::getActorName),
            new Field("actorIp", LEGACY_VERSION, AuditEvent::getActorIp, AuditRecord::getActorIp),
            new Field("targetType", LEGACY_VERSION, AuditEvent::getTargetType, AuditRecord::getTargetType),
            new Field("targetId", LEGACY_VERSION, AuditEvent::getTargetId, AuditRecord::getTargetId),
            new Field("targetName", LEGACY_VERSION, AuditEvent::getTargetName, AuditRecord::getTargetName),
            new Field("appId", LEGACY_VERSION, AuditEvent::getAppId, AuditRecord::getAppId),
            new Field("resource", LEGACY_VERSION, AuditEvent::getResource, AuditRecord::getResource),
            new Field("errorCode", LEGACY_VERSION, AuditEvent::getErrorCode, AuditRecord::getErrorCode),
            new Field("errorMessage", LEGACY_VERSION, AuditEvent::getErrorMessage, AuditRecord::getErrorMessage),
            new Field("occurredAt", LEGACY_VERSION,
                    e -> AuditCanonical.time(e.getOccurredAt()), r -> AuditCanonical.time(r.getCreatedAt())),
            new Field("detail", LEGACY_VERSION,
                    e -> AuditCanonical.json(e.getDetail()), r -> AuditCanonical.json(r.getDetail())),
            new Field("traceId", CURRENT_VERSION, AuditEvent::getTraceId, AuditRecord::getTraceId),
            new Field("actorGeo", CURRENT_VERSION, AuditEvent::getActorGeo, AuditRecord::getActorGeo),
            new Field("actorDevice", CURRENT_VERSION, AuditEvent::getActorDevice, AuditRecord::getActorDevice),
            new Field("actorUserAgent", CURRENT_VERSION, AuditEvent::getActorUserAgent, AuditRecord::getActorUserAgent),
            new Field("beforeValue", CURRENT_VERSION,
                    e -> AuditCanonical.json(e.getBeforeValue()), r -> AuditCanonical.json(r.getBeforeValue())),
            new Field("afterValue", CURRENT_VERSION,
                    e -> AuditCanonical.json(e.getAfterValue()), r -> AuditCanonical.json(r.getAfterValue())));

    private AuditChainPayload() {
    }

    static String of(AuditEvent event) {
        return build(CURRENT_VERSION, field -> field.fromEvent().apply(event));
    }

    /** 按行上的 chain_version 选择载荷版本；列为空视作 v1（补列前写入的存量行）。 */
    static String of(AuditRecord record) {
        int version = record.getChainVersion() == null ? LEGACY_VERSION : record.getChainVersion();
        return build(version, field -> field.fromRecord().apply(record));
    }

    private static String build(int version, Function<Field, Object> accessor) {
        StringBuilder sb = new StringBuilder(512);
        for (Field field : FIELDS) {
            if (field.since() > version) {
                continue;
            }
            Object value = accessor.apply(field);
            sb.append(field.name()).append('=').append(value == null ? "" : String.valueOf(value)).append('|');
        }
        return sb.toString();
    }

    private static String name(Enum<?> value) {
        return value == null ? null : value.name();
    }
}
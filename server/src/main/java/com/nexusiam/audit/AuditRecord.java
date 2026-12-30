package com.nexusiam.audit;

import lombok.Data;

import java.time.LocalDateTime;
import java.util.Map;

/**
 * 审计日志读取模型。
 */
@Data
public class AuditRecord {

    private Long id;
    private Long seqNo;
    private Long tenantId;
    private String traceId;
    private String eventId;
    private String category;
    private String eventType;
    private String action;
    private String result;
    private String severity;
    private String actorType;
    private String actorId;
    private String actorName;
    private String actorIp;
    private String actorGeo;
    private String actorDevice;
    private String actorUserAgent;
    private String targetType;
    private String targetId;
    private String targetName;
    private Long appId;
    private String resource;
    private Map<String, Object> detail;
    private Object beforeValue;
    private Object afterValue;
    private String errorCode;
    private String errorMessage;
    private String prevHash;
    private String recordHash;
    private Boolean chainVerified;
    /** 哈希链载荷版本：1=20 字段旧格式，2=含 trace/geo/device/userAgent/before/after。 */
    private Integer chainVersion;
    private LocalDateTime createdAt;
}

package com.nexusiam.audit;

import com.nexusiam.common.api.PageResult;
import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 审计日志检索条件。
 */
@Data
@Builder
public class AuditQuery {

    private Long tenantId;
    private String keyword;
    private List<AuditCategory> categories;
    private List<String> eventTypes;
    private List<AuditResult> results;
    private List<AuditSeverity> minSeverities;
    private String actorType;
    private String actorId;
    private String actorIp;
    private String targetType;
    private String targetId;
    private Long appId;
    private LocalDateTime from;
    private LocalDateTime to;
    private long pageNum;
    private long pageSize;
}

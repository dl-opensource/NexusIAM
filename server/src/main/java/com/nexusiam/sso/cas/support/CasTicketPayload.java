package com.nexusiam.sso.cas.support;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * Redis 中票据载荷的统一结构。TGT / ST / PGT / PT 共用同一个模型，
 * 由 {@link #type} 区分；序列化为 JSON 文本存放，不落数据库、不落进程内存 Map
 * （多实例部署必须共享票据状态）。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class CasTicketPayload {

    public static final String TYPE_TGT = "TGT";
    public static final String TYPE_ST = "ST";
    public static final String TYPE_PGT = "PGT";
    public static final String TYPE_PT = "PT";

    private String type;

    /** 票据原文，仅存于 Redis，审计与日志中一律只出现前缀 + 哈希 */
    private String ticket;

    private Long tenantId;
    private Long userId;
    private String username;
    private String principalType;
    private String authMethod;

    /** ST/PT 绑定的 service 原文，校验时必须逐字比对 */
    private String service;

    /** 命中的 CAS 服务注册表记录 ID */
    private Long serviceRecordId;

    /** 关联的下游应用 ID，用于审计与协议桥接 */
    private Long appId;

    /** 签发时的 HTTP 会话 ID */
    private String sessionId;

    /** ST 的父 TGT；PT 的父 PGT */
    private String parent;

    /** 与该票据绑定的 PGTIOU，校验成功时回显给代理服务 */
    private String pgtIou;

    /** PT 的代理链（经过的 pgtUrl 列表），proxyValidate 时输出 <cas:proxies> */
    private List<String> proxies;

    /** 签发时间（epoch millis） */
    private long issuedAt;
}

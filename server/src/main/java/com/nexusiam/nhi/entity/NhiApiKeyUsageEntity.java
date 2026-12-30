package com.nexusiam.nhi.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * API Key 调用记录 nxi_api_key_usage。
 *
 * <p>DDL 是"一次调用一行"的明细模型（method/path/status_code/duration_ms 都是单次维度），
 * 因此这里不做聚合，改由 {@code NhiUsageRecorder} 异步落库 + 节流刷新 last_used，
 * 把写放大挡在业务线程之外。表没有 updated_at / deleted，是纯粹的 append-only 流水。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_api_key_usage")
public class NhiApiKeyUsageEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** nxi_api_key.id */
    private Long apiKeyId;

    /** 冗余的公开 Key 标识，便于 Key 被物理清理后流水仍可读 */
    private String keyId;

    private String method;
    private String path;
    private Integer statusCode;
    private String ip;
    private String userAgent;
    private Integer durationMs;

    /** ALLOW/DENY/RATE_LIMITED */
    private String result;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
}

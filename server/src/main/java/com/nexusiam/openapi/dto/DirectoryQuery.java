package com.nexusiam.openapi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Size;
import lombok.Data;

/**
 * 目录同步接口的唯一入参。
 *
 * <p><b>不继承 {@code PageQuery}</b>：该组接口按契约一次性返回全部数据，调用方传 {@code pageNum}
 * 会被静默忽略，参数存在但不生效比参数不被识别更难定位。不提供该字段即参数不存在。
 * 同理不提供 {@code keyword}：目录同步需要全量快照，按关键字过滤出的部分数据被当成全量
 * 写入本地库后，本地会缺失一批记录，且需下次同步才可能补回。</p>
 */
@Data
@Schema(description = "目录同步查询参数")
public class DirectoryQuery {

    @Schema(description = "租户编码。留空表示全部租户（含平台级 tenant_id=0）；"
            + "填 platform 表示仅返回平台级数据；填具体编码表示仅返回该租户",
            example = "acme")
    @Size(max = 64, message = "租户编码最长 64 个字符")
    private String tenantCode;

    /** 去除空白后的租户编码，空白一律视为全部。 */
    public String getTenantCode() {
        return tenantCode == null || tenantCode.isBlank() ? null : tenantCode.trim();
    }
}

package com.nexusiam.nhi.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "服务账号分页检索条件")
public class ServiceAccountQuery extends PageQuery {

    @Schema(description = "SERVICE/CICD/SCRIPT/WORKLOAD/BOT")
    private String kind;

    @Schema(description = "dev/test/staging/prod")
    private String environment;

    @Schema(description = "ACTIVE/DISABLED/EXPIRED/REVOKED")
    private String status;

    @Schema(description = "按责任人过滤")
    private Long ownerUserId;

    @Schema(description = "按责任组织过滤")
    private Long ownerOrgId;

    @Schema(description = "精确匹配 client_id")
    private String clientId;

    @Schema(description = "只看即将到期的账号：未来 N 天内过期，0 或不传表示不过滤")
    private Integer expiringWithinDays;

    @Schema(description = "只看已超出强制轮换周期的账号")
    private Boolean rotationOverdue;

    @Schema(description = "是否已配置客户端密钥；true 只看有密钥的，false 只看空密钥的")
    private Boolean hasSecret;
}

package com.nexusiam.nhi.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "API Key 分页检索条件")
public class ApiKeyQuery extends PageQuery {

    @Schema(description = "USER/SERVICE_ACCOUNT/AGENT")
    private String ownerType;

    @Schema(description = "属主主键")
    private Long ownerId;

    @Schema(description = "ACTIVE/EXPIRED/REVOKED/DISABLED")
    private String status;

    @Schema(description = "精确匹配公开 Key 标识")
    private String keyId;

    @Schema(description = "按非机密前缀模糊匹配，用于「认得这串字符但记不清是哪把 Key」的场景")
    private String secretPrefix;

    @Schema(description = "只看包含该 scope 的 Key")
    private String scope;

    @Schema(description = "只看即将到期的 Key：未来 N 天内过期，0 或不传表示不过滤")
    private Integer expiringWithinDays;

    @Schema(description = "只看已超出强制轮换周期的 Key")
    private Boolean rotateOverdue;

    @Schema(description = "只看从未被使用过的 Key，用于清理僵尸凭证")
    private Boolean neverUsed;
}

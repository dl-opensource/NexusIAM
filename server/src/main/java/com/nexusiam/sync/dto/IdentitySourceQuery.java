package com.nexusiam.sync.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "身份源分页检索条件")
public class IdentitySourceQuery extends PageQuery {

    @Schema(description = "LDAP/AD/DINGTALK/FEISHU/WECOM/SCIM/CSV/DATABASE")
    private String type;

    @Schema(description = "INBOUND/OUTBOUND/BIDIRECTIONAL")
    private String direction;

    @Schema(description = "FULL/INCREMENTAL/REALTIME")
    private String syncMode;

    @Schema(description = "ACTIVE/DISABLED")
    private String status;

    @Schema(description = "只看配置了 cron 定时同步的身份源")
    private Boolean scheduled;

    @Schema(description = "按上次同步结果过滤：SUCCESS/PARTIAL/FAILED/CANCELLED")
    private String lastSyncStatus;
}

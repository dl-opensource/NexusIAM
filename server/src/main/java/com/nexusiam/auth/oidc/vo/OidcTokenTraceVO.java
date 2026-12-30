package com.nexusiam.auth.oidc.vo;

import com.nexusiam.auth.oidc.entity.OidcTokenEventEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Builder;
import lombok.Data;

import java.util.List;

/**
 * 一条授权的详情：台账当前状态 + 完整的链路流水。
 *
 * <p>两部分一起给，是因为「全链路追踪」问的正是这两件事的对照——
 * 现在是什么状态，以及怎么走到这一步的、中间哪一跳失败了。</p>
 */
@Data
@Builder
@Schema(description = "OIDC 授权详情与链路")
public class OidcTokenTraceVO {

    @Schema(description = "台账当前状态")
    private OidcTokenRecordVO record;

    @Schema(description = "按发生顺序排列的链路流水。同一次 save 里连写的两跳可能落在同一毫秒上，因此按自增 id 排序")
    private List<OidcTokenEventEntity> events;

    @Schema(description = "同意历史：同一个 (client_id, principal_name) 上的同意与撤回，按时间倒序")
    private List<OidcTokenEventEntity> consentHistory;
}

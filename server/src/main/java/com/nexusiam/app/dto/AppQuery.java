package com.nexusiam.app.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "应用分页检索条件")
public class AppQuery extends PageQuery {

    @Schema(description = "按协议过滤")
    private String protocol;

    @Schema(description = "ACTIVE/DISABLED/ARCHIVED")
    private String status;

    @Schema(description = "按分类过滤")
    private String category;

    @Schema(description = "按授权模式过滤")
    private String authorizationMode;

    @Schema(description = "仅看门户可见/不可见")
    private Boolean visibleInPortal;

    @Schema(description = "归属租户 ID。留空 = 当前租户（默认）；平台管理员可指定其它租户，"
            + "填 0 看平台级应用（目录同步对平台级应用天然开放）；"
            + "非平台管理员填了别的值直接回 3005，而不是静默忽略——静默忽略会让人以为自己看过全部租户",
            example = "0")
    private Long tenantId;
}

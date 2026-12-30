package com.nexusiam.sync.vo;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sync.entity.SyncLogEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.Map;

/**
 * 同步明细日志视图。
 *
 * <p>{@code diff} 在库里是 JSON 文本，这里解析成对象再返回，前端不必二次 {@code JSON.parse}。
 * 解析失败（历史脏数据）时返回空对象而不是抛异常——一条坏日志不该让整个任务详情打不开。</p>
 *
 * <p>注意：CREATE / UPDATE 默认<b>不写</b>明细，只有 {@code config.logAllActions=true} 时才写；
 * SKIP / FAIL / DISABLE / DELETE 恒写。因此「日志条数远小于更新条数」是预期行为，不是丢日志。</p>
 */
@Data
@Schema(description = "同步明细日志")
public class SyncLogVO {

    private Long id;
    private Long tenantId;
    private Long syncJobId;
    private Long idSourceId;

    @Schema(description = "CREATE/UPDATE/DISABLE/DELETE/SKIP/FAIL")
    private String action;

    @Schema(description = "USER/ORG")
    private String objectType;

    @Schema(description = "IAM 侧对象 ID；未落库（SKIP/FAIL）时为 null")
    private Long objectId;

    @Schema(description = "源系统外部 ID")
    private String externalId;

    private String objectName;

    @Schema(description = "该动作的原因，例如匹配到了哪个键、为什么跳过")
    private String reason;

    @Schema(description = "字段级变更前后值")
    private Map<String, Object> diff;

    private LocalDateTime createdAt;

    public static SyncLogVO from(SyncLogEntity entity) {
        if (entity == null) {
            return null;
        }
        SyncLogVO vo = new SyncLogVO();
        vo.setId(entity.getId());
        vo.setTenantId(entity.getTenantId());
        vo.setSyncJobId(entity.getSyncJobId());
        vo.setIdSourceId(entity.getIdSourceId());
        vo.setAction(entity.getAction());
        vo.setObjectType(entity.getObjectType());
        vo.setObjectId(entity.getObjectId());
        vo.setExternalId(entity.getExternalId());
        vo.setObjectName(entity.getObjectName());
        vo.setReason(entity.getReason());
        vo.setDiff(JsonUtils.toMap(entity.getDiff()));
        vo.setCreatedAt(entity.getCreatedAt());
        return vo;
    }
}

package com.nexusiam.governance.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;

/**
 * 生效中的委派关系投影：谁把权限委派给了谁。
 * 审批流的 DELEGATE 节点用它把名义审批人替换为受托人。
 */
@Data
@Schema(description = "委派关系（授权方 → 受托方）")
public class GovDelegateRef implements Serializable {

    private Long delegatorId;

    private Long delegateId;
}

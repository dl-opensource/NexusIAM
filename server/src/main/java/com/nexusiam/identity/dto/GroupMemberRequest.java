package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotEmpty;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

@Data
@Schema(description = "用户组成员变更请求")
public class GroupMemberRequest {

    @NotEmpty(message = "userIds 不能为空")
    private List<Long> userIds;

    @Schema(description = "成员过期时间，空表示永久")
    private LocalDateTime expireAt;
}

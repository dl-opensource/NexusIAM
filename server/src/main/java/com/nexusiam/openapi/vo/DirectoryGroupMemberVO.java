package com.nexusiam.openapi.vo;

import com.nexusiam.common.tenant.TenantStamped;
import com.nexusiam.identity.entity.GroupMemberEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 用户组 ↔ 成员关系行，用于目录同步的全量导出。
 *
 * <p>{@code source} 必须一并导出：{@code MANUAL} 成员由人工添加，{@code RULE} 成员由动态组
 * 每次重算写入。本地库若不区分两者，一次重算会被调用方误判为人工加入成员。</p>
 *
 * <p>{@code expireAt} 同样不可省略：到期成员在平台侧已不生效，但数据行仍存在
 * （{@code UserGroupService#pageMembers} 按 {@code expire_at} 过滤）。缺少该列时，
 * 同步到本地的是永久成员名单。</p>
 */
@Data
@Schema(description = "用户组成员关系")
public class DirectoryGroupMemberVO implements TenantStamped {

    @Schema(description = "关系行 ID")
    private Long id;

    @Schema(description = "租户 ID，0 表示平台级")
    private Long tenantId;

    @Schema(description = "租户编码，平台级为 platform")
    private String tenantCode;

    @Schema(description = "用户组 ID")
    private Long groupId;

    @Schema(description = "用户 ID")
    private Long userId;

    @Schema(description = "成员来源：MANUAL 人工 / RULE 动态组规则")
    private String source;

    @Schema(description = "过期时间，空表示长期有效")
    private LocalDateTime expireAt;

    @Schema(description = "加入时间")
    private LocalDateTime createdAt;

    public static DirectoryGroupMemberVO from(GroupMemberEntity e) {
        DirectoryGroupMemberVO vo = new DirectoryGroupMemberVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setGroupId(e.getGroupId());
        vo.setUserId(e.getUserId());
        vo.setSource(e.getSource());
        vo.setExpireAt(e.getExpireAt());
        vo.setCreatedAt(e.getCreatedAt());
        return vo;
    }
}

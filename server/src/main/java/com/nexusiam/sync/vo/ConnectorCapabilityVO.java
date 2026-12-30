package com.nexusiam.sync.vo;

import com.nexusiam.sync.connector.ConnectorCapabilities;
import io.swagger.v3.oas.annotations.media.Schema;

/**
 * 连接器能力对外视图。
 *
 * <p>直接透传 {@link ConnectorCapabilities} record 也能序列化，但 record 的访问器名（{@code full()}）
 * 与 Jackson 的 bean 命名约定不完全一致，且未来给 record 加字段会静默改变 API 形状。
 * 这里显式声明一层，保证前端拿到的字段名稳定。</p>
 *
 * @param full          支持全量拉取
 * @param incremental   支持基于水位的增量拉取
 * @param org           能拉取组织树
 * @param authorization 能拉取角色、权限点与角色权限关系
 * @param push          支持把 IAM 侧变更反向推送到源系统
 * @param remoteDelete  支持在源系统删除/注销账号
 * @param paging        拉取过程分页
 */
@Schema(description = "连接器能力声明")
public record ConnectorCapabilityVO(
        @Schema(description = "支持全量拉取") boolean full,
        @Schema(description = "支持基于水位的增量拉取") boolean incremental,
        @Schema(description = "能拉取组织树") boolean org,
        @Schema(description = "能拉取角色、权限点与角色权限关系") boolean authorization,
        @Schema(description = "支持把 IAM 侧变更反向推送到源系统") boolean push,
        @Schema(description = "支持在源系统删除/注销账号") boolean remoteDelete,
        @Schema(description = "拉取过程分页") boolean paging) {

    /** 连接器未注册时返回 {@code null}，让前端据此提示「该类型当前不可用」。 */
    public static ConnectorCapabilityVO from(ConnectorCapabilities capabilities) {
        if (capabilities == null) {
            return null;
        }
        return new ConnectorCapabilityVO(capabilities.full(), capabilities.incremental(),
                capabilities.org(), capabilities.authorization(), capabilities.push(),
                capabilities.remoteDelete(), capabilities.paging());
    }
}

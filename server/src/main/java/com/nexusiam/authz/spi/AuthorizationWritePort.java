package com.nexusiam.authz.spi;

import lombok.Builder;
import lombok.Data;

import java.util.Collection;

/**
 * 授权目录写入口。身份源同步经此端口写入上游角色、权限点及其关联，与
 * {@code identity.spi.UserWritePort} 同一约定：跨模块写操作走端口，避免同步引擎依赖
 * {@code authz.service} 的内部结构，并保证审计与缓存失效只有一处。
 *
 * <p>两个 upsert 按 {@code (idSourceId, externalId)} → {@code (idSourceId, appId, code)} 两级匹配后
 * 创建或更新。编码级匹配刻意带 {@code idSourceId}：上游编码与内部手工创建的同码角色冲突时必须显式失败
 * （「角色编码已存在」），而非静默接管该行（同 {@code OrgService.upsertFromSource}）。</p>
 *
 * <p>两个请求体都刻意无 {@code operator} 字段：审计操作人由落库侧从环境上下文取。</p>
 *
 * <p>{@code appId} 是应用命名空间，{@code 0} 表示 IAM 平台自身（见 {@code AppScopes}）；
 * 同步器只传 {@code nxi_id_source.target_app_id}，为空即平台档。<b>出厂内置目录不会被同步覆盖</b>：
 * 内置行 {@code id_source_id} 为空，两级匹配以它为锚因此无法命中，
 * {@code upsertFromSource} 的 {@code isBuiltin} 检查只是纵深防御。</p>
 */
public interface AuthorizationWritePort {

    /** 创建或更新一个权限点，返回 {@code nxi_permission.id}。 */
    Long upsertPermission(PermissionUpsertRequest request);

    /** 创建或更新一个角色，返回 {@code nxi_role.id}。 */
    Long upsertRole(RoleUpsertRequest request);

    /**
     * 用源系统的关联集合<b>整体替换</b>某个角色的权限绑定。
     *
     * <p>粒度是「本次请求实际写入的角色」而非「关联行里出现过的角色」：上游收回某角色全部权限时
     * 关联行为空，只按出现过的角色替换会让旧绑定一直保留 —— 留住已收回的权限比漏发更糟。</p>
     *
     * <p>仅在身份源确实配了关联查询时生效；没配则一个绑定都不动，否则「没配 rolePermissionQuery」
     * 会被当成「源里一条关联都没有」，把租户全部已同步角色清空成零权限。</p>
     *
     * <p>刻意无 {@code operator} 形参：绑定差异审计由 {@code RoleService.bindPermissions} 写，
     * 操作人取自环境上下文。</p>
     */
    void replaceRolePermissions(Long tenantId, Long roleId, Collection<Long> permissionIds);

    @Data
    @Builder
    class PermissionUpsertRequest {
        private Long tenantId;
        /** 所属应用，null 表示 IAM 平台自身（app_id = 0） */
        private Long appId;
        private String code;
        private String name;
        private String description;
        private String resourceType;
        private String resourcePattern;
        private String action;
        private String category;
        private String riskLevel;
        private String status;
        private Long idSourceId;
        private String externalId;
    }

    @Data
    @Builder
    class RoleUpsertRequest {
        private Long tenantId;
        /** 所属应用，null 表示 IAM 平台自身（app_id = 0） */
        private Long appId;
        private String code;
        private String name;
        private String description;
        /** SYSTEM/CUSTOM/APP，null 由落库侧取 CUSTOM */
        private String type;
        private String riskLevel;
        private String status;
        private Long idSourceId;
        private String externalId;
    }
}

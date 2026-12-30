package com.nexusiam.governance.mapper;

import com.nexusiam.governance.dto.GovDelegateRef;
import com.nexusiam.governance.dto.GovGrantSnapshot;
import com.nexusiam.governance.dto.GovNameRef;
import com.nexusiam.governance.dto.GovRoleReviewCandidate;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;

/**
 * 治理模块的只读跨表查询。
 *
 * <p>审查快照与审批人解析都要读身份 / 授权 / NHI 的表，这里沿用 {@code GroupLookupMapper} 的先例：
 * 只做只读 JOIN 与投影，绝不写入其它模块的表；所有真正的授权变更仍然回到
 * {@code SubjectRoleService} / {@code AppGrantService} / {@code PolicyService}。</p>
 *
 * <p>返回类型刻意使用治理模块自己的投影对象（{@link GovNameRef} / {@link GovGrantSnapshot} 等），
 * 不回传其它模块的实体，避免只读查询被误当成可写聚合根。</p>
 */
@Mapper
public interface GovDirectoryMapper {

    // ============================== 名称解析 ==============================

    /** 用户展示名：display_name → real_name → username 依次回落。 */
    @Select("<script>"
            + "SELECT id, COALESCE(NULLIF(display_name, ''), NULLIF(real_name, ''), username) AS name "
            + "FROM nxi_user WHERE deleted = 0 AND tenant_id IN (0, #{tenantId}) AND id IN "
            + "<foreach collection='ids' item='item' open='(' separator=',' close=')'>#{item}</foreach>"
            + "</script>")
    List<GovNameRef> selectUserNames(@Param("tenantId") Long tenantId, @Param("ids") Collection<Long> ids);

    @Select("<script>"
            + "SELECT id, name FROM nxi_org WHERE deleted = 0 AND id IN "
            + "<foreach collection='ids' item='item' open='(' separator=',' close=')'>#{item}</foreach>"
            + "</script>")
    List<GovNameRef> selectOrgNames(@Param("ids") Collection<Long> ids);

    @Select("<script>"
            + "SELECT id, name FROM nxi_user_group WHERE deleted = 0 AND id IN "
            + "<foreach collection='ids' item='item' open='(' separator=',' close=')'>#{item}</foreach>"
            + "</script>")
    List<GovNameRef> selectGroupNames(@Param("ids") Collection<Long> ids);

    @Select("<script>"
            + "SELECT id, name FROM nxi_app WHERE deleted = 0 AND id IN "
            + "<foreach collection='ids' item='item' open='(' separator=',' close=')'>#{item}</foreach>"
            + "</script>")
    List<GovNameRef> selectAppNames(@Param("ids") Collection<Long> ids);

    /**
     * 应用 id 是否落在本租户（含平台级）。
     *
     * <p>{@link #selectAppNames} 刻意不带租户条件，只给调用方已经限定过范围的 id 渲染名字；
     * 存在性判定必须单独走这条带租户的查询，否则「填一个外租户的应用 id」能存得下来，
     * 详情页再把它的名字读回去——跨租户信息泄漏。</p>
     */
    @Select("<script>"
            + "SELECT id FROM nxi_app WHERE deleted = 0 AND tenant_id IN (0, #{tenantId}) AND id IN "
            + "<foreach collection='ids' item='item' open='(' separator=',' close=')'>#{item}</foreach>"
            + "</script>")
    List<Long> selectAppIdsInTenant(@Param("tenantId") Long tenantId, @Param("ids") Collection<Long> ids);

    @Select("<script>"
            + "SELECT id, name FROM nxi_service_account WHERE deleted = 0 AND id IN "
            + "<foreach collection='ids' item='item' open='(' separator=',' close=')'>#{item}</foreach>"
            + "</script>")
    List<GovNameRef> selectServiceAccountNames(@Param("ids") Collection<Long> ids);

    @Select("<script>"
            + "SELECT id, name FROM nxi_agent WHERE deleted = 0 AND id IN "
            + "<foreach collection='ids' item='item' open='(' separator=',' close=')'>#{item}</foreach>"
            + "</script>")
    List<GovNameRef> selectAgentNames(@Param("ids") Collection<Long> ids);

    @Select("<script>"
            + "SELECT id, COALESCE(NULLIF(name, ''), code) AS name FROM nxi_role WHERE deleted = 0 "
            + "AND tenant_id IN (0, #{tenantId}) AND id IN "
            + "<foreach collection='ids' item='item' open='(' separator=',' close=')'>#{item}</foreach>"
            + "</script>")
    List<GovNameRef> selectRoleNames(@Param("tenantId") Long tenantId, @Param("ids") Collection<Long> ids);

    @Select("<script>"
            + "SELECT id, COALESCE(NULLIF(name, ''), code) AS name FROM nxi_permission WHERE deleted = 0 "
            + "AND tenant_id IN (0, #{tenantId}) AND id IN "
            + "<foreach collection='ids' item='item' open='(' separator=',' close=')'>#{item}</foreach>"
            + "</script>")
    List<GovNameRef> selectPermissionNames(@Param("tenantId") Long tenantId, @Param("ids") Collection<Long> ids);

    // ============================== 审批人解析 ==============================

    /** 组织下的用户（含子组织，调用方先用 OrgService#subtreeOrgIds 展开）。 */
    @Select("<script>"
            + "SELECT DISTINCT user_id FROM nxi_user_org WHERE tenant_id = #{tenantId} AND org_id IN "
            + "<foreach collection='orgIds' item='item' open='(' separator=',' close=')'>#{item}</foreach>"
            + " LIMIT 5000"
            + "</script>")
    List<Long> selectUserIdsInOrgs(@Param("tenantId") Long tenantId, @Param("orgIds") Collection<Long> orgIds);

    /**
     * 角色当前生效的用户成员，用于 ROLE 型审批节点；组/组织绑定不展开，避免审批人集合规模失控。
     * 租户条件落在<b>绑定行</b>上而不是角色上：平台内置角色（tenant_id = 0）在每个租户里各有一份成员绑定，
     * 只按角色查、或写成 {@code tenant_id IN (0, ?)}，都会把外租户的成员写进本租户的审批人快照与待办。
     */
    @Select("SELECT DISTINCT subject_id FROM nxi_subject_role "
            + "WHERE deleted = 0 AND status = 'ACTIVE' AND subject_type = 'USER' "
            + "AND tenant_id = #{tenantId} AND role_id = #{roleId} "
            + "AND effective_at <= #{now} AND (expire_at IS NULL OR expire_at > #{now}) LIMIT 500")
    List<Long> selectActiveUserIdsOfRole(@Param("tenantId") Long tenantId, @Param("roleId") Long roleId,
                                         @Param("now") LocalDateTime now);

    /** 名义审批人当前生效的受托人（DELEGATE 节点用），一人多条时取最新一条。 */
    @Select("<script>"
            + "SELECT delegator_id AS delegatorId, delegate_id AS delegateId FROM nxi_delegation "
            + "WHERE deleted = 0 AND status = 'ACTIVE' AND delegator_type = 'USER' AND delegate_type = 'USER' "
            + "AND tenant_id = #{tenantId} AND effective_at &lt;= #{now} AND expire_at &gt; #{now} "
            + "AND delegator_id IN "
            + "<foreach collection='delegatorIds' item='item' open='(' separator=',' close=')'>#{item}</foreach>"
            + " ORDER BY id DESC"
            + "</script>")
    List<GovDelegateRef> selectActiveDelegates(@Param("tenantId") Long tenantId,
                                               @Param("delegatorIds") Collection<Long> delegatorIds,
                                               @Param("now") LocalDateTime now);

    // ============================== 审查快照 ==============================

    /**
     * 待审查的生效角色绑定。三类过滤条件都是可选的，服务层按审查范围分次调用后按 id 去重合并：
     * ROLE 范围传 roleIds，ORG 范围分别传 orgIds / (ORG, 子树组织) / (USER, 组织下用户)。
     */
    @Select("<script>"
            + "SELECT id, tenant_id, subject_type, subject_id, role_id, org_id, expire_at "
            + "FROM nxi_subject_role "
            + "WHERE deleted = 0 AND status = 'ACTIVE' AND tenant_id IN (0, #{tenantId}) "
            + "AND effective_at &lt;= #{now} AND (expire_at IS NULL OR expire_at &gt; #{now}) "
            + "<if test='roleIds != null and roleIds.size() > 0'>"
            + "AND role_id IN <foreach collection='roleIds' item='item' open='(' separator=',' close=')'>#{item}</foreach> "
            + "</if>"
            + "<if test='orgIds != null and orgIds.size() > 0'>"
            + "AND org_id IN <foreach collection='orgIds' item='item' open='(' separator=',' close=')'>#{item}</foreach> "
            + "</if>"
            + "<if test='subjectIds != null and subjectIds.size() > 0'>"
            + "AND subject_type = #{subjectType} AND subject_id IN "
            + "<foreach collection='subjectIds' item='item' open='(' separator=',' close=')'>#{item}</foreach> "
            + "</if>"
            + "ORDER BY id ASC LIMIT #{limit}"
            + "</script>")
    List<GovGrantSnapshot> selectReviewableRoleBindings(@Param("tenantId") Long tenantId,
                                                        @Param("roleIds") Collection<Long> roleIds,
                                                        @Param("orgIds") Collection<Long> orgIds,
                                                        @Param("subjectType") String subjectType,
                                                        @Param("subjectIds") Collection<Long> subjectIds,
                                                        @Param("now") LocalDateTime now,
                                                        @Param("limit") int limit);

    /** 待审查的生效应用授权。 */
    @Select("<script>"
            + "SELECT id, tenant_id, subject_type, subject_id, app_id, app_role, expire_at "
            + "FROM nxi_app_grant "
            + "WHERE deleted = 0 AND tenant_id IN (0, #{tenantId}) "
            + "AND (expire_at IS NULL OR expire_at &gt; #{now}) "
            + "<if test='appIds != null and appIds.size() > 0'>"
            + "AND app_id IN <foreach collection='appIds' item='item' open='(' separator=',' close=')'>#{item}</foreach> "
            + "</if>"
            + "<if test='subjectIds != null and subjectIds.size() > 0'>"
            + "AND subject_type = #{subjectType} AND subject_id IN "
            + "<foreach collection='subjectIds' item='item' open='(' separator=',' close=')'>#{item}</foreach> "
            + "</if>"
            + "ORDER BY id ASC LIMIT #{limit}"
            + "</script>")
    List<GovGrantSnapshot> selectReviewableAppGrants(@Param("tenantId") Long tenantId,
                                                     @Param("appIds") Collection<Long> appIds,
                                                     @Param("subjectType") String subjectType,
                                                     @Param("subjectIds") Collection<Long> subjectIds,
                                                     @Param("now") LocalDateTime now,
                                                     @Param("limit") int limit);

    /**
     * 按主键批量回查角色绑定的当前状态。
     *
     * <p>审查明细是快照，快照之后授权可能已被其他流程回收（例如 {@code SubjectRoleService} 自身的到期清扫）。
     * 明细列表因此要回查一次真实状态，向审查人标明该授权已不存在，而不是执行回收后才报错。</p>
     */
    @Select("<script>"
            + "SELECT id, tenant_id, subject_type, subject_id, role_id, org_id, status, expire_at, grant_ticket_id "
            + "FROM nxi_subject_role WHERE deleted = 0 AND id IN "
            + "<foreach collection='ids' item='item' open='(' separator=',' close=')'>#{item}</foreach>"
            + "</script>")
    List<GovGrantSnapshot> selectRoleBindingsByIds(@Param("ids") Collection<Long> ids);

    /** 按主键批量回查应用授权。nxi_app_grant 是物理删除，查不到即表示已被回收。 */
    @Select("<script>"
            + "SELECT id, tenant_id, subject_type, subject_id, app_id, app_role, expire_at "
            + "FROM nxi_app_grant WHERE deleted = 0 AND id IN "
            + "<foreach collection='ids' item='item' open='(' separator=',' close=')'>#{item}</foreach>"
            + "</script>")
    List<GovGrantSnapshot> selectAppGrantsByIds(@Param("ids") Collection<Long> ids);

    /**
     * 应用负责人：持有该应用「应用级角色」（{@code nxi_role.scope_type = 'APP'}）的生效用户成员。
     *
     * <p>{@code nxi_app} 表没有 owner 列，因此用应用级角色的成员来表达"谁对这个应用的授权负责"，
     * 这也是控制台里唯一能维护的、与应用绑定的人。解析不到时由服务层回落到固定审查人。</p>
     */
    @Select("SELECT DISTINCT sr.subject_id FROM nxi_subject_role sr "
            + "JOIN nxi_role r ON r.id = sr.role_id AND r.deleted = 0 "
            + "WHERE sr.deleted = 0 AND sr.status = 'ACTIVE' AND sr.subject_type = 'USER' "
            + "AND r.scope_type = 'APP' AND r.app_id = #{appId} "
            + "AND sr.effective_at <= #{now} AND (sr.expire_at IS NULL OR sr.expire_at > #{now}) LIMIT 50")
    List<Long> selectAppOwnerUserIds(@Param("appId") Long appId, @Param("now") LocalDateTime now);

    // ============================== 周期审查 ==============================

    /**
     * 到达审查周期、且没有在途活动的角色，供 {@code RoleReviewScheduler} 自动建活动。
     *
     * <p>用 {@code NOT EXISTS} 而不是额外的"上次审查时间"列做幂等：{@code nxi_role} 没有这样的列，
     * 而 {@code nxi_access_review} 本身按 (tenant_id, code, deleted) 唯一，重复建活动会撞唯一键。
     * 平台级角色（tenant_id = 0）刻意排除：它们是全局定义，审查其绑定没有租户上下文可落。</p>
     *
     * <p>括号里两个条件是<b>或</b>的关系，缺一不可：{@code created_at} 落在一个周期内表示「这一轮已经
     * 发起过」；{@code status} 仍是 DRAFT/IN_PROGRESS 表示「上一轮还没收尾」。只看前者时，一场拖过
     * 整个周期的在途活动会让同一个角色再开一场，审查人收到两份重叠的待办；只看后者时，活动收尾之后
     * 立刻又能建下一场，审查间隔形同不存在。</p>
     */
    @Select("SELECT r.id, r.tenant_id, r.code, r.name, r.risk_level, r.review_interval_days "
            + "FROM nxi_role r "
            + "WHERE r.deleted = 0 AND r.status = 'ACTIVE' AND r.tenant_id > 0 AND r.review_interval_days > 0 "
            + "AND NOT EXISTS ("
            + "  SELECT 1 FROM nxi_access_review v WHERE v.deleted = 0 AND v.tenant_id = r.tenant_id "
            + "  AND v.scope_type = 'ROLE' AND FIND_IN_SET(r.id, REPLACE(v.scope_ids, ' ', '')) > 0 "
            + "  AND (v.status IN ('DRAFT', 'IN_PROGRESS') "
            + "    OR v.created_at >= DATE_SUB(#{now}, INTERVAL r.review_interval_days DAY))"
            + ") "
            + "ORDER BY r.tenant_id ASC, r.id ASC LIMIT #{limit}")
    List<GovRoleReviewCandidate> selectRolesDueForReview(@Param("now") LocalDateTime now,
                                                         @Param("limit") int limit);
}

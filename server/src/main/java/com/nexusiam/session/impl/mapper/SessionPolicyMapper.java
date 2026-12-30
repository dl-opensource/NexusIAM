package com.nexusiam.session.impl.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.session.impl.entity.SessionPolicyEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;

@Mapper
public interface SessionPolicyMapper extends BaseMapper<SessionPolicyEntity> {

    /**
     * 该租户 TENANT 作用域里被显式标为默认的那一条，<b>不过滤 status</b>。
     *
     * <p>默认策略被停用必须可见，因此让调用方拿到它、记录一条 WARN、再向下解析。
     * 若在 SQL 中过滤掉停用行，解析会静默落到平台默认或配置文件默认值，
     * 而管理员在界面上仍看到自己那条策略标着「默认」。</p>
     *
     * <p>{@code ORDER BY id ASC LIMIT 1} 是兜底而非解析规则：{@code uk_session_default}
     * 已保证同租户至多一条 {@code is_default = 1}。保留该排序是因为运维可能只手工加了列、
     * 未建该唯一索引，此时生效策略也不应取决于无序扫描的结果。</p>
     */
    @Select("SELECT * FROM nxi_session_policy WHERE deleted = 0 AND tenant_id = #{tenantId} "
            + "AND scope_type = 'TENANT' AND is_default = 1 ORDER BY id ASC LIMIT 1")
    SessionPolicyEntity selectDefault(@Param("tenantId") long tenantId);

    /**
     * 该租户已经有几条默认策略（不看 status、不看作用域）。
     *
     * <p>新建时的「一条默认都没有才自动置默认」判定必须用它，不能用 {@link #selectDefault}：
     * 后者会漏掉「默认那条已停用」，于是新策略也被置成默认，与停用的那条冲突
     * {@code uk_session_default}，新建以 1062 错误结束。</p>
     */
    @Select("SELECT COUNT(*) FROM nxi_session_policy WHERE deleted = 0 AND tenant_id = #{tenantId} AND is_default = 1")
    int countDefault(@Param("tenantId") long tenantId);

    /**
     * 按 (租户, 作用域, 作用域对象) 找一条启用的策略；{@code excludeId} 非空时排除它自己。
     *
     * <p>一个方法同时服务两件事：运行时的 APP/ROLE 档命中，以及保存期的排他性校验。
     * 两者必须是同一条查询——校验放行而运行时命中不了（或反过来）都是缺陷。</p>
     */
    @Select("<script>"
            + "SELECT * FROM nxi_session_policy WHERE deleted = 0 AND status = 'ACTIVE' "
            + "AND tenant_id = #{tenantId} AND scope_type = #{scopeType} AND scope_id = #{scopeId} "
            + "<if test='excludeId != null'>AND id != #{excludeId} </if>"
            + "ORDER BY id ASC LIMIT 1"
            + "</script>")
    SessionPolicyEntity findActiveScoped(@Param("tenantId") long tenantId, @Param("scopeType") String scopeType,
                                        @Param("scopeId") long scopeId, @Param("excludeId") Long excludeId);

    /** 先清掉本租户已有的默认位。与 {@link #markDefault} 必须在同一个事务里，见服务层。 */
    @Update("UPDATE nxi_session_policy SET is_default = 0 "
            + "WHERE deleted = 0 AND tenant_id = #{tenantId} AND is_default = 1")
    int clearDefault(@Param("tenantId") long tenantId);

    /**
     * 再置上目标行的默认位。条件里带着 {@code tenant_id}：切换默认绝不能跨租户，
     * 服务层传的是<b>策略行自己的</b>租户，不是调用方的上下文租户。
     */
    @Update("UPDATE nxi_session_policy SET is_default = 1 "
            + "WHERE deleted = 0 AND tenant_id = #{tenantId} AND id = #{id}")
    int markDefault(@Param("tenantId") long tenantId, @Param("id") long id);

    /**
     * 本租户可见的全部策略，<b>含平台级</b>，与 {@code page} 同一口径。
     *
     * <p>范围写进 SQL 而不是留在 LambdaQueryWrapper 里，是为了让它可被断言：wrapper 的条件要渲染成
     * {@code getSqlSegment()} 才看得见，而那需要 MyBatis-Plus 的 lambda 缓存（TableInfo），
     * 纯单元测试里没有。</p>
     */
    @Select("SELECT * FROM nxi_session_policy WHERE deleted = 0 AND tenant_id IN (0, #{tenantId}) ORDER BY id DESC")
    List<SessionPolicyEntity> selectVisible(@Param("tenantId") long tenantId);
}

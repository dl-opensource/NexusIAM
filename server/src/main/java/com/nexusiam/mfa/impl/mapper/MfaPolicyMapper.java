package com.nexusiam.mfa.impl.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.mfa.impl.entity.MfaPolicyEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;

@Mapper
public interface MfaPolicyMapper extends BaseMapper<MfaPolicyEntity> {

    /**
     * 取该租户被显式标记为默认的那一条，<b>不过滤 status</b>：默认策略被停用必须可见，
     * 调用方据此记录 WARN 再向下解析。若在 SQL 中过滤掉停用行，解析会静默落到平台级或内置兜底，
     * 而管理员在界面上仍看到自己那条策略标着「默认」。
     *
     * <p>{@code ORDER BY id ASC LIMIT 1} 是兜底而非解析规则：{@code uk_mfa_default} 已保证同租户
     * 至多一条 {@code is_default = 1}。保留该排序是因为运维可能只手工加了列、未建该唯一索引，
     * 此时生效策略也不应取决于无序扫描的结果。</p>
     *
     * <p>刻意不用 LambdaQueryWrapper：那样查询条件藏在 Java 里，
     * 单元测试只能拿到一个 mock 的 {@code selectOne(any())}，无法证明取值不再依赖插入顺序。</p>
     */
    @Select("""
            SELECT * FROM nxi_mfa_policy
            WHERE deleted = 0 AND tenant_id = #{tenantId} AND is_default = 1
            ORDER BY id ASC LIMIT 1
            """)
    MfaPolicyEntity selectDefault(@Param("tenantId") long tenantId);

    /**
     * 该租户已经有几条默认策略（不看 status）。
     *
     * <p>新建策略时的「一条默认都没有才自动置默认」判定必须用它，不能用 {@link #selectDefault}：
     * 后者会漏掉「默认那条已停用」的情形，于是新策略也被置成默认，
     * 与那条停用的默认冲突 {@code uk_mfa_default}，新建以 1062 错误结束。</p>
     */
    @Select("SELECT COUNT(*) FROM nxi_mfa_policy WHERE deleted = 0 AND tenant_id = #{tenantId} AND is_default = 1")
    int countDefault(@Param("tenantId") long tenantId);

    /**
     * 本租户可见的全部策略，<b>含平台级</b>，与 {@code page} 同一口径。
     *
     * <p>它支撑 {@code GET /api/v1/mfa-policies/all}，即「给应用绑定 MFA 策略」的下拉。
     * 范围必须包含平台级，否则种子下发的三条平台策略在该下拉中不可选，
     * 管理员无法为应用绑定平台默认策略。</p>
     *
     * <p>范围写进 SQL 而不是留在 wrapper 里，是为了让它可被断言：wrapper 的条件要渲染成
     * {@code getSqlSegment()} 才可见，而那需要 MyBatis-Plus 的 lambda 缓存（TableInfo），
     * 纯单元测试中不具备。</p>
     */
    @Select("SELECT * FROM nxi_mfa_policy WHERE deleted = 0 AND tenant_id IN (0, #{tenantId}) ORDER BY id DESC")
    List<MfaPolicyEntity> selectVisible(@Param("tenantId") long tenantId);

    /** 先清掉本租户已有的默认位。与 {@link #markDefault} 必须在同一个事务里，见服务层。 */
    @Update("UPDATE nxi_mfa_policy SET is_default = 0 "
            + "WHERE deleted = 0 AND tenant_id = #{tenantId} AND is_default = 1")
    int clearDefault(@Param("tenantId") long tenantId);

    /**
     * 再置上目标行的默认位。条件里带着 {@code tenant_id}：切换默认绝不能跨租户，
     * 服务层传的是<b>策略行自己的</b>租户，不是调用方的上下文租户。
     */
    @Update("UPDATE nxi_mfa_policy SET is_default = 1 "
            + "WHERE deleted = 0 AND tenant_id = #{tenantId} AND id = #{id}")
    int markDefault(@Param("tenantId") long tenantId, @Param("id") long id);
}

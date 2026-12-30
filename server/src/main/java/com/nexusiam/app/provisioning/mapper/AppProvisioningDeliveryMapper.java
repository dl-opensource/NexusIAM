package com.nexusiam.app.provisioning.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.app.provisioning.entity.AppProvisioningDeliveryEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface AppProvisioningDeliveryMapper extends BaseMapper<AppProvisioningDeliveryEntity> {

    /**
     * 待投递队列：首次入队（PENDING）与到期重试（FAILED）走同一条查询。
     *
     * <p>刻意不按应用或租户过滤：这是全局工作队列，租户隔离由出站前的断言保证
     * （{@code AppProvisioningWorker#attempt} 会拿投递行上的 {@code tenant_id}
     * 去核应用归属），而不是靠队列查询。</p>
     *
     * <p>{@code locked_until} 交给认领那一步的条件更新去判，这里不加条件 ——
     * 加了会让"刚被别的节点领走"的记录在本轮里连一次尝试都没有，
     * 而少扫一次不影响正确性，只是下一轮再见。</p>
     */
    @Select("""
            SELECT * FROM nxi_app_provisioning_delivery
            WHERE status IN ('PENDING', 'FAILED')
              AND next_retry_at IS NOT NULL AND next_retry_at <= #{now}
            ORDER BY next_retry_at ASC, id ASC
            LIMIT #{limit}
            """)
    List<AppProvisioningDeliveryEntity> selectRetryable(@Param("now") LocalDateTime now,
                                                        @Param("limit") int limit);

    /**
     * 尚未收敛（PENDING/FAILED）的条数，给应用详情与「全量同步」前的提示用。
     *
     * <p>刻意按 {@code tenant_id} 与 {@code app_id} 双条件收窄：调用方拿到的可能是一个
     * 刚被切换租户的管理员手里的应用 id，只用 app_id 会让计数跨租户。</p>
     */
    @Select("""
            SELECT COUNT(*) FROM nxi_app_provisioning_delivery
            WHERE tenant_id = #{tenantId} AND app_id = #{appId} AND status IN ('PENDING', 'FAILED')
            """)
    int countOutstanding(@Param("tenantId") Long tenantId, @Param("appId") Long appId);

    /**
     * 同一（租户 × 应用 × 用户）链上是否存在比 {@code id} 更新的投递行。
     *
     * <p>id 自增就是时间序：入队只会 {@code INSERT}，没有任何改写 id 的路径。出站前用它回答
     * 「本条是否已被后续事件取代」：陈旧意图会按快照重新建号、或把刚恢复的账号再停用，
     * 重试次数与退避无法阻止。</p>
     *
     * <p>三个条件都带 {@code tenant_id}：本查询是读取其他租户历史的入口，
     * 即使 {@code app_id + user_id} 在理论上已经唯一也不允许省略。</p>
     */
    @Select("""
            SELECT COUNT(*) FROM nxi_app_provisioning_delivery
            WHERE tenant_id = #{tenantId} AND app_id = #{appId} AND user_id = #{userId}
              AND id > #{id}
            """)
    int countNewer(@Param("tenantId") Long tenantId, @Param("appId") Long appId,
                   @Param("userId") Long userId, @Param("id") Long id);

    /**
     * 这条（租户 × 应用 × 用户）投递链上最近一次拿到的下游 id。
     *
     * <p>出站前用它把「新建」收敛成「更新」：上一条投递成功时留下的 {@code remote_id}
     * 是下游那一行账号，直接 {@code PUT} 不会因为本地刚改过 {@code userName} 而
     * 按新名字查不到、再 {@code POST} 出一个重复账号。</p>
     *
     * <p>条件里带 {@code tenant_id}：只靠 {@code app_id + user_id} 在理论上已经唯一，
     * 但这两个主键来自不同租户时拼出来的组合必须查不到任何东西，而不是查到别人的历史。</p>
     */
    @Select("""
            SELECT remote_id FROM nxi_app_provisioning_delivery
            WHERE tenant_id = #{tenantId} AND app_id = #{appId} AND user_id = #{userId}
              AND remote_id IS NOT NULL AND remote_id <> ''
            ORDER BY id DESC LIMIT 1
            """)
    String selectKnownRemoteId(@Param("tenantId") Long tenantId,
                               @Param("appId") Long appId,
                               @Param("userId") Long userId);

    /**
     * 这条投递链上最近一次发出去的 SCIM 载荷。
     *
     * <p>只服务于「用户已被删除，但配置要求停用而不是删除」这一种情形：账号行已经读不到了，
     * 只能复用它上一次的载荷再把 {@code active} 压成 false —— 否则 {@code PUT} 会用一份
     * 缺少姓名/邮箱的空载荷把下游资料抹掉。</p>
     */
    @Select("""
            SELECT request_body FROM nxi_app_provisioning_delivery
            WHERE tenant_id = #{tenantId} AND app_id = #{appId} AND user_id = #{userId}
              AND request_body IS NOT NULL
            ORDER BY id DESC LIMIT 1
            """)
    String selectLatestRequestBody(@Param("tenantId") Long tenantId,
                                   @Param("appId") Long appId,
                                   @Param("userId") Long userId);
}

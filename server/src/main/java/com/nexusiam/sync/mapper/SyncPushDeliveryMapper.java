package com.nexusiam.sync.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.sync.entity.SyncPushDeliveryEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface SyncPushDeliveryMapper extends BaseMapper<SyncPushDeliveryEntity> {

    /**
     * 待推送队列：首次入队（PENDING）与到期重试（FAILED）走同一条查询。
     *
     * <p>刻意不按身份源或租户过滤：这是全局工作队列，租户隔离由出站前按投递行上的
     * {@code tenant_id} 复核身份源归属保证（{@code SyncPushRetryService#attempt}），
     * 而不是靠队列查询。</p>
     *
     * <p>{@code locked_until} 交给认领那一步的条件更新去判，这里不加条件 ——
     * 加了会让「刚被别的节点领走」的记录在本轮里连一次尝试都没有，
     * 而少扫一次不影响正确性，只是下一轮再见。</p>
     */
    @Select("""
            SELECT * FROM nxi_sync_push_delivery
            WHERE status IN ('PENDING', 'FAILED')
              AND next_retry_at IS NOT NULL AND next_retry_at <= #{now}
            ORDER BY next_retry_at ASC, id ASC
            LIMIT #{limit}
            """)
    List<SyncPushDeliveryEntity> selectRetryable(@Param("now") LocalDateTime now,
                                                 @Param("limit") int limit);
}
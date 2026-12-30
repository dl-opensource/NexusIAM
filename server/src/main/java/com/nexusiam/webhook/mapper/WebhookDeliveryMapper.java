package com.nexusiam.webhook.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.webhook.entity.WebhookDeliveryEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface WebhookDeliveryMapper extends BaseMapper<WebhookDeliveryEntity> {

    /**
     * 到期且未被租约占用的待重试记录。
     *
     * <p>租约条件必须写进扫描 SQL，不能只依赖认领时的条件更新：否则一批 {@code LIMIT} 取回的
     * 可能全是其它节点正在发送的行，认领全部未命中，本轮无记录推进，队列表现为运行中而实际停滞。</p>
     */
    @Select("""
            SELECT * FROM nxi_webhook_delivery
            WHERE status = 'FAILED' AND next_retry_at IS NOT NULL AND next_retry_at <= #{now}
              AND (locked_until IS NULL OR locked_until < #{now})
            ORDER BY next_retry_at ASC LIMIT #{limit}
            """)
    List<WebhookDeliveryEntity> selectRetryable(@Param("now") LocalDateTime now, @Param("limit") int limit);

    @Select("SELECT COALESCE(MAX(delivery_no), 0) FROM nxi_webhook_delivery WHERE event_id = #{eventId} AND webhook_id = #{webhookId}")
    int maxDeliveryNo(@Param("webhookId") Long webhookId, @Param("eventId") String eventId);
}

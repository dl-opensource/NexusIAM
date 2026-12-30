package com.nexusiam.nhi.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.nhi.entity.NhiApiKeyEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface NhiApiKeyMapper extends BaseMapper<NhiApiKeyEntity> {

    /** 结构化 Key（{@code keyId.secret}）走公开标识精确定位，命中 uk_api_key_id。 */
    @Select("SELECT * FROM nxi_api_key WHERE deleted = 0 AND key_id = #{keyId} LIMIT 1")
    NhiApiKeyEntity selectByKeyId(@Param("keyId") String keyId);

    /** 非结构化 / 遗留静态 Key 只能按摘要反查，命中 idx_api_key_hash。 */
    @Select("SELECT * FROM nxi_api_key WHERE deleted = 0 AND secret_hash = #{secretHash} LIMIT 1")
    NhiApiKeyEntity selectBySecretHash(@Param("secretHash") String secretHash);

    /** 轮换宽限期内旧摘要仍可用，因此需要单独反查。 */
    @Select("SELECT * FROM nxi_api_key WHERE deleted = 0 AND previous_secret_hash = #{secretHash} "
            + "AND rotation_grace_until IS NOT NULL AND rotation_grace_until > #{now} LIMIT 1")
    NhiApiKeyEntity selectByPreviousSecretHash(@Param("secretHash") String secretHash,
                                               @Param("now") LocalDateTime now);

    /**
     * 认证命中后刷新用量。节流由服务层负责（同一 Key 每分钟最多刷一次），
     * 这里只保证 use_count 单调递增且不会把请求线程压在写库上。
     */
    @Update("UPDATE nxi_api_key SET last_used_at = #{now}, last_used_ip = #{ip}, "
            + "use_count = use_count + #{delta}, updated_at = #{now} WHERE id = #{id} AND deleted = 0")
    int touchUsage(@Param("id") Long id, @Param("now") LocalDateTime now,
                   @Param("ip") String ip, @Param("delta") long delta);

    /**
     * 只补次数，不动 last_used_at / last_used_ip。清理节流状态时把攒下的增量落库走这条：
     * 那把 Key 已经很久没被调用过，把「最后使用」刷成当前时间、把 IP 抹成 null 都是假数据。
     */
    @Update("UPDATE nxi_api_key SET use_count = use_count + #{delta}, updated_at = #{now} "
            + "WHERE id = #{id} AND deleted = 0")
    int addUsageCount(@Param("id") Long id, @Param("now") LocalDateTime now, @Param("delta") long delta);

    /** 已过期但仍标记 ACTIVE 的 Key，供定时任务收敛状态。 */
    @Select("SELECT * FROM nxi_api_key WHERE deleted = 0 AND status = 'ACTIVE' "
            + "AND expires_at IS NOT NULL AND expires_at <= #{now} LIMIT #{limit}")
    List<NhiApiKeyEntity> selectExpiredActive(@Param("now") LocalDateTime now, @Param("limit") int limit);
}

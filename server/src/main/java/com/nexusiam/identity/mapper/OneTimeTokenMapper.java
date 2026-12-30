package com.nexusiam.identity.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.identity.entity.OneTimeTokenEntity;
import org.apache.ibatis.annotations.Delete;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Update;

@Mapper
public interface OneTimeTokenMapper extends BaseMapper<OneTimeTokenEntity> {

    /**
     * 原子核销：条件更新防止并发重复使用。
     * 注意赋值顺序——MySQL 按序求值，consumed_at 必须基于自增前的 used_count 判断。
     */
    @Update("UPDATE nxi_one_time_token SET "
            + "consumed_at = CASE WHEN used_count + 1 >= max_uses THEN NOW() ELSE consumed_at END, "
            + "used_count = used_count + 1 "
            + "WHERE token_hash = #{tokenHash} AND used_count < max_uses AND expire_at > NOW()")
    int consumeAtomically(@Param("tokenHash") String tokenHash);

    @Delete("DELETE FROM nxi_one_time_token WHERE expire_at < DATE_SUB(NOW(), INTERVAL 7 DAY)")
    int purgeExpired();
}

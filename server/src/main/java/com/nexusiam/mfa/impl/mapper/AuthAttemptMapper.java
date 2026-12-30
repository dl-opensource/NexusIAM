package com.nexusiam.mfa.impl.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.mfa.impl.entity.AuthAttemptEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

@Mapper
public interface AuthAttemptMapper extends BaseMapper<AuthAttemptEntity> {

    @Select("""
            SELECT DISTINCT ip FROM nxi_auth_attempt
            WHERE user_id = #{userId} AND result = 'SUCCESS' AND ip IS NOT NULL
              AND created_at >= #{since} LIMIT 500
            """)
    List<String> selectKnownIps(@Param("userId") Long userId, @Param("since") LocalDateTime since);

    @Select("""
            SELECT DISTINCT geo_country FROM nxi_auth_attempt
            WHERE user_id = #{userId} AND result = 'SUCCESS' AND geo_country IS NOT NULL
              AND created_at >= #{since} LIMIT 200
            """)
    List<String> selectKnownCountries(@Param("userId") Long userId, @Param("since") LocalDateTime since);

    @Select("""
            SELECT geo_country AS country, geo_region AS region, geo_city AS city, ip, created_at AS ts
            FROM nxi_auth_attempt
            WHERE user_id = #{userId} AND result = 'SUCCESS'
            ORDER BY created_at DESC LIMIT 1
            """)
    Map<String, Object> selectLastSuccess(@Param("userId") Long userId);

    @Select("""
            SELECT HOUR(created_at) AS h, COUNT(*) AS c FROM nxi_auth_attempt
            WHERE user_id = #{userId} AND result = 'SUCCESS' AND created_at >= #{since}
            GROUP BY HOUR(created_at) ORDER BY h
            """)
    List<Map<String, Object>> selectHourHistogram(@Param("userId") Long userId, @Param("since") LocalDateTime since);

    @Select("""
            SELECT COUNT(*) FROM nxi_auth_attempt
            WHERE user_id = #{userId} AND result = 'FAILURE' AND created_at >= #{since}
            """)
    int countUserFailures(@Param("userId") Long userId, @Param("since") LocalDateTime since);

    @Select("""
            SELECT COUNT(*) FROM nxi_auth_attempt
            WHERE ip = #{ip} AND result = 'FAILURE' AND created_at >= #{since}
            """)
    int countIpFailures(@Param("ip") String ip, @Param("since") LocalDateTime since);

    @Select("""
            SELECT created_at FROM nxi_auth_attempt
            WHERE user_id = #{userId} AND result = 'SUCCESS'
            ORDER BY created_at DESC LIMIT 1
            """)
    LocalDateTime selectLastSuccessTime(@Param("userId") Long userId);
}

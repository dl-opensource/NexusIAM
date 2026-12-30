package com.nexusiam.nhi.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.nhi.entity.NhiServiceAccountEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface NhiServiceAccountMapper extends BaseMapper<NhiServiceAccountEntity> {

    /**
     * 认证路径按 client_id 查找，此时还不知道租户，因此必须跨租户检索。
     * uk_sa_client 只保证 (tenant_id, client_id) 唯一，不同租户可以登记同名 client_id，
     * 所以返回列表由调用方逐个比对密钥，避免"猜中租户"式的越权认证。
     */
    @Select("SELECT * FROM nxi_service_account WHERE deleted = 0 AND client_id = #{clientId} ORDER BY id")
    List<NhiServiceAccountEntity> selectByClientIdAnyTenant(@Param("clientId") String clientId);

    /** mTLS 场景：按 CA 指纹定位启用了双向认证的服务账号。 */
    @Select("SELECT * FROM nxi_service_account WHERE deleted = 0 AND mtls_enabled = 1 "
            + "AND mtls_ca_fingerprint = #{fingerprint} ORDER BY id")
    List<NhiServiceAccountEntity> selectByMtlsFingerprint(@Param("fingerprint") String fingerprint);

    /** 已过期但仍标记 ACTIVE 的账号，供定时任务收敛状态。 */
    @Select("SELECT * FROM nxi_service_account WHERE deleted = 0 AND status = 'ACTIVE' "
            + "AND expires_at IS NOT NULL AND expires_at <= #{now} LIMIT #{limit}")
    List<NhiServiceAccountEntity> selectExpiredActive(@Param("now") LocalDateTime now, @Param("limit") int limit);
}

package com.nexusiam.asset.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.asset.entity.FileAssetEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

@Mapper
public interface FileAssetMapper extends BaseMapper<FileAssetEntity> {

    /**
     * 某租户已登记资产的字节数合计，用于存储量配额（{@code TenantQuotaService}）。
     *
     * <p>使用显式 {@code SUM} 而非在 Java 中累加：长期运行的租户可能有上万条资产，
     * 为一次配额判定将整张表载入内存不可接受。该查询走
     * {@code idx_asset_key}（{@code tenant_id} 为三列中的第一列，前缀可用）。</p>
     *
     * <p>{@code deleted = 0} 必须手写：MyBatis-Plus 的逻辑删除仅作用于其自身生成的语句，
     * 注解 SQL 原样下发给数据库。{@code COALESCE} 使无资产时返回 0 而不是 null，
     * 调用方无需逐次判空。</p>
     */
    @Select("SELECT COALESCE(SUM(size_bytes), 0) FROM nxi_file_asset "
            + "WHERE tenant_id = #{tenantId} AND deleted = 0")
    long sumSizeBytesByTenant(@Param("tenantId") Long tenantId);
}

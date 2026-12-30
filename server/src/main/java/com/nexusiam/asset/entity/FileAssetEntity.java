package com.nexusiam.asset.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("nxi_file_asset")
public class FileAssetEntity {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private String assetKey;
    private String originalName;
    private String storageType;
    private String bucket;
    private String objectKey;
    private String url;
    private String contentType;
    private Long sizeBytes;
    private Integer width;
    private Integer height;
    private String checksum;
    private String purpose;
    private String variants;
    private Integer publicRead;
    private String uploadedBy;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
    @TableLogic
    private Integer deleted;
}

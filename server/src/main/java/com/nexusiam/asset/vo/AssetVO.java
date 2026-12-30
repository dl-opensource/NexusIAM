package com.nexusiam.asset.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

@Data
@Schema(description = "文件资产")
public class AssetVO {

    private Long id;
    private Long tenantId;
    private String assetKey;
    private String originalName;
    private String storageType;
    @Schema(description = "存储实现返回的直读地址。对象存储下这是带 7 天有效期的预签名地址，不可持久化；"
            + "需要长期保存（如用户头像、OIDC picture 声明）请用 rawUrl")
    private String url;
    @Schema(description = "永久代理路径 /api/v1/assets/raw/{objectKey}，与存储实现无关且不会过期。"
            + "切换存储类型后历史文件仍由 AssetService.raw 按各自的 storageType 读取")
    private String rawUrl;
    private String contentType;
    private Long sizeBytes;
    private Integer width;
    private Integer height;
    private String checksum;
    private String purpose;
    @Schema(description = "自动裁剪的多尺寸变体：[{name,width,height,url}]")
    private List<Map<String, Object>> variants;
    private Integer publicRead;
    private String uploadedBy;
    private LocalDateTime createdAt;
}

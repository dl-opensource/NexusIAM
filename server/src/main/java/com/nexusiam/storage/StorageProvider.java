package com.nexusiam.storage;

import lombok.Builder;
import lombok.Data;

import java.io.InputStream;

/**
 * 对象存储抽象。默认本地磁盘，可切换 MinIO / 阿里云 OSS / 腾讯云 COS（均走 S3 兼容协议）。
 */
public interface StorageProvider {

    String type();

    StoredObject store(StoreRequest request);

    InputStream open(String objectKey);

    boolean delete(String objectKey);

    String presignedUrl(String objectKey, int expireSeconds);

    boolean available();

    @Data
    @Builder
    class StoreRequest {
        private Long tenantId;
        private String directory;
        private String originalFilename;
        private String contentType;
        private byte[] content;
        private InputStream stream;
        private long size;
        private boolean publicRead;
    }

    @Data
    @Builder
    class StoredObject {
        private String storageType;
        private String bucket;
        private String objectKey;
        private String url;
        private String contentType;
        private long size;
        private String checksum;
    }
}

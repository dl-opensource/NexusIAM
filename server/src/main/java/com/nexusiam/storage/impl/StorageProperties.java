package com.nexusiam.storage.impl;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Data
@Component
@ConfigurationProperties(prefix = "nexusiam.storage")
public class StorageProperties {

    private String type = "local";
    private String localDir = "data/storage";
    private String localBaseUrl = "/api/v1/assets/raw";
    private S3 s3 = new S3();

    @Data
    public static class S3 {
        private String endpoint;
        private String region = "us-east-1";
        private String bucket = "nexusiam";
        private String accessKey;
        private String secretKey;
        private boolean pathStyleAccess = true;
    }
}

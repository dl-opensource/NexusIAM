package com.nexusiam.storage.impl;

import com.nexusiam.brand.impl.system.SystemConfigService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.storage.StorageProvider;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.S3ClientBuilder;
import software.amazon.awssdk.services.s3.S3Configuration;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.presigner.S3Presigner;
import software.amazon.awssdk.services.s3.presigner.model.GetObjectPresignRequest;
import software.amazon.awssdk.services.s3.presigner.model.PresignedGetObjectRequest;

import java.io.InputStream;
import java.net.URI;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/**
 * S3 兼容对象存储（MinIO / 阿里云 OSS / 腾讯云 COS / AWS S3）。
 * 配置优先取 nxi_system_config（tenant 0）的 storage.s3.endpoint / region / bucket / access-key /
 * secret-key / path-style-access，未配置时逐项回退 application.yml，修改即生效无需重启。
 * path-style-access 各提供商取值不同：MinIO 为 true，阿里云 OSS / 腾讯云 COS / AWS S3 为 false。
 */
@Slf4j
@RequiredArgsConstructor
public class S3StorageProvider implements StorageProvider {

    private static final long RETIRE_DELAY_SECONDS = 60L;

    private final StorageProperties properties;
    private final SystemConfigService systemConfigService;

    private volatile Clients clients;

    /**
     * 客户端、预签名器与该份配置快照绑定为一个不可变 holder，整体原子替换。
     *
     * <p>分成几个 volatile 字段各自赋值时，一次配置变更会使在途请求混用新旧两代：
     * 上传使用新客户端、预览地址由旧签名器签发，或 bucket 取自变更后的配置而对象写入变更前的桶。
     * 每个请求只使用自身取得的 holder，桶名也从该 holder 读取。</p>
     */
    private record Clients(S3Client client, S3Presigner presigner, String key, StorageProperties.S3 config) {
    }

    @Override
    public String type() {
        return "S3";
    }

    /** 当前生效的 S3 配置：逐项按数据库配置优先、回退 application.yml。 */
    public StorageProperties.S3 effective() {
        StorageProperties.S3 s3 = properties.getS3();
        StorageProperties.S3 eff = new StorageProperties.S3();
        eff.setEndpoint(cfg("storage.s3.endpoint", s3.getEndpoint()));
        eff.setRegion(cfg("storage.s3.region", s3.getRegion()));
        eff.setBucket(cfg("storage.s3.bucket", s3.getBucket()));
        eff.setAccessKey(cfg("storage.s3.access-key", s3.getAccessKey()));
        eff.setSecretKey(cfg("storage.s3.secret-key", s3.getSecretKey()));
        // MinIO 需要 path-style，阿里云 OSS / 腾讯云 COS / AWS S3 需要 virtual-hosted，必须可运行时切换
        eff.setPathStyleAccess(systemConfigService.getBoolean(0L, "storage.s3.path-style-access",
                s3.isPathStyleAccess()));
        return eff;
    }

    private String cfg(String key, String fallback) {
        try {
            String value = systemConfigService.getString(0L, key, null);
            return value == null || value.isBlank() ? fallback : value;
        } catch (Exception e) {
            return fallback;
        }
    }

    /**
     * 客户端缓存键：六项配置任一变化都要重建 S3Client/S3Presigner。
     *
     * <p>SecretKey 取 SHA-256 摘要而非明文，避免密钥留在用于比较的字符串中；
     * pathStyleAccess 必须计入，否则 MinIO 与 OSS/COS 之间切换路径风格不生效。</p>
     */
    private static String cacheKey(StorageProperties.S3 s3) {
        String secret = s3.getSecretKey() == null ? "" : CodecUtils.sha256Hex(s3.getSecretKey());
        return String.join("|", s3.getEndpoint(), s3.getRegion(), s3.getBucket(),
                s3.getAccessKey(), secret, String.valueOf(s3.isPathStyleAccess()));
    }

    /** 用给定参数构建 S3Client，不读写缓存。测试连接通过其创建一次性客户端。 */
    public S3Client newClient(StorageProperties.S3 s3) {
        requireCredentials(s3);
        S3ClientBuilder builder = S3Client.builder()
                .region(regionOf(s3))
                .credentialsProvider(StaticCredentialsProvider.create(
                        AwsBasicCredentials.create(s3.getAccessKey(), s3.getSecretKey())))
                .forcePathStyle(s3.isPathStyleAccess());
        if (s3.getEndpoint() != null && !s3.getEndpoint().isBlank()) {
            builder.endpointOverride(URI.create(s3.getEndpoint()));
        }
        return builder.build();
    }

    S3Presigner newPresigner(StorageProperties.S3 s3) {
        S3Presigner.Builder builder = S3Presigner.builder()
                .region(regionOf(s3))
                .credentialsProvider(StaticCredentialsProvider.create(
                        AwsBasicCredentials.create(s3.getAccessKey(), s3.getSecretKey())))
                .serviceConfiguration(S3Configuration.builder()
                        .pathStyleAccessEnabled(s3.isPathStyleAccess())
                        .build());
        if (s3.getEndpoint() != null && !s3.getEndpoint().isBlank()) {
            builder.endpointOverride(URI.create(s3.getEndpoint()));
        }
        return builder.build();
    }

    private static Region regionOf(StorageProperties.S3 s3) {
        return Region.of(s3.getRegion() == null || s3.getRegion().isBlank() ? "us-east-1" : s3.getRegion());
    }

    private static void requireCredentials(StorageProperties.S3 s3) {
        if (s3.getAccessKey() == null || s3.getAccessKey().isBlank()) {
            throw new BizException(ErrorCode.CONFIG_NOT_FOUND, "S3 存储未配置 access-key");
        }
        if (s3.getSecretKey() == null || s3.getSecretKey().isBlank()) {
            throw new BizException(ErrorCode.CONFIG_NOT_FOUND, "S3 存储未配置 secret-key");
        }
    }

    private Clients clients() {
        StorageProperties.S3 s3 = effective();
        String key = cacheKey(s3);
        Clients local = clients;
        if (local != null && key.equals(local.key())) {
            return local;
        }
        synchronized (this) {
            local = clients;
            if (local != null && key.equals(local.key())) {
                return local;
            }
            requireCredentials(s3);
            Clients fresh = new Clients(newClient(s3), newPresigner(s3), key, s3);
            Clients retired = clients;
            clients = fresh;
            if (retired != null) {
                retire(retired);
            }
            return fresh;
        }
    }

    /** 已替换的 holder 延迟关闭：取得它的在途上传/下载仍需使用该客户端完成，立即 close 会使其在中途失败。 */
    private void retire(Clients retired) {
        CompletableFuture.delayedExecutor(retireDelaySeconds(), TimeUnit.SECONDS).execute(() -> {
            try {
                retired.client().close();
                retired.presigner().close();
            } catch (Exception e) {
                log.debug("close retired s3 client failed: {}", e.getMessage());
            }
        });
    }

    long retireDelaySeconds() {
        return RETIRE_DELAY_SECONDS;
    }

    @Override
    public StoredObject store(StoreRequest request) {
        String objectKey = StorageKeys.newKey(request.getDirectory(), request.getOriginalFilename());
        byte[] content = request.getContent();
        if (content == null) {
            try (InputStream in = request.getStream()) {
                content = in == null ? new byte[0] : in.readAllBytes();
            } catch (Exception e) {
                throw new BizException(ErrorCode.FILE_UPLOAD_FAILED, "读取上传流失败: " + e.getMessage(), e);
            }
        }
        try {
            Clients c = clients();
            c.client().putObject(PutObjectRequest.builder()
                            .bucket(c.config().getBucket())
                            .key(objectKey)
                            .contentType(request.getContentType())
                            .build(),
                    RequestBody.fromBytes(content));
            return StoredObject.builder()
                    .storageType(type())
                    .bucket(c.config().getBucket())
                    .objectKey(objectKey)
                    .url(presign(c, objectKey, 7 * 24 * 3600))
                    .contentType(request.getContentType())
                    .size(content.length)
                    .checksum(CodecUtils.sha256Hex(content))
                    .build();
        } catch (BizException e) {
            throw e;
        } catch (Exception e) {
            throw new BizException(ErrorCode.FILE_UPLOAD_FAILED, "S3 上传失败: " + e.getMessage(), e);
        }
    }

    @Override
    public InputStream open(String objectKey) {
        try {
            Clients c = clients();
            return c.client().getObject(GetObjectRequest.builder()
                    .bucket(c.config().getBucket())
                    .key(objectKey)
                    .build());
        } catch (Exception e) {
            throw new BizException(ErrorCode.NOT_FOUND, "S3 对象读取失败: " + e.getMessage(), e);
        }
    }

    @Override
    public boolean delete(String objectKey) {
        try {
            Clients c = clients();
            c.client().deleteObject(DeleteObjectRequest.builder()
                    .bucket(c.config().getBucket())
                    .key(objectKey)
                    .build());
            return true;
        } catch (Exception e) {
            log.warn("delete s3 object {} failed: {}", objectKey, e.getMessage());
            return false;
        }
    }

    @Override
    public String presignedUrl(String objectKey, int expireSeconds) {
        try {
            return presign(clients(), objectKey, expireSeconds);
        } catch (Exception e) {
            throw new BizException(ErrorCode.EXTERNAL_SERVICE_ERROR, "预签名 URL 生成失败: " + e.getMessage(), e);
        }
    }

    private String presign(Clients c, String objectKey, int expireSeconds) {
        PresignedGetObjectRequest presigned = c.presigner().presignGetObject(GetObjectPresignRequest.builder()
                .signatureDuration(Duration.ofSeconds(Math.max(60, expireSeconds)))
                .getObjectRequest(GetObjectRequest.builder()
                        .bucket(c.config().getBucket())
                        .key(objectKey)
                        .build())
                .build());
        return presigned.url().toString();
    }

    @Override
    public boolean available() {
        try {
            return clients() != null;
        } catch (Exception e) {
            return false;
        }
    }
}

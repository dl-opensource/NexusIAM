package com.nexusiam.storage.impl;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.storage.StorageProvider;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;

/**
 * 本地磁盘存储（默认）。所有 objectKey 解析后必须仍位于 base 目录内，防止路径穿越。
 *
 * <p>不加 {@code @ConditionalOnProperty}：存储类型可在运行时切换，且历史资产按各自记录的
 * storageType 路由读取，因此本地实现必须始终存在，否则切换到 S3 后旧的本地文件无法读取。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class LocalStorageProvider implements StorageProvider {

    private final StorageProperties properties;

    @Override
    public String type() {
        return "LOCAL";
    }

    @Override
    public StoredObject store(StoreRequest request) {
        String objectKey = StorageKeys.newKey(request.getDirectory(), request.getOriginalFilename());
        Path target = resolveSafe(objectKey);
        try {
            Files.createDirectories(target.getParent());
            byte[] content = request.getContent();
            if (content != null) {
                Files.write(target, content);
            } else if (request.getStream() != null) {
                Files.copy(request.getStream(), target, StandardCopyOption.REPLACE_EXISTING);
                content = Files.readAllBytes(target);
            } else {
                throw new BizException(ErrorCode.FILE_UPLOAD_FAILED, "上传内容为空");
            }
            return StoredObject.builder()
                    .storageType(type())
                    .bucket(baseDir().getFileName().toString())
                    .objectKey(objectKey)
                    .url(publicUrl(objectKey))
                    .contentType(request.getContentType())
                    .size(Files.size(target))
                    .checksum(CodecUtils.sha256Hex(content))
                    .build();
        } catch (IOException e) {
            throw new BizException(ErrorCode.FILE_UPLOAD_FAILED, "文件写入失败: " + e.getMessage(), e);
        }
    }

    @Override
    public InputStream open(String objectKey) {
        Path path = resolveSafe(objectKey);
        if (!Files.exists(path)) {
            throw new BizException(ErrorCode.NOT_FOUND, "文件不存在: " + objectKey);
        }
        try {
            return Files.newInputStream(path);
        } catch (IOException e) {
            throw new BizException(ErrorCode.INTERNAL_ERROR, "文件读取失败", e);
        }
    }

    @Override
    public boolean delete(String objectKey) {
        try {
            return Files.deleteIfExists(resolveSafe(objectKey));
        } catch (IOException e) {
            log.warn("delete local object {} failed: {}", objectKey, e.getMessage());
            return false;
        }
    }

    @Override
    public String presignedUrl(String objectKey, int expireSeconds) {
        // 本地存储无预签名能力，返回公开读 URL（带过期提示参数供前端参考）
        return publicUrl(objectKey) + (expireSeconds > 0 ? "?expires_in=" + expireSeconds : "");
    }

    @Override
    public boolean available() {
        try {
            Files.createDirectories(baseDir());
            return Files.isWritable(baseDir());
        } catch (IOException e) {
            return false;
        }
    }

    public byte[] readAll(String objectKey) {
        try (InputStream in = open(objectKey)) {
            return in.readAllBytes();
        } catch (IOException e) {
            throw new BizException(ErrorCode.INTERNAL_ERROR, "文件读取失败", e);
        }
    }

    public String publicUrl(String objectKey) {
        String base = properties.getLocalBaseUrl() == null ? "/api/v1/assets/raw" : properties.getLocalBaseUrl();
        return base.replaceAll("/+$", "") + "/" + objectKey;
    }

    public Path baseDir() {
        return Paths.get(properties.getLocalDir()).toAbsolutePath().normalize();
    }

    /**
     * 路径穿越防护：规范化后必须仍在 base 目录内。
     */
    public Path resolveSafe(String objectKey) {
        if (objectKey == null || objectKey.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "objectKey 不能为空");
        }
        if (objectKey.contains("\0")) {
            throw new BizException(ErrorCode.BAD_REQUEST, "objectKey 含非法字符");
        }
        Path base = baseDir();
        Path resolved = base.resolve(objectKey).normalize();
        if (!resolved.startsWith(base)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "非法的文件路径");
        }
        return resolved;
    }

    public StoredObject storeBytes(String directory, String filename, String contentType, byte[] content) {
        return store(StoreRequest.builder()
                .directory(directory)
                .originalFilename(filename)
                .contentType(contentType)
                .content(content)
                .stream(new ByteArrayInputStream(content))
                .size(content.length)
                .publicRead(true)
                .build());
    }
}

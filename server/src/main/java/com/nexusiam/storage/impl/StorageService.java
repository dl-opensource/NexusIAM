package com.nexusiam.storage.impl;

import com.nexusiam.brand.impl.system.SystemConfigService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.storage.StorageProvider;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.stereotype.Service;

import java.io.InputStream;
import java.util.List;

/**
 * 存储统一门面。默认实现按 {@code storage.type} 解析：数据库配置（nxi_system_config，tenant 0）
 * 优先，回退 {@code nexusiam.storage.type}，最终回退本地磁盘，修改即生效无需重启。
 *
 * <p>历史资产不按默认实现路由：{@code AssetService} 的读/删/预签名一律将该条资产自身记录的
 * storageType 传给 {@link #provider(String)}，因此切换存储类型后旧文件仍然可读。</p>
 */
@Slf4j
@Service
public class StorageService {

    /** nxi_system_config（tenant 0）中的存储类型键，优先于 application.yml。 */
    public static final String TYPE_KEY = "storage.type";

    /** 这四种类型均使用 S3 兼容协议，统一映射到 S3StorageProvider。 */
    private static final List<String> S3_ALIASES = List.of("s3", "minio", "oss", "cos");

    private final List<StorageProvider> providers;
    private final StorageProperties properties;
    private final SystemConfigService systemConfigService;

    public StorageService(ObjectProvider<List<StorageProvider>> providers,
                          StorageProperties properties,
                          SystemConfigService systemConfigService) {
        this.providers = List.copyOf(providers.getIfAvailable(List::of));
        this.properties = properties;
        this.systemConfigService = systemConfigService;
        if (this.providers.isEmpty()) {
            throw new BizException(ErrorCode.CONFIG_NOT_FOUND, "未找到可用的存储实现");
        }
        log.info("storage providers registered: {}", this.providers.stream().map(StorageProvider::type).toList());
    }

    /** 当前生效的存储类型（{@code LOCAL} / {@code S3}）。 */
    public String defaultType() {
        return normalize(configuredType());
    }

    /** 类型配置来源：{@code database} 或 {@code yaml}，供运维诊断仍使用本地存储的原因。 */
    public String typeSource() {
        String value = systemConfigService.getString(0L, TYPE_KEY, null);
        return value == null || value.isBlank() ? "yaml" : "database";
    }

    /** 默认实现，新上传的文件使用该实现。 */
    public StorageProvider provider() {
        return provider(defaultType());
    }

    /**
     * 按存储类型取实现，类型为空或无法识别时回退本地磁盘（保持门面不因选不到实现而抛异常的语义）。
     *
     * @param storageType 资产记录的 storageType，或 {@code local}/{@code s3}/{@code minio}/{@code oss}/{@code cos}
     */
    public StorageProvider provider(String storageType) {
        String wanted = normalize(storageType);
        return providers.stream()
                .filter(p -> wanted.equalsIgnoreCase(p.type()))
                .findFirst()
                .orElseGet(this::localProvider);
    }

    public StorageProvider.StoredObject store(StorageProvider.StoreRequest request) {
        return provider().store(request);
    }

    public InputStream open(String objectKey) {
        return provider().open(objectKey);
    }

    public boolean delete(String objectKey) {
        return provider().delete(objectKey);
    }

    public String presignedUrl(String objectKey, int expireSeconds) {
        return provider().presignedUrl(objectKey, expireSeconds);
    }

    public boolean available() {
        return provider().available();
    }

    /** 指定类型是否已注册且可用。 */
    public boolean available(String storageType) {
        try {
            return provider(storageType).available();
        } catch (Exception e) {
            return false;
        }
    }

    private StorageProvider localProvider() {
        return providers.stream()
                .filter(p -> "LOCAL".equalsIgnoreCase(p.type()))
                .findFirst()
                .orElseThrow(() -> new BizException(ErrorCode.CONFIG_NOT_FOUND, "未找到本地存储实现"));
    }

    private String configuredType() {
        String value = systemConfigService.getString(0L, TYPE_KEY, null);
        if (value == null || value.isBlank()) {
            value = properties.getType();
        }
        return value;
    }

    private static String normalize(String raw) {
        return "s3".equals(canonicalType(raw)) ? "S3" : "LOCAL";
    }

    /**
     * 归一化存储类型为落库与 API 统一使用的小写值：{@code s3/minio/oss/cos} → {@code s3}，
     * {@code local} → {@code local}，空或无法识别 → {@code null}。
     */
    public static String canonicalType(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String type = raw.trim().toLowerCase();
        if (S3_ALIASES.contains(type)) {
            return "s3";
        }
        return "local".equals(type) ? "local" : null;
    }

    @Configuration
    public static class StorageProviderConfig {

        /** S3 客户端懒初始化，注册 Bean 本身不会连接远端，可按 storage.type 切换选用。 */
        @Bean
        public S3StorageProvider s3StorageProvider(StorageProperties properties,
                                                   SystemConfigService systemConfigService) {
            return new S3StorageProvider(properties, systemConfigService);
        }
    }
}

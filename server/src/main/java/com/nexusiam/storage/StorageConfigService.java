package com.nexusiam.storage;

import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.brand.impl.system.SystemConfigService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.storage.impl.LocalStorageProvider;
import com.nexusiam.storage.impl.S3StorageProvider;
import com.nexusiam.storage.impl.StorageProperties;
import com.nexusiam.storage.impl.StorageService;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.HeadBucketRequest;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * 存储提供商配置：读写平台级（tenant 0）的 {@code storage.*} 配置键，并提供保存前的连通性自检。
 *
 * <p>落库复用 {@code nxi_system_config}，SecretKey 以 {@code valueType=SECRET} 交由
 * {@link SystemConfigService#save} 通过 {@code DataCryptoService} 加密，与邮件/短信口令同等强度，
 * 不需要额外建表。读取侧 {@link S3StorageProvider#effective()} 按同一批键热加载，因此保存即生效。</p>
 *
 * <p>租户固定为 {@link TenantContext#PLATFORM_TENANT_ID}：对象存储是平台级基础设施，
 * 而管理员登录的是自身租户，用 {@code SecurityUtils.currentTenantId()} 写入的行
 * {@code getString(0L, …)} 无法读到。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class StorageConfigService {

    private static final String GROUP = "storage";
    private static final String MASK = "******";
    private static final String PROBE_DIR = "nexusiam-storage-probe";
    private static final int MAX_ERROR_LENGTH = 400;

    public static final String KEY_TYPE = "storage.type";
    public static final String KEY_ENDPOINT = "storage.s3.endpoint";
    public static final String KEY_REGION = "storage.s3.region";
    public static final String KEY_BUCKET = "storage.s3.bucket";
    public static final String KEY_ACCESS_KEY = "storage.s3.access-key";
    public static final String KEY_SECRET_KEY = "storage.s3.secret-key";
    public static final String KEY_PATH_STYLE = "storage.s3.path-style-access";

    private final SystemConfigService systemConfigService;
    private final StorageService storageService;
    private final StorageProperties properties;
    private final S3StorageProvider s3StorageProvider;
    private final LocalStorageProvider localStorageProvider;
    private final AuditService auditService;

    @Data
    @Schema(description = "存储配置视图。SecretKey 不返回明文，仅返回是否已配置")
    public static class StorageConfigVO {
        @Schema(description = "当前生效类型：local / s3")
        private String type;
        @Schema(description = "类型配置来源：database 表示已在页面保存过，yaml 表示仍取自环境变量/application.yml")
        private String source;
        private String endpoint;
        private String region;
        private String bucket;
        @Schema(description = "AccessKey ID，非机密，便于运维核对所用密钥")
        private String accessKey;
        private Boolean secretKeyConfigured;
        @Schema(description = "true=路径风格（MinIO），false=虚拟主机风格（阿里云 OSS / 腾讯云 COS / AWS S3）")
        private Boolean pathStyleAccess;
        @Schema(description = "凭证与桶齐全、客户端可构建；不代表网络可达，可达性需通过测试连接验证")
        private Boolean s3ClientReady;
        private Boolean localAvailable;
        private String localDir;
    }

    @Data
    @Schema(description = "存储配置保存请求")
    public static class StorageConfigRequest {
        @Schema(description = "local / s3，也接受 minio / oss / cos 作为 s3 的别名")
        private String type;
        @Schema(description = "S3 兼容端点；AWS S3 可留空由 SDK 推导")
        private String endpoint;
        private String region;
        private String bucket;
        private String accessKey;
        @Schema(description = "留空或 ****** 表示不修改")
        private String secretKey;
        private Boolean pathStyleAccess;
    }

    @Data
    @Schema(description = "连通性自检请求，字段留空则回落到已保存的配置")
    public static class StorageTestRequest {
        private String type;
        private String endpoint;
        private String region;
        private String bucket;
        private String accessKey;
        @Schema(description = "留空或 ****** 表示用已保存的 SecretKey")
        private String secretKey;
        private Boolean pathStyleAccess;
    }

    @Data
    @Schema(description = "连通性自检结果。失败以 success=false 返回，不抛异常")
    public static class ProbeResult {
        private Boolean success;
        private Long latencyMs;
        private String type;
        private String bucket;
        private String region;
        private String endpoint;
        private String message;
        private List<ProbeStep> steps = new ArrayList<>();
    }

    @Data
    @Schema(description = "自检的单个步骤")
    public static class ProbeStep {
        private String name;
        private Boolean success;
        private String message;
        private Long latencyMs;

        public ProbeStep(String name, boolean success, String message, long latencyMs) {
            this.name = name;
            this.success = success;
            this.message = message;
            this.latencyMs = latencyMs;
        }
    }

    // ============================== 读取 ==============================

    public StorageConfigVO current() {
        StorageProperties.S3 effective = s3StorageProvider.effective();
        StorageConfigVO vo = new StorageConfigVO();
        vo.setType("S3".equals(storageService.defaultType()) ? "s3" : "local");
        vo.setSource(storageService.typeSource());
        vo.setEndpoint(effective.getEndpoint());
        vo.setRegion(effective.getRegion());
        vo.setBucket(effective.getBucket());
        vo.setAccessKey(effective.getAccessKey());
        vo.setSecretKeyConfigured(!isBlank(effective.getSecretKey()));
        vo.setPathStyleAccess(effective.isPathStyleAccess());
        vo.setS3ClientReady(!isBlank(effective.getAccessKey())
                && !isBlank(effective.getSecretKey())
                && !isBlank(effective.getBucket()));
        vo.setLocalAvailable(safeAvailable("LOCAL"));
        vo.setLocalDir(localStorageProvider.baseDir().toString());
        return vo;
    }

    // ============================== 保存 ==============================

    public StorageConfigVO update(StorageConfigRequest request) {
        String type = StorageService.canonicalType(request.getType());
        if (type == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "存储类型只能是 local（本地磁盘）或 s3（S3 兼容对象存储）");
        }
        String previousType = StorageService.canonicalType(rawType());
        StorageProperties.S3 effective = s3StorageProvider.effective();
        // 缺省语义与 test() 一致：请求未携带的字段沿用已生效配置，仅用于校验，不写库。
        // 否则 PUT {"type":"local"} 这类局部请求会把 endpoint/bucket/accessKey 全解析为 null，
        // 使切换回本地存储时清除运维已填写的 S3 配置。
        String endpoint = orFallback(clean(request.getEndpoint()), effective.getEndpoint());
        String region = orFallback(clean(request.getRegion()), effective.getRegion());
        String bucket = orFallback(clean(request.getBucket()), effective.getBucket());
        String accessKey = orFallback(clean(request.getAccessKey()), effective.getAccessKey());
        boolean pathStyleAccess = request.getPathStyleAccess() == null
                ? effective.isPathStyleAccess()
                : request.getPathStyleAccess();
        boolean secretRotated = !unchangedSecret(request.getSecretKey());
        String secretKey = secretRotated ? request.getSecretKey().trim() : null;

        if ("s3".equals(type)) {
            validateS3(endpoint, bucket, accessKey, secretKey, effective.getSecretKey());
        }

        int changed = putIfChanged(KEY_TYPE, type, "STRING", "存储类型：local=本地磁盘，s3=S3 兼容对象存储");
        // 仅写入请求中实际携带的键：字段缺省表示保持现值，传空串才是显式清空
        if (request.getEndpoint() != null) {
            changed += putIfChanged(KEY_ENDPOINT, clean(request.getEndpoint()), "STRING", "S3 兼容端点，AWS S3 可留空");
        }
        if (request.getRegion() != null) {
            changed += putIfChanged(KEY_REGION, clean(request.getRegion()), "STRING", "区域");
        }
        if (request.getBucket() != null) {
            changed += putIfChanged(KEY_BUCKET, clean(request.getBucket()), "STRING", "桶名");
        }
        if (request.getAccessKey() != null) {
            changed += putIfChanged(KEY_ACCESS_KEY, clean(request.getAccessKey()), "STRING", "AccessKey ID");
        }
        if (request.getPathStyleAccess() != null) {
            changed += putIfChanged(KEY_PATH_STYLE, String.valueOf(request.getPathStyleAccess()),
                    "BOOLEAN", "路径风格访问：MinIO 为 true，阿里云 OSS / 腾讯云 COS / AWS S3 为 false");
        }
        if (secretRotated) {
            // 明文仅经 SystemConfigService.save 落库，该方法在 valueType=SECRET 时加密
            changed += putIfChanged(KEY_SECRET_KEY, secretKey, "SECRET", "Secret Access Key");
        }
        systemConfigService.invalidate();

        if (changed > 0) {
            audit(type, previousType, endpoint, region, bucket, accessKey,
                    pathStyleAccess, secretRotated, changed);
        }
        log.info("storage config updated: type={} changedKeys={} secretRotated={}", type, changed, secretRotated);
        return current();
    }

    private void validateS3(String endpoint, String bucket, String accessKey,
                            String newSecretKey, String storedSecretKey) {
        if (isBlank(bucket)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "使用 S3 兼容存储时必须填写 Bucket");
        }
        if (isBlank(accessKey)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "使用 S3 兼容存储时必须填写 AccessKey ID");
        }
        if (isBlank(newSecretKey) && isBlank(storedSecretKey)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "使用 S3 兼容存储时必须填写 Secret Access Key");
        }
        // endpoint 对 AWS S3 可以留空（SDK 自行推导），但填写后必须可解析，否则报错推迟到首次上传且难以定位
        if (!isBlank(endpoint)) {
            if (!endpoint.startsWith("http://") && !endpoint.startsWith("https://")) {
                throw new BizException(ErrorCode.BAD_REQUEST, "Endpoint 必须以 http:// 或 https:// 开头");
            }
            try {
                URI uri = URI.create(endpoint);
                if (isBlank(uri.getHost())) {
                    throw new IllegalArgumentException("缺少主机名");
                }
            } catch (IllegalArgumentException e) {
                throw new BizException(ErrorCode.BAD_REQUEST, "Endpoint 格式不合法: " + e.getMessage());
            }
        }
    }

    private void audit(String type, String previousType, String endpoint, String region, String bucket,
                       String accessKey, Boolean pathStyleAccess, boolean secretRotated, int changedKeys) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(TenantContext.PLATFORM_TENANT_ID)
                .category(AuditCategory.CONFIG)
                .eventType(IdentityEvents.CONFIG_CHANGED)
                .action("storage_config.update")
                .result(AuditResult.SUCCESS)
                .targetType("STORAGE_CONFIG")
                .targetId(GROUP + ":type")
                .targetName(type)
                .build();
        // SecretKey 仅记录是否轮换，不记录值
        event.addDetail("type", type);
        event.addDetail("previousType", previousType);
        event.addDetail("endpoint", endpoint);
        event.addDetail("region", region);
        event.addDetail("bucket", bucket);
        event.addDetail("accessKey", accessKey);
        event.addDetail("pathStyleAccess", pathStyleAccess);
        event.addDetail("secretKeyRotated", secretRotated);
        event.addDetail("changedKeys", changedKeys);
        auditService.record(event);
    }

    /**
     * 仅在值变化时写入：一次保存通常只修改一两项，避免每次保存产生七条配置变更审计并无意义地递增版本号。
     */
    private int putIfChanged(String key, String value, String valueType, String description) {
        String next = clean(value);
        String current = clean(systemConfigService.getString(TenantContext.PLATFORM_TENANT_ID, key, null));
        if (Objects.equals(next, current)) {
            return 0;
        }
        SystemConfigService.SaveRequest request = new SystemConfigService.SaveRequest();
        request.setId(systemConfigService.idOf(TenantContext.PLATFORM_TENANT_ID, key));
        request.setConfigGroup(GROUP);
        request.setConfigKey(key);
        // 清空需落空串而非 null：MyBatis-Plus 的 updateById 默认跳过 null 字段，
        // 写 null 会导致版本号递增、审计已记录而值未变更。空串对下游有明确语义：
        // getString 原样返回 ""，S3StorageProvider 在 endpoint 为空时不覆盖，即 AWS S3 的用法。
        request.setConfigValue(next == null ? "" : next);
        request.setValueType(valueType);
        request.setDescription(description);
        systemConfigService.save(TenantContext.PLATFORM_TENANT_ID, request);
        return 1;
    }

    // ============================== 连通性自检 ==============================

    /**
     * 保存前试连。字段留空则回落到已生效的配置，因此既可测试未保存的表单，也可测试已存配置。
     * 连通性失败以 {@code success=false} 返回而非抛异常，与身份源/上游 IdP 的试连口径一致。
     */
    public ProbeResult test(StorageTestRequest request) {
        StorageProperties.S3 effective = s3StorageProvider.effective();
        String type = StorageService.canonicalType(request.getType());
        if (type == null) {
            type = "S3".equals(storageService.defaultType()) ? "s3" : "local";
        }
        if ("local".equals(type)) {
            return probeLocal();
        }
        StorageProperties.S3 params = new StorageProperties.S3();
        params.setEndpoint(orFallback(clean(request.getEndpoint()), effective.getEndpoint()));
        params.setRegion(orFallback(clean(request.getRegion()), effective.getRegion()));
        params.setBucket(orFallback(clean(request.getBucket()), effective.getBucket()));
        params.setAccessKey(orFallback(clean(request.getAccessKey()), effective.getAccessKey()));
        params.setSecretKey(unchangedSecret(request.getSecretKey())
                ? effective.getSecretKey()
                : request.getSecretKey().trim());
        params.setPathStyleAccess(request.getPathStyleAccess() == null
                ? effective.isPathStyleAccess()
                : request.getPathStyleAccess());
        return probeS3(params);
    }

    private ProbeResult probeS3(StorageProperties.S3 params) {
        ProbeResult result = new ProbeResult();
        result.setType("S3");
        result.setBucket(params.getBucket());
        result.setRegion(params.getRegion());
        result.setEndpoint(params.getEndpoint());
        long start = System.nanoTime();
        if (isBlank(params.getBucket())) {
            return finish(result, start, false, List.of(), "未填写 Bucket");
        }
        if (isBlank(params.getAccessKey()) || isBlank(params.getSecretKey())) {
            return finish(result, start, false, List.of(), "未填写 AccessKey ID 或 Secret Access Key");
        }

        S3Client client;
        try {
            // 一次性客户端，不影响生产客户端的缓存与连接
            client = s3StorageProvider.newClient(params);
        } catch (Exception e) {
            log.warn("storage probe cannot build S3 client: endpoint={} error={}", params.getEndpoint(), e.toString());
            return finish(result, start, false, List.of(), "创建 S3 客户端失败: " + describe(e, params.getSecretKey()));
        }
        List<ProbeStep> steps = new ArrayList<>();
        try {
            String bucket = params.getBucket();
            String probeKey = PROBE_DIR + "/" + UUID.randomUUID() + ".txt";
            byte[] payload = ("nexusiam storage probe " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8);

            boolean ok = runStep(steps, "检查 Bucket", params.getSecretKey(),
                    () -> client.headBucket(HeadBucketRequest.builder().bucket(bucket).build()));
            boolean written = false;
            if (ok) {
                written = runStep(steps, "写入探针对象", params.getSecretKey(), () -> client.putObject(
                        PutObjectRequest.builder()
                                .bucket(bucket)
                                .key(probeKey)
                                .contentType("text/plain")
                                .build(),
                        RequestBody.fromBytes(payload)));
                ok = written;
            }
            if (ok) {
                ok = runStep(steps, "读回并校验", params.getSecretKey(), () -> {
                    try (ResponseInputStream<GetObjectResponse> in = client.getObject(
                            GetObjectRequest.builder().bucket(bucket).key(probeKey).build())) {
                        byte[] back = in.readAllBytes();
                        if (!Arrays.equals(back, payload)) {
                            throw new IllegalStateException("读回内容与写入内容不一致");
                        }
                    }
                });
            }
            // 写入成功后必须删除，删除失败说明缺少 DeleteObject 权限，资产删除功能同样会失败
            if (written) {
                boolean deleted = runStep(steps, "删除探针对象", params.getSecretKey(),
                        () -> client.deleteObject(DeleteObjectRequest.builder().bucket(bucket).key(probeKey).build()));
                ok = ok && deleted;
            }
            return finish(result, start, ok, steps, "连通性正常，Bucket 可读、可写、可删");
        } finally {
            closeQuietly(client);
        }
    }

    private ProbeResult probeLocal() {
        ProbeResult result = new ProbeResult();
        result.setType("LOCAL");
        long start = System.nanoTime();
        Path base = localStorageProvider.baseDir();
        // 控制台该栏标签为 Bucket / 目录，本地存储需给出完整路径才具备诊断价值
        result.setBucket(base.toString());
        List<ProbeStep> steps = new ArrayList<>();
        String probeKey = PROBE_DIR + "/" + UUID.randomUUID() + ".txt";
        byte[] payload = ("nexusiam storage probe " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8);
        Path file = null;
        try {
            file = localStorageProvider.resolveSafe(probeKey);
        } catch (Exception e) {
            return finish(result, start, false, steps, "探针路径不合法: " + e.getMessage());
        }
        Path target = file;
        boolean ok = runStep(steps, "检查目录可写", null, () -> {
            Files.createDirectories(target.getParent());
            if (!Files.isWritable(base)) {
                throw new IllegalStateException("目录不可写: " + base);
            }
        });
        if (ok) {
            ok = runStep(steps, "写入探针文件", null, () -> Files.write(target, payload));
        }
        if (ok) {
            ok = runStep(steps, "读回并校验", null, () -> {
                byte[] back = Files.readAllBytes(target);
                if (!Arrays.equals(back, payload)) {
                    throw new IllegalStateException("读回内容与写入内容不一致");
                }
            });
        }
        if (Files.exists(target)) {
            boolean deleted = runStep(steps, "删除探针文件", null, () -> {
                if (!Files.deleteIfExists(target)) {
                    throw new IllegalStateException("文件删除失败: " + target);
                }
            });
            ok = ok && deleted;
        }
        return finish(result, start, ok, steps, "本地存储可写、可读、可删，目录 " + base);
    }

    @FunctionalInterface
    private interface StepBody {
        void run() throws Exception;
    }

    private boolean runStep(List<ProbeStep> steps, String name, String secretKey, StepBody body) {
        long start = System.nanoTime();
        try {
            body.run();
            steps.add(new ProbeStep(name, true, null, elapsed(start)));
            return true;
        } catch (Exception e) {
            String message = describe(e, secretKey);
            steps.add(new ProbeStep(name, false, message, elapsed(start)));
            log.warn("storage probe step [{}] failed: {}", name, message);
            return false;
        }
    }

    private ProbeResult finish(ProbeResult result, long start, boolean ok, List<ProbeStep> steps, String summary) {
        result.setSteps(steps);
        result.setSuccess(ok);
        result.setLatencyMs(elapsed(start));
        // steps 为空说明探针未执行（参数缺失或客户端创建失败），此时 summary 即失败原因，
        // 不能被 firstFailure 的兜底文案覆盖，否则运维仅看到自检失败而缺少定位信息
        result.setMessage(ok || steps.isEmpty() ? summary : firstFailure(steps));
        return result;
    }

    private static String firstFailure(List<ProbeStep> steps) {
        return steps.stream()
                .filter(step -> !Boolean.TRUE.equals(step.getSuccess()))
                .map(step -> step.getName() + "失败：" + step.getMessage())
                .findFirst()
                .orElse("自检失败");
    }

    /**
     * 异常描述会返回浏览器并写入日志，因此必须对 SecretKey 做兜底脱敏。
     */
    private static String describe(Throwable error, String secretKey) {
        String message = error.getMessage() == null ? error.getClass().getSimpleName() : error.getMessage();
        if (!isBlank(secretKey)) {
            message = message.replace(secretKey, MASK);
        }
        message = message.replaceAll("\\s+", " ").trim();
        return message.length() > MAX_ERROR_LENGTH ? message.substring(0, MAX_ERROR_LENGTH) + "…" : message;
    }

    private static long elapsed(long startNanos) {
        return (System.nanoTime() - startNanos) / 1_000_000;
    }

    private static void closeQuietly(S3Client client) {
        try {
            client.close();
        } catch (Exception e) {
            log.debug("close probe s3 client failed: {}", e.getMessage());
        }
    }

    // ============================== 小工具 ==============================

    private String rawType() {
        String value = systemConfigService.getString(TenantContext.PLATFORM_TENANT_ID, StorageService.TYPE_KEY, null);
        return isBlank(value) ? properties.getType() : value.trim();
    }

    private boolean safeAvailable(String storageType) {
        try {
            return storageService.available(storageType);
        } catch (Exception e) {
            return false;
        }
    }

    /** 留空或掩码占位均视为不修改，与邮件/短信配置的口令语义一致。 */
    private static boolean unchangedSecret(String secretKey) {
        return isBlank(secretKey) || MASK.equals(secretKey.trim());
    }

    private static String orFallback(String value, String fallback) {
        return isBlank(value) ? fallback : value;
    }

    private static String clean(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}

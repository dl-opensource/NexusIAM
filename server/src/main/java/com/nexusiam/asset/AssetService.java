package com.nexusiam.asset;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.fasterxml.jackson.core.type.TypeReference;
import com.nexusiam.asset.entity.FileAssetEntity;
import com.nexusiam.asset.mapper.FileAssetMapper;
import com.nexusiam.asset.vo.AssetVO;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.service.TenantQuotaService;
import com.nexusiam.storage.StorageProvider;
import com.nexusiam.storage.impl.LocalStorageProvider;
import com.nexusiam.storage.impl.StorageService;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Slf4j
@Service
@RequiredArgsConstructor
public class AssetService {

    /**
     * 头像用途：不生成任何变体（理由见 {@code buildVariants}），仅存原图并返回永久代理路径。
     * 方图裁切由前端完成，antd 的 {@code Avatar} 自带 {@code object-fit: cover}。
     */
    public static final String PURPOSE_AVATAR = "avatar";

    private final FileAssetMapper assetMapper;
    private final StorageService storageService;
    private final AuditService auditService;
    /** 仅用于获取永久代理路径：{@link LocalStorageProvider#publicUrl} 是 localBaseUrl 拼接的唯一实现。 */
    private final LocalStorageProvider localStorage;
    /** 存储量配额。与 {@code AppService} 相同，跨模块引用身份服务。 */
    private final TenantQuotaService tenantQuotaService;

    @Data
    public static class RawContent {
        private InputStream stream;
        private String contentType;
        private long size;
        private String originalName;
    }

    public AssetVO upload(Long tenantId, MultipartFile file, String purpose, String assetKey) {
        if (file == null || file.isEmpty()) {
            throw new BizException(ErrorCode.FILE_UPLOAD_FAILED, "上传文件为空");
        }
        String originalName = FileTypeGuard.sanitizeFilename(file.getOriginalFilename());
        byte[] content;
        try {
            content = file.getBytes();
        } catch (Exception e) {
            throw new BizException(ErrorCode.FILE_UPLOAD_FAILED, "读取上传文件失败: " + e.getMessage(), e);
        }
        String contentType = FileTypeGuard.validate(file.getContentType(), originalName, content, content.length);
        // 头像仅接受位图，拒绝 SVG。判断必须放在 FileTypeGuard 之后：其返回类型基于真实内容嗅探，
        // 声明 image/png 而实为 SVG 的文件在该步已被 sameFamily 拒绝。
        //
        // 原因是同源脚本执行：SVG 是可执行脚本的文档，而 /api/v1/assets/raw 与控制台同源、
        // 匿名可达。头像上传端点位于 /api/v1/auth/** 下，任何登录用户均可调用，
        // 放开 SVG 会使任意用户上传的链接在其他用户会话中执行脚本。
        // 品牌 Logo 使用 /api/v1/assets/upload，需要 asset:write，仅品牌运营与超管可上传，风险面不同。
        if (PURPOSE_AVATAR.equalsIgnoreCase(purpose) && !ImageProcessor.isRasterImage(contentType)) {
            throw new BizException(ErrorCode.FILE_TYPE_NOT_ALLOWED, "头像只支持 PNG / JPG / WebP / GIF 位图");
        }

        /*
         * 存储配额必须在 store 之前判定：store 返回时文件已写入存储后端，此时再拒绝
         * 只能依赖后续删除步骤全部成功。配额按 tenantId 等值聚合，
         * 与写入目录（ tenant-{id} ）为同一维度，不存在跨租户计入。
         */
        tenantQuotaService.checkStorageQuota(tenantId, content.length);

        String directory = "tenant-" + tenantId + "/" + (purpose == null ? "misc" : purpose.toLowerCase());
        StorageProvider.StoredObject stored = storageService.store(StorageProvider.StoreRequest.builder()
                .tenantId(tenantId)
                .directory(directory)
                .originalFilename(originalName)
                .contentType(contentType)
                .content(content)
                .size(content.length)
                .publicRead(true)
                .build());

        FileAssetEntity entity = new FileAssetEntity();
        entity.setTenantId(tenantId);
        entity.setAssetKey(assetKey == null || assetKey.isBlank() ? originalName : assetKey.trim());
        entity.setOriginalName(originalName);
        entity.setStorageType(stored.getStorageType());
        entity.setBucket(stored.getBucket());
        entity.setObjectKey(stored.getObjectKey());
        entity.setUrl(stored.getUrl());
        entity.setContentType(stored.getContentType());
        entity.setSizeBytes(stored.getSize());
        entity.setChecksum(stored.getChecksum());
        entity.setPurpose(purpose);
        entity.setPublicRead(1);
        entity.setUploadedBy(SecurityUtils.currentUsername());

        int[] dims = ImageProcessor.readDimensions(content, contentType);
        if (dims != null) {
            entity.setWidth(dims[0]);
            entity.setHeight(dims[1]);
        }
        entity.setVariants(JsonUtils.toJson(buildVariants(tenantId, stored, content, contentType, dims, purpose)));
        assetMapper.insert(entity);

        AuditEvent auditEvent = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.SYSTEM)
                .eventType("asset.upload")
                .action("asset.upload")
                .targetType("FILE_ASSET")
                .targetId(String.valueOf(entity.getId()))
                .targetName(originalName)
                .build();
        auditEvent.addDetail("purpose", purpose);
        auditEvent.addDetail("size", stored.getSize());
        auditService.record(auditEvent);
        return toVo(entity);
    }

    /**
     * Logo 类图片自动生成 favicon(64x64)/导航(高32)/登录页(高64)/邮件(高48) 四个变体；SVG 仅生成引用。
     *
     * <p>{@code purpose=avatar} <b>不生成任何变体</b>：变体对象只写入存储后端，
     * 不向 {@code nxi_file_asset} 插入行，因此 {@link #raw(String)} 查不到该对象、无法取得其
     * storageType，只能回落到本地磁盘实现；切换到对象存储后变体地址返回 404。
     * 头像需长期存入 {@code nxi_user.avatar} 并通过 OIDC {@code picture} 声明下发，
     * 只能使用主对象的 {@link #rawUrl(String)}（主对象有对应行，路由正确）。
     * 同时避免每次上传头像额外存储四个不被读取的 Logo 尺寸。</p>
     */
    private List<Map<String, Object>> buildVariants(Long tenantId, StorageProvider.StoredObject stored,
                                                    byte[] content, String contentType, int[] dims, String purpose) {
        List<Map<String, Object>> variants = new ArrayList<>();
        if (!ImageProcessor.isRasterImage(contentType) && !ImageProcessor.isSvg(contentType)) {
            return variants;
        }
        if (PURPOSE_AVATAR.equalsIgnoreCase(purpose)) {
            return variants;
        }
        if (ImageProcessor.isSvg(contentType)) {
            int w = dims == null ? 0 : dims[0];
            int h = dims == null ? 0 : dims[1];
            variants.add(variantMeta(ImageProcessor.VARIANT_FAVICON, 64, 64, stored.getObjectKey(), stored.getUrl(), contentType, stored.getSize()));
            variants.add(variantMeta(ImageProcessor.VARIANT_NAV, w, 32, stored.getObjectKey(), stored.getUrl(), contentType, stored.getSize()));
            variants.add(variantMeta(ImageProcessor.VARIANT_LOGIN, w, 64, stored.getObjectKey(), stored.getUrl(), contentType, stored.getSize()));
            variants.add(variantMeta(ImageProcessor.VARIANT_EMAIL, w, 48, stored.getObjectKey(), stored.getUrl(), contentType, stored.getSize()));
            return variants;
        }
        ImageProcessor.generateVariants(content, contentType)
                .forEach((name, bytes) -> storeVariant(tenantId, variants, name, bytes));
        return variants;
    }

    /** 存储一个变体并登记元信息。单个变体失败仅记 WARN，不使整个上传失败。 */
    private void storeVariant(Long tenantId, List<Map<String, Object>> variants, String name, byte[] bytes) {
        try {
            StorageProvider.StoredObject v = storageService.store(StorageProvider.StoreRequest.builder()
                    .tenantId(tenantId)
                    .directory("tenant-" + tenantId + "/variants")
                    .originalFilename(name + ".png")
                    .contentType("image/png")
                    .content(bytes)
                    .size(bytes.length)
                    .publicRead(true)
                    .build());
            int[] vd = ImageProcessor.readDimensions(bytes, "image/png");
            variants.add(variantMeta(name, vd == null ? null : vd[0], vd == null ? null : vd[1],
                    v.getObjectKey(), v.getUrl(), "image/png", v.getSize()));
        } catch (Exception e) {
            log.warn("store image variant {} failed: {}", name, e.getMessage());
        }
    }

    private Map<String, Object> variantMeta(String name, Integer width, Integer height,
                                            String objectKey, String url, String contentType, long size) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", name);
        m.put("width", width);
        m.put("height", height);
        m.put("objectKey", objectKey);
        m.put("url", url);
        m.put("contentType", contentType);
        m.put("sizeBytes", size);
        return m;
    }

    public PageResult<AssetVO> page(Long tenantId, String purpose, PageQuery query) {
        LambdaQueryWrapper<FileAssetEntity> wrapper = new LambdaQueryWrapper<FileAssetEntity>()
                .eq(FileAssetEntity::getTenantId, tenantId)
                .eq(purpose != null && !purpose.isBlank(), FileAssetEntity::getPurpose, purpose)
                .orderByDesc(FileAssetEntity::getId);
        if (query.getKeyword() != null) {
            wrapper.and(w -> w.like(FileAssetEntity::getOriginalName, query.getKeyword())
                    .or().like(FileAssetEntity::getAssetKey, query.getKeyword()));
        }
        IPage<FileAssetEntity> page = assetMapper.selectPage(Page.of(query.getPageNum(), query.getPageSize()), wrapper);
        List<AssetVO> records = page.getRecords().stream().map(this::toVo).toList();
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    /** 读路径：平台共享资产（tenant_id=0）对每个租户可见，登录页 Logo/背景依赖该规则。 */
    public FileAssetEntity requireRead(Long tenantId, Long id) {
        FileAssetEntity entity = load(id);
        if (!entity.getTenantId().equals(tenantId) && !SecurityUtils.isPlatformAdmin()
                && entity.getTenantId() != TenantContext.PLATFORM_TENANT_ID) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN);
        }
        return entity;
    }

    /**
     * 写路径（删除、预签名）：仅允许本租户归属或平台管理员，<b>tenant_id=0 不豁免</b>。
     *
     * <p>资产模块对 MEDIUM 风险的 {@code BRANDING_OPERATOR} 开放，读路径的豁免若沿用到此处，
     * 任意租户的品牌运营均可物理删除全平台共用的 Logo/favicon/登录页背景。对象存储上的
     * delete 不可逆，删除后所有租户的登录页资源均缺失。</p>
     */
    public FileAssetEntity requireWrite(Long tenantId, Long id) {
        FileAssetEntity entity = load(id);
        if (!entity.getTenantId().equals(tenantId) && !SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN);
        }
        return entity;
    }

    private FileAssetEntity load(Long id) {
        FileAssetEntity entity = assetMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "文件资产不存在");
        }
        return entity;
    }

    /** 平台/租户解析：先租户级，回退平台级（tenant_id=0）。用于 Logo 等公共资产。 */
    public FileAssetEntity findAny(Long id) {
        return id == null ? null : assetMapper.selectById(id);
    }

    /**
     * 资源位当前可读的地址（品牌 Logo／favicon／登录页背景／邮件模板均使用此方法）：
     * 一律返回永久代理路径，<b>不读 {@code entity.getUrl()}</b>。
     *
     * <p>{@code url} 列在对象存储下保存的是 {@code S3StorageProvider.store} 在上传时签发的
     * 7 天预签名地址（SigV4 有效期上限为 604800 秒，腾讯云 COS 与 AWS S3 一致）。用其渲染时，
     * 上传初期正常，一周后全站图片返回 403。控制台预览无法暴露该问题：预览使用的正是
     * 新签发的地址，签名过期只影响之后的真实访问，而 {@code AssetVO.url} 仍返回该地址用于即时预览。</p>
     *
     * <p>本地存储下两者为同一字符串（{@code LocalStorageProvider.store} 写入的也是
     * {@code publicUrl(objectKey)}），因此该缺陷在本地部署下不显现，仅在切换到对象存储后暴露。
     * 代理路径由 {@link #raw(String)} 按该文件自身记录的 storageType 选择实现读取，
     * 同时覆盖签名过期与存储供应商变更两种情况，不需要数据修复。</p>
     */
    public String urlOf(Long assetId) {
        FileAssetEntity entity = findAny(assetId);
        return entity == null ? null : rawUrl(entity.getObjectKey());
    }

    public void delete(Long tenantId, Long id) {
        FileAssetEntity entity = requireWrite(tenantId, id);
        // 按上传时记录的存储实现删除：变体与主对象由同一次 store 写入，位于同一后端
        StorageProvider storage = storageService.provider(entity.getStorageType());
        storage.delete(entity.getObjectKey());
        List<Map<String, Object>> variants = JsonUtils.parse(entity.getVariants(), new TypeReference<>() {
        });
        if (variants != null) {
            variants.stream()
                    .map(v -> String.valueOf(v.get("objectKey")))
                    .filter(k -> k != null && !k.equals(entity.getObjectKey()) && !"null".equals(k))
                    .forEach(storage::delete);
        }
        assetMapper.deleteById(id);
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.SYSTEM)
                .eventType("asset.delete")
                .action("asset.delete")
                .targetType("FILE_ASSET")
                .targetId(String.valueOf(id))
                .targetName(entity.getOriginalName())
                .build());
    }

    public String presign(Long tenantId, Long id, int expireSeconds) {
        FileAssetEntity entity = requireWrite(tenantId, id);
        return storageService.provider(entity.getStorageType())
                .presignedUrl(entity.getObjectKey(), expireSeconds);
    }

    public RawContent raw(String objectKey) {
        /*
         * 该路径匿名可达（登录页需读取 Logo），必须在此处施加两项约束。
         * 一是租户：仅按 objectKey 查询时，其他租户的资产只要知道 key 即可读取，而 key 会通过
         * AssetVO、邮件中的 logoUrl 与 OIDC 的 picture 声明外泄。
         * 二是查不到行时回落到本地盘直读：该回落允许任意 objectKey 直读存储后端，
         * 路径穿越防护全部位于 provider 层，而此处不要求资产行存在。
         * publicRead 校验恒不触发：上传时固定写入 true（见 upload 的 .publicRead(true)）。
         */
        long tenantId = TenantContext.tenantId();
        FileAssetEntity entity = assetMapper.selectOne(new LambdaQueryWrapper<FileAssetEntity>()
                .eq(FileAssetEntity::getObjectKey, objectKey)
                .in(FileAssetEntity::getTenantId, List.of(TenantContext.PLATFORM_TENANT_ID, tenantId))
                .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "资源不存在");
        }
        if (entity.getPublicRead() != null && entity.getPublicRead() == 0) {
            throw new BizException(ErrorCode.FORBIDDEN, "该文件不允许公开访问");
        }
        RawContent rc = new RawContent();
        // 按该文件自身的 storageType 读取：切换存储类型后，历史文件仍留在原后端
        rc.setStream(storageService.provider(entity.getStorageType()).open(objectKey));
        rc.setContentType(entity.getContentType());
        rc.setSize(entity.getSizeBytes());
        rc.setOriginalName(entity.getOriginalName());
        return rc;
    }

    /**
     * objectKey → 永久代理路径 {@code /api/v1/assets/raw/{objectKey}}。
     *
     * <p>需要长期保存的地址一律使用本方法，<b>不得改用 {@code entity.getUrl()}</b>：对象存储下该值是
     * {@code S3StorageProvider} 签发的 7 天有效期预签名地址，存入 {@code nxi_user.avatar}
     * 一周后全部失效，并通过 OIDC {@code picture} 声明将过期地址下发给每个依赖方，
     * 界面上无任何差异。代理路径由 {@link #raw(String)} 按该文件自身记录的 storageType
     * 选择实现读取，因此切换存储类型后历史文件仍然可达。</p>
     */
    public String rawUrl(String objectKey) {
        return objectKey == null || objectKey.isBlank() ? null : localStorage.publicUrl(objectKey);
    }

    public AssetVO toVo(FileAssetEntity entity) {
        AssetVO vo = new AssetVO();
        vo.setId(entity.getId());
        vo.setTenantId(entity.getTenantId());
        vo.setAssetKey(entity.getAssetKey());
        vo.setOriginalName(entity.getOriginalName());
        vo.setStorageType(entity.getStorageType());
        vo.setUrl(entity.getUrl());
        vo.setRawUrl(rawUrl(entity.getObjectKey()));
        vo.setContentType(entity.getContentType());
        vo.setSizeBytes(entity.getSizeBytes());
        vo.setWidth(entity.getWidth());
        vo.setHeight(entity.getHeight());
        vo.setChecksum(entity.getChecksum());
        vo.setPurpose(entity.getPurpose());
        List<Map<String, Object>> variants = JsonUtils.parse(entity.getVariants(), new TypeReference<>() {
        });
        vo.setVariants(variants);
        vo.setPublicRead(entity.getPublicRead());
        vo.setUploadedBy(entity.getUploadedBy());
        vo.setCreatedAt(entity.getCreatedAt());
        return vo;
    }
}

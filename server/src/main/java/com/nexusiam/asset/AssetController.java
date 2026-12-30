package com.nexusiam.asset;

import com.nexusiam.asset.vo.AssetVO;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;

@Tag(name = "文件资产", description = "上传/下载/删除/预签名，Logo 自动生成多尺寸变体")
@RestController
@RequestMapping("/api/v1/assets")
@RequiredArgsConstructor
public class AssetController {

    private static final String RAW_PREFIX = "/api/v1/assets/raw/";

    private final AssetService assetService;

    @Operation(summary = "上传文件（PNG/SVG/JPG/WebP/GIF/PDF/CSV/JSON，≤10MB）")
    @PostMapping("/upload")
    public R<AssetVO> upload(@RequestParam("file") MultipartFile file,
                             @RequestParam(required = false) String purpose,
                             @RequestParam(required = false) String assetKey) {
        return R.ok(assetService.upload(SecurityUtils.currentTenantId(), file, purpose, assetKey));
    }

    @Operation(summary = "分页查询资产")
    @GetMapping
    public R<PageResult<AssetVO>> page(@RequestParam(required = false) String purpose, PageQuery query) {
        return R.ok(assetService.page(SecurityUtils.currentTenantId(), purpose, query));
    }

    @Operation(summary = "资产详情（含变体）")
    @GetMapping("/{id}")
    public R<AssetVO> detail(@PathVariable Long id) {
        return R.ok(assetService.toVo(assetService.requireRead(SecurityUtils.currentTenantId(), id)));
    }

    @Operation(summary = "删除资产")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        assetService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }

    @Operation(summary = "生成预签名下载 URL")
    @GetMapping("/{id}/presign")
    public R<Map<String, String>> presign(@PathVariable Long id,
                                          @RequestParam(defaultValue = "600") int expireSeconds) {
        String url = assetService.presign(SecurityUtils.currentTenantId(), id, expireSeconds);
        return R.ok(Map.of("url", url, "expireSeconds", String.valueOf(expireSeconds)));
    }

    /** 公开读取入口（匿名可访问，供登录页 Logo / 背景图使用），带路径穿越防护。 */
    @Operation(summary = "公开读取文件内容")
    @GetMapping("/raw/**")
    public ResponseEntity<InputStreamResource> raw(HttpServletRequest request) {
        String uri = request.getRequestURI();
        int idx = uri.indexOf(RAW_PREFIX);
        if (idx < 0) {
            throw new BizException(ErrorCode.BAD_REQUEST, "非法的资源路径");
        }
        String objectKey = URLDecoder.decode(uri.substring(idx + RAW_PREFIX.length()), StandardCharsets.UTF_8);
        if (objectKey.isBlank() || objectKey.contains("\0")) {
            throw new BizException(ErrorCode.BAD_REQUEST, "非法的资源路径");
        }
        AssetService.RawContent content = assetService.raw(objectKey);
        MediaType mediaType = MediaType.APPLICATION_OCTET_STREAM;
        try {
            mediaType = MediaType.parseMediaType(content.getContentType());
        } catch (Exception ignore) {
            // 非法 Content-Type 时回退二进制流
        }
        /*
         * 该路径匿名可达且与控制台同源，返回内容为调用方上传的字节，响应头必须在此约束：
         * 品牌 Logo 允许上传 SVG，SVG 是可执行脚本的文档，直接打开
         * /api/v1/assets/raw/xxx.svg 会在控制台同源下执行上传者的脚本。
         * <img src> 引用不受影响（浏览器规范禁止以图片方式加载的 SVG 执行脚本），
         * 因此仅需阻断直接导航：nosniff 防止按内容嗅探为可执行类型，
         * 非位图再加 sandbox CSP，使该文档处于无脚本、无同源权限的沙箱。
         */
        ResponseEntity.BodyBuilder builder = ResponseEntity.ok()
                .contentType(mediaType)
                .header("X-Content-Type-Options", "nosniff")
                .cacheControl(CacheControl.maxAge(Duration.ofHours(1)).cachePublic());
        if (!ImageProcessor.isRasterImage(content.getContentType())) {
            builder.header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox");
        }
        return builder.body(new InputStreamResource(content.getStream()));
    }
}

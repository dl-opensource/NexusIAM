package com.nexusiam.storage;

import com.nexusiam.common.api.R;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@Tag(name = "对象存储", description = "存储提供商配置与连通性自检，平台级配置（tenant 0），保存即生效无需重启")
@RestController
@RequestMapping("/api/v1/storage")
@RequiredArgsConstructor
public class StorageConfigController {

    private final StorageConfigService storageConfigService;

    @Operation(summary = "查询存储配置（SecretKey 只返回是否已配置，不返回明文）")
    @GetMapping("/config")
    public R<StorageConfigService.StorageConfigVO> config() {
        return R.ok(storageConfigService.current());
    }

    @Operation(summary = "保存存储配置（SecretKey 留空表示不修改）")
    @PutMapping("/config")
    public R<StorageConfigService.StorageConfigVO> update(
            @RequestBody StorageConfigService.StorageConfigRequest request) {
        return R.ok(storageConfigService.update(request));
    }

    @Operation(summary = "连通性自检：写入→读回→删除探针对象，失败以 success=false 返回而非抛异常")
    @PostMapping("/test")
    public R<StorageConfigService.ProbeResult> test(
            @RequestBody StorageConfigService.StorageTestRequest request) {
        return R.ok(storageConfigService.test(request));
    }
}

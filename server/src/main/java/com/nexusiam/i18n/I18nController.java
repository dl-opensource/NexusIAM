package com.nexusiam.i18n;

import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.i18n.entity.I18nMessageEntity;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@Tag(name = "多语言文案", description = "文案 CRUD、租户级覆盖、JSON/CSV 导入导出")
@RestController
@RequestMapping("/api/v1/i18n/messages")
@RequiredArgsConstructor
public class I18nController {

    private final I18nService i18nService;

    @Data
    public static class BatchSaveRequest {
        @Valid
        private List<I18nService.SaveRequest> items;
    }

    @Data
    public static class ImportRequest {
        /** json / csv */
        private String format = "json";
        private String content;
    }

    @Operation(summary = "分页查询（含平台内置文案）")
    @GetMapping
    public R<PageResult<I18nMessageEntity>> page(@RequestParam(required = false) String locale,
                                                 @RequestParam(required = false) String namespace,
                                                 PageQuery query) {
        return R.ok(i18nService.page(SecurityUtils.currentTenantId(), locale, namespace, query));
    }

    @Operation(summary = "按 namespace/locale 批量查询（租户覆盖平台）")
    @GetMapping("/resolve")
    public R<Map<String, String>> resolve(@RequestParam String locale,
                                          @RequestParam(defaultValue = "common") String namespace) {
        return R.ok(i18nService.resolveI18n(SecurityUtils.currentTenantId(), locale, namespace));
    }

    @Operation(summary = "支持的语言列表")
    @GetMapping("/locales")
    public R<List<String>> locales() {
        return R.ok(i18nService.supportedLocales(SecurityUtils.currentTenantId()));
    }

    @Operation(summary = "新建/更新文案（按唯一键 upsert）")
    @PostMapping
    public R<I18nMessageEntity> save(@Valid @RequestBody I18nService.SaveRequest request) {
        return R.ok(i18nService.save(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "批量保存")
    @PostMapping("/batch")
    public R<Integer> batchSave(@Valid @RequestBody BatchSaveRequest request) {
        return R.ok(i18nService.batchSave(SecurityUtils.currentTenantId(), request.getItems()));
    }

    @Operation(summary = "删除文案")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        i18nService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }

    @Operation(summary = "导出 JSON")
    @GetMapping(value = "/export", produces = MediaType.APPLICATION_JSON_VALUE)
    public R<String> exportJson(@RequestParam(required = false) String locale,
                                @RequestParam(required = false) String namespace) {
        return R.ok(i18nService.exportJson(SecurityUtils.currentTenantId(), locale, namespace));
    }

    @Operation(summary = "导出 CSV")
    @GetMapping(value = "/export.csv", produces = "text/csv;charset=UTF-8")
    public String exportCsv(@RequestParam(required = false) String locale,
                            @RequestParam(required = false) String namespace) {
        return i18nService.exportCsv(SecurityUtils.currentTenantId(), locale, namespace);
    }

    @Operation(summary = "导入（JSON/CSV）")
    @PostMapping("/import")
    public R<Integer> importMessages(@RequestBody ImportRequest request) {
        int count = "csv".equalsIgnoreCase(request.getFormat())
                ? i18nService.importCsv(SecurityUtils.currentTenantId(), request.getContent())
                : i18nService.importJson(SecurityUtils.currentTenantId(), request.getContent());
        return R.ok(count);
    }
}

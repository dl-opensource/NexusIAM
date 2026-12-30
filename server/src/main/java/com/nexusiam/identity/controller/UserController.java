package com.nexusiam.identity.controller;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.identity.dto.AdminPasswordResetRequest;
import com.nexusiam.identity.dto.ChangePasswordRequest;
import com.nexusiam.identity.dto.ImportResult;
import com.nexusiam.identity.dto.StatusChangeRequest;
import com.nexusiam.identity.dto.UserCreateRequest;
import com.nexusiam.identity.dto.UserOrgBindRequest;
import com.nexusiam.identity.dto.UserQuery;
import com.nexusiam.identity.dto.UserUpdateRequest;
import com.nexusiam.identity.dto.UserVO;
import com.nexusiam.identity.service.CsvImportFieldProvider;
import com.nexusiam.identity.service.PasswordService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.meta.IamFieldCatalog;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVPrinter;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

@Tag(name = "用户目录", description = "用户 CRUD、分页检索、生命周期流转、组织关系、口令重置与 CSV 导入导出")
@RestController
@RequestMapping("/api/v1/users")
@RequiredArgsConstructor
public class UserController {

    private static final byte[] UTF8_BOM = {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF};

    private final UserService userService;
    private final PasswordService passwordService;
    private final IamFieldCatalog fieldCatalog;

    @Operation(summary = "分页检索用户，keyword 匹配用户名/邮箱/手机号/昵称/姓名/工号，"
            + "orgId 按组织筛选（默认连同子组织，主组织或兼职归属命中即算）")
    @GetMapping
    public R<PageResult<UserVO>> page(UserQuery query) {
        return R.ok(userService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "创建用户")
    @PostMapping
    public R<Long> create(@Valid @RequestBody UserCreateRequest request) {
        return R.ok(userService.create(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "修改自己的口令：不校验旧口令，改完终止该用户的其它会话，当前会话保持在线")
    @PostMapping("/password/change")
    public R<Void> changePassword(@Valid @RequestBody ChangePasswordRequest request) {
        Long userId = SecurityUtils.currentUserId();
        if (userId == null) {
            throw new BizException(ErrorCode.UNAUTHENTICATED);
        }
        // 口令落库后 PasswordService 发出 user.password.changed，由 SessionRevocationListener
        // 吊销该用户的其它会话；这里刻意不进 SessionRevocationScope，抑制了就没有补偿控制了。
        passwordService.changePassword(SecurityUtils.currentTenantId(), userId, request.getNewPassword());
        return R.ok();
    }

    @Operation(summary = "批量导入用户 CSV")
    @PostMapping("/import")
    public R<ImportResult> importCsv(@RequestPart("file") MultipartFile file) {
        return R.ok(userService.importCsv(SecurityUtils.currentTenantId(), file));
    }

    @Operation(summary = "下载用户导入模板：columns 为逗号分隔的表头名，留空则给出全部基础列")
    @GetMapping("/import-template")
    public void importTemplate(@RequestParam(required = false) String columns, HttpServletResponse response) {
        List<String> header = templateHeader(SecurityUtils.currentTenantId(), columns);
        response.setContentType("text/csv;charset=UTF-8");
        response.setCharacterEncoding("UTF-8");
        response.setHeader("Content-Disposition", "attachment; filename=\"nexusiam-user-import.csv\"");
        try {
            OutputStream outputStream = response.getOutputStream();
            outputStream.write(UTF8_BOM);
            CSVFormat format = CSVFormat.DEFAULT.builder().setHeader(header.toArray(new String[0])).build();
            // 只有表头、不带示例数据行，这是刻意的：模板里放一行示例值，
            // 管理员十有八九连示例一起导入，通讯录里于是多出一个叫「张三」的账号。
            // CSVPrinter 在构造时就把表头写出去，不需要再 printRecord。
            try (CSVPrinter printer = new CSVPrinter(
                    new OutputStreamWriter(outputStream, StandardCharsets.UTF_8), format)) {
                printer.flush();
            }
            outputStream.flush();
        } catch (IOException e) {
            throw new BizException(ErrorCode.INTERNAL_ERROR, "生成导入模板失败: " + e.getMessage(), e);
        }
    }

    /**
     * 表头名只走字段目录这一条校验路径：控制台下拉框读的是 csvImport 这份词表，
     * 这里校验的也是它，绕过界面手拼 URL 同样存不进一个导入器不认的表头。
     */
    private List<String> templateHeader(Long tenantId, String columns) {
        if (columns == null || columns.isBlank()) {
            return List.copyOf(UserService.IMPORT_BASE_COLUMNS);
        }
        List<String> requested = Arrays.stream(columns.split(","))
                .map(String::trim)
                .filter(name -> !name.isEmpty())
                .distinct()
                .toList();
        if (requested.isEmpty()) {
            // columns=,, 这种传法等于没传，给全量基础列比回一句「表头不能为空」省事
            return List.copyOf(UserService.IMPORT_BASE_COLUMNS);
        }
        fieldCatalog.requireSupported(CsvImportFieldProvider.USAGE, tenantId, requested, "CSV 导入表头");
        if (!requested.contains("username")) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "CSV 导入表头必须包含 username：导入器靠登录名认人，缺了这一列每一行都会以「username 不能为空」失败");
        }
        return requested;
    }

    @Operation(summary = "导出用户 CSV")
    @GetMapping("/export")
    public void exportCsv(UserQuery query, HttpServletResponse response) {
        response.setContentType("text/csv;charset=UTF-8");
        response.setCharacterEncoding("UTF-8");
        response.setHeader("Content-Disposition", "attachment; filename=\"users.csv\"");
        try {
            OutputStream outputStream = response.getOutputStream();
            outputStream.write(UTF8_BOM);
            userService.exportCsv(SecurityUtils.currentTenantId(), query, outputStream);
            outputStream.flush();
        } catch (IOException e) {
            throw new BizException(ErrorCode.INTERNAL_ERROR, "导出 CSV 失败: " + e.getMessage(), e);
        }
    }

    @Operation(summary = "查询用户详情")
    @GetMapping("/{id}")
    public R<UserVO> get(@PathVariable Long id,
                         @RequestParam(required = false, defaultValue = "false") boolean unmasked) {
        return R.ok(userService.get(SecurityUtils.currentTenantId(), id, unmasked));
    }

    @Operation(summary = "更新用户")
    @PutMapping("/{id}")
    public R<Void> update(@PathVariable Long id, @Valid @RequestBody UserUpdateRequest request) {
        userService.update(SecurityUtils.currentTenantId(), id, request);
        return R.ok();
    }

    @Operation(summary = "删除用户（软删除），force=false 时要求用户已离职")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id,
                          @RequestParam(required = false, defaultValue = "false") boolean force,
                          @RequestParam(required = false) String reason) {
        userService.delete(SecurityUtils.currentTenantId(), id, force, reason);
        return R.ok();
    }

    @Operation(summary = "用户生命周期流转：PENDING_ACTIVATION/ACTIVE/SUSPENDED/OFFBOARDED")
    @PostMapping("/{id}/status")
    public R<Void> changeStatus(@PathVariable Long id, @Valid @RequestBody StatusChangeRequest request) {
        userService.changeStatus(SecurityUtils.currentTenantId(), id, request.getStatus(),
                request.getReason(), SecurityUtils.currentUsername());
        return R.ok();
    }

    @Operation(summary = "解除账号锁定")
    @PostMapping("/{id}/unlock")
    public R<Void> unlock(@PathVariable Long id) {
        userService.unlock(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }

    @Operation(summary = "管理员重置口令，未指定新口令时自动生成并返回")
    @PostMapping("/{id}/reset-password")
    public R<String> resetPassword(@PathVariable Long id,
                                   @Valid @RequestBody AdminPasswordResetRequest request) {
        String generated = passwordService.adminResetPassword(SecurityUtils.currentTenantId(), id,
                request.getNewPassword(), !Boolean.FALSE.equals(request.getMustChange()),
                SecurityUtils.currentUsername(), request.getReason());
        return R.ok(generated, generated == null ? "口令已重置" : "口令已重置，请通过安全渠道告知用户");
    }

    @Operation(summary = "查询用户的组织关系")
    @GetMapping("/{id}/orgs")
    public R<List<Long>> orgs(@PathVariable Long id) {
        return R.ok(userService.orgIdsOf(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "全量覆盖用户的组织关系")
    @PutMapping("/{id}/orgs")
    public R<Void> bindOrgs(@PathVariable Long id, @Valid @RequestBody UserOrgBindRequest request) {
        userService.replaceOrgs(SecurityUtils.currentTenantId(), id, request.getOrgIds(), request.getPrimaryOrgId());
        return R.ok();
    }
}

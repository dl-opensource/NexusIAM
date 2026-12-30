package com.nexusiam.app.controller;

import com.nexusiam.app.dto.SigningKeyGenerateRequest;
import com.nexusiam.app.dto.SigningKeyQuery;
import com.nexusiam.app.dto.SigningKeyRotateRequest;
import com.nexusiam.app.service.SigningKeyService;
import com.nexusiam.app.vo.SigningKeyVO;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@Tag(name = "签名密钥", description = "RSA/EC/SM2 签名密钥的生成、激活、轮换与吊销")
@RestController
@RequestMapping("/api/v1/keys")
@RequiredArgsConstructor
public class SigningKeyController {

    private static final String PERMISSION = "key:write";
    // 轮换与吊销不能复用 PERMISSION：过滤链对 POST /keys/rotate 单列了 key:rotate，
    // 对 DELETE /keys/{id} 按前缀推出 key:delete。两层要不同的码就变成「与」门禁——
    // 只拿到 key:rotate 的人过了过滤链却在这里被打回，只拿到 key:delete 的人反过来在过滤链就被挡。
    // 生成与激活确实由前缀推成 key:write，因此继续用 PERMISSION
    private static final String PERMISSION_ROTATE = "key:rotate";
    private static final String PERMISSION_DELETE = "key:delete";

    private final SigningKeyService signingKeyService;

    @Operation(summary = "分页查询签名密钥（只返回公钥与元数据）")
    @GetMapping
    public R<PageResult<SigningKeyVO>> page(SigningKeyQuery query) {
        return R.ok(signingKeyService.page(query));
    }

    @Operation(summary = "生成密钥：RSA2048/RSA4096/EC-P256/EC-P384/SM2，生成后为 PENDING，需激活才参与签发")
    @PostMapping
    public R<SigningKeyVO> generate(@Valid @RequestBody SigningKeyGenerateRequest request) {
        SecurityUtils.requirePermission(PERMISSION);
        return R.ok(signingKeyService.generate(request));
    }

    @Operation(summary = "激活密钥，同组原 ACTIVE 密钥降级为 RETIRED 并保留验签宽限期")
    @PostMapping("/{id}/activate")
    public R<SigningKeyVO> activate(@PathVariable Long id) {
        SecurityUtils.requirePermission(PERMISSION);
        return R.ok(signingKeyService.activate(id));
    }

    @Operation(summary = "轮换密钥：生成新密钥并立即激活")
    @PostMapping("/rotate")
    public R<SigningKeyVO> rotate(@Valid @RequestBody SigningKeyRotateRequest request) {
        SecurityUtils.requirePermission(PERMISSION_ROTATE);
        return R.ok(signingKeyService.rotate(request));
    }

    @Operation(summary = "吊销密钥，吊销后不再出现在任何验签集合与 JWKS 中")
    @DeleteMapping("/{id}")
    public R<Void> revoke(@PathVariable Long id) {
        SecurityUtils.requirePermission(PERMISSION_DELETE);
        signingKeyService.revoke(id);
        return R.ok();
    }
}

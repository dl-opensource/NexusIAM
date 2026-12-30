package com.nexusiam.app.controller;

import com.nexusiam.app.key.JwkSourceFactory;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.util.Map;

/**
 * JWKS 公开端点：匿名可访问，只输出公钥。
 * 租户由请求域名/上下文解析（TenantResolveFilter），不接受调用方指定，避免跨租户枚举。
 */
@Tag(name = "公钥发布", description = "RFC 7517 JWKS 端点，含国密 SM2 公钥条目")
@RestController
@RequestMapping("/api/v1/keys")
@RequiredArgsConstructor
public class JwksController {

    private final JwkSourceFactory jwkSourceFactory;

    @Operation(summary = "获取当前租户可用的公钥集合（JWKS）")
    @GetMapping(value = "/jwks", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, Object>> jwks() {
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_JSON)
                .cacheControl(CacheControl.maxAge(Duration.ofMinutes(10)).cachePublic())
                .body(jwkSourceFactory.jwkSet(null));
    }
}

package com.nexusiam.auth.spi;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;

/**
 * 签名密钥源端口。由应用/密钥模块实现，向 Spring Authorization Server 提供 JWKSource。
 * 无实现时安全层会退化为临时密钥，保证服务始终可启动。
 */
public interface JwkSourceProvider {

    JWKSource<SecurityContext> jwkSource();
}

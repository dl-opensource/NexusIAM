package com.nexusiam.sync.spi;

import java.util.Optional;

/**
 * 外部目录口令校验端口：本平台登录页第一因子口令的另一个后端。
 *
 * <p>与 {@code UserDirectoryPort} / {@code MfaPort} 同一手法——端口放在能力提供方模块的
 * {@code spi} 包，调用方（auth）只依赖接口，不 import sync 的实现类。</p>
 *
 * <p>这<b>不是</b>浏览器联邦登录：LDAP 没有重定向语义，{@code ProviderRegistry} 的
 * UNSUPPORTED 表依旧成立。这里校验的是用户在本平台登录页输入的用户名 + 域口令。</p>
 */
public interface DirectoryPasswordPort {

    /**
     * 校验通过时返回命中的身份源；开关未开、无绑定、bind 未通过或目录不可用一律返回空。
     *
     * <p>空即认证失败（fail-closed）。实现不得把凭据或连接配置带进异常文本与日志，
     * 调用方也不得把「端口缺席 / 抛异常」当成放行方向。</p>
     */
    Optional<VerifiedSource> verify(long tenantId, Long userId, String username, String email, String password);

    /** 口令由哪个身份源校验通过，仅供审计 detail 与日志，不含任何凭据。 */
    record VerifiedSource(Long sourceId, String sourceType) {
    }
}
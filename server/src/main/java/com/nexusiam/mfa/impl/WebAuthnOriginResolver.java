package com.nexusiam.mfa.impl;

import com.nexusiam.common.tenant.TenantResolver;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;

/**
 * 本次 WebAuthn 仪式所在浏览器的 Origin，用于 {@code ServerProperty} 的来源校验。
 *
 * <p>允许集合不能只含 {@code nexusiam.base-url}。多租户按子域分入口
 * （{@code {租户编码}.{基域}}）时，浏览器提交的 origin 是
 * {@code https://sxu.iam.example.com}，与基址 {@code https://iam.example.com} 不相等，
 * webauthn4j 在注册与认证两侧均报「origin doesn't match any of the preconfigured server origin」，
 * 与部署文档「rp-id 设为父域后租户子域同样可用 Passkey」的约定不一致。</p>
 *
 * <p>取请求上下文而非新增形参：注册（{@code MfaSelfServiceController}）与认证
 * （{@code MfaPortImpl}，登录链路上作为第二因子）是两条独立入口，改为透传 Origin
 * 需要修改 {@code MfaPort} 的接口契约与登录编排。两条路径都在同步的请求线程中执行，
 * 没有异步/响应式分支，{@code RequestContextHolder} 取到的即发起本次仪式的请求。
 * 取不到请求（例如非 Web 线程调用）时返回 null，行为退回仅按配置校验。</p>
 *
 * <p><b>两道校验，缺一不可：</b></p>
 * <ol>
 *   <li><b>必须在依赖域之下</b>：origin 的 host 等于 rpId 或是其子域。这是 WebAuthn 自身的规则
 *       （凭据只在 rpId 与其子域可用），放行域外 origin 既无效，也会掩盖配置错误。</li>
 *   <li><b>必须是本部署实际服务的主机</b>：等于 {@code nexusiam.base-url} 的 host，或能解析到某个租户
 *       （已登记的租户域名、或 {@code {编码}.{受信任后缀}}）。判定直接复用 {@link TenantResolver}，
 *       不在此处另写一份域名归属规则，避免形成与登录入口判定不一致的第二套口径。</li>
 * </ol>
 *
 * <p>两条都不满足时只记录一条告警并忽略该 Origin，校验随后按原有配置继续。
 * 本类只把原本合法的 Origin 加入允许集合，不放宽任何既有边界。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class WebAuthnOriginResolver {

    private final TenantResolver tenantResolver;

    @Value("${nexusiam.base-url:}")
    private String baseUrl;

    /**
     * @param rpId 本次仪式使用的依赖域（已按配置或基址推导好）
     * @return 可加入允许集合的 origin 字符串（{@code scheme://host[:port]}）；不适格时返回 {@code null}
     */
    public String resolve(String rpId) {
        HttpServletRequest request = currentRequest();
        if (request == null) {
            return null;
        }
        // Origin 头在 fetch/XHR 的非 GET 请求上一定存在；Referer 只作为代理改写或旧浏览器下的兜底
        URI origin = originOf(request.getHeader("Origin"));
        if (origin == null) {
            origin = originOf(request.getHeader("Referer"));
        }
        if (origin == null) {
            return null;
        }
        String host = origin.getHost() == null ? null : origin.getHost().toLowerCase(Locale.ROOT);
        if (host == null) {
            return null;
        }
        if (!underRpId(host, rpId)) {
            log.warn("WebAuthn origin {} 不在依赖域 {} 之下，忽略该 Origin（浏览器侧同样不会允许这个组合）",
                    origin, rpId);
            return null;
        }
        if (!servedHere(host)) {
            log.warn("WebAuthn origin {} 的主机既不是访问基址、也解析不到任何租户，忽略该 Origin", origin);
            return null;
        }
        return origin.toString();
    }

    /** host 等于依赖域或是它的子域。大小写与末尾点（FQDN 写法）都已归一。 */
    static boolean underRpId(String host, String rpId) {
        if (host == null || host.isBlank() || rpId == null || rpId.isBlank()) {
            return false;
        }
        String id = rpId.trim().toLowerCase(Locale.ROOT);
        while (id.endsWith(".")) {
            id = id.substring(0, id.length() - 1);
        }
        return !id.isEmpty() && (host.equals(id) || host.endsWith("." + id));
    }

    /**
     * 这个 host 是否由本部署提供服务。基址 host 直接命中；否则交给租户解析
     * （它内部已包含「已登记域名精确匹配」与「{编码}.{受信任后缀} 子域回落」两条规则）。
     */
    private boolean servedHere(String host) {
        String baseHost = hostOf(baseUrl);
        if (baseHost != null && baseHost.equalsIgnoreCase(host)) {
            return true;
        }
        return tenantResolver.resolveByDomain(host).isPresent();
    }

    /** 只保留 scheme + host + port：Origin 的语义即这三段，路径与查询一律丢弃。 */
    private static URI originOf(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        URI parsed;
        try {
            parsed = URI.create(raw.trim());
        } catch (IllegalArgumentException ex) {
            return null;
        }
        String scheme = parsed.getScheme() == null ? null : parsed.getScheme().toLowerCase(Locale.ROOT);
        if (scheme == null || !(scheme.equals("http") || scheme.equals("https")) || parsed.getHost() == null) {
            return null;
        }
        try {
            return new URI(scheme, null, parsed.getHost(), parsed.getPort(), null, null, null);
        } catch (URISyntaxException ex) {
            return null;
        }
    }

    /**
     * 从绝对地址里取 host（小写）；不是 URL 时返回 null。
     * 语义与 {@code TenantResolverImpl#hostOf} 一致——该方法为包内可见的静态方法，
     * 不为一处 URL 解析新增公共 API，但两处判定口径必须相同。
     */
    private static String hostOf(String url) {
        if (url == null || url.isBlank()) {
            return null;
        }
        try {
            String host = URI.create(url.trim()).getHost();
            return host == null ? null : host.toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private static HttpServletRequest currentRequest() {
        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        if (attributes instanceof ServletRequestAttributes servletAttributes) {
            return servletAttributes.getRequest();
        }
        return null;
    }
}

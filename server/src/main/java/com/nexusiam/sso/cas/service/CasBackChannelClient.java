package com.nexusiam.sso.cas.service;

import com.nexusiam.common.util.IpUtils;
import com.nexusiam.sso.cas.entity.CasServiceRecord;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.net.InetAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * CAS 服务端主动外呼的出口：代理认证 pgtUrl 回调与单点登出 back-channel 通知。
 *
 * <p>两处都是 SSRF 高危面，因此统一在这里收口：</p>
 * <ul>
 *   <li>pgtUrl 必须是 HTTPS（可用开关放开，仅供内网联调），且命中服务的 allowed_proxies 白名单</li>
 *   <li>目标主机解析出的每一个地址都不得是环回 / 链路本地 / 私网 / 任意地址 / 组播</li>
 *   <li>禁止跟随重定向，避免用一次 302 把请求带进内网</li>
 *   <li>连接与响应都有超时上限，外呼失败不阻塞主流程</li>
 * </ul>
 *
 * <p>残留风险：解析校验与实际连接之间理论上存在 DNS 重绑定的时间窗。要彻底消除需要
 * 把连接固定到已校验的 IP 上，而那样会破坏 HTTPS 的 SNI 与证书校验，因此这里采用
 * 「请求前即时解析校验 + 禁止重定向 + 短超时」的组合，与主流 CAS 服务端一致。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CasBackChannelClient {

    /** 外呼目标是否可接受。acceptable=false 时 reason 说明原因，对应 INVALID_PROXY_CALLBACK。 */
    public record Decision(boolean acceptable, String reason) {

        public static Decision ok() {
            return new Decision(true, null);
        }

        public static Decision reject(String reason) {
            return new Decision(false, reason);
        }
    }

    private static final int RUNTIME_REGEX_BUDGET = 1_000_000;

    private final CasServiceRegistry casServiceRegistry;

    @Value("${nexusiam.cas.allow-insecure-pgt-url:false}")
    private boolean allowInsecurePgtUrl = false;

    @Value("${nexusiam.cas.callback-connect-timeout-millis:3000}")
    private long connectTimeoutMillis = 3000L;

    @Value("${nexusiam.cas.callback-read-timeout-millis:5000}")
    private long readTimeoutMillis = 5000L;

    /**
     * 共享的 HttpClient。每次外呼都新建一个 HttpClient 会连带新建选择器线程与连接池，
     * 单点登出扇出到多个服务时会造成线程与内存浪费，因此这里全实例复用一个，
     * 由超时上限（连接 + 每请求 timeout）来约束并发行为。
     */
    private volatile HttpClient httpClient;

    /**
     * pgtUrl 准入校验：HTTPS + 白名单 + 非内网地址。任一条不满足都必须回 INVALID_PROXY_CALLBACK。
     */
    public Decision checkProxyCallbackUrl(CasServiceRecord record, String pgtUrl) {
        if (pgtUrl == null || pgtUrl.isBlank()) {
            return Decision.reject("pgtUrl 为空");
        }
        String url = pgtUrl.trim();
        if (url.length() > 512) {
            return Decision.reject("pgtUrl 超过 512 字符");
        }
        URI uri;
        try {
            uri = new URI(url);
        } catch (Exception e) {
            return Decision.reject("pgtUrl 不是合法 URL: " + e.getMessage());
        }
        if (!uri.isAbsolute()) {
            return Decision.reject("pgtUrl 必须是绝对 URL");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme)) {
            if (!allowInsecurePgtUrl || !"http".equals(scheme)) {
                return Decision.reject("pgtUrl 协议必须是 https，当前为 " + scheme);
            }
            log.warn("CAS 代理回调使用了非 HTTPS 地址（allow-insecure-pgt-url 已开启）: {}", url);
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            return Decision.reject("pgtUrl 缺少主机名");
        }
        Decision whitelist = checkWhitelist(record, url);
        if (!whitelist.acceptable()) {
            return whitelist;
        }
        return checkNotInternal(host);
    }

    private Decision checkWhitelist(CasServiceRecord record, String url) {
        List<String> entries = casServiceRegistry.allowedProxies(record);
        if (entries.isEmpty()) {
            return Decision.reject("该服务未配置任何允许的 pgtUrl，代理认证已被禁用");
        }
        for (String entry : entries) {
            if (entry == null || entry.isBlank()) {
                continue;
            }
            String trimmed = entry.trim();
            if (trimmed.startsWith(CasServiceRegistry.PROXY_REGEX_PREFIX)) {
                String regex = trimmed.substring(CasServiceRegistry.PROXY_REGEX_PREFIX.length());
                try {
                    if (CasServiceRegistry.matchesWithBudget(Pattern.compile(regex), url, RUNTIME_REGEX_BUDGET)) {
                        return Decision.ok();
                    }
                } catch (PatternSyntaxException e) {
                    log.warn("allowed_proxies 正则非法，已跳过: {}", e.getMessage());
                } catch (CasServiceRegistry.ReDoSBudgetExceededException e) {
                    log.warn("allowed_proxies 正则回溯超预算，已跳过: {}", regex);
                }
                continue;
            }
            if (url.equals(trimmed) || isPrefixAtBoundary(url, trimmed)) {
                return Decision.ok();
            }
        }
        return Decision.reject("pgtUrl 不在该服务的 allowed_proxies 白名单内");
    }

    /** 前缀匹配必须落在路径边界上，避免 https://p.example/cb 命中 https://p.example/cb.evil/x。 */
    private static boolean isPrefixAtBoundary(String url, String prefix) {
        if (!url.startsWith(prefix) || url.length() == prefix.length()) {
            return false;
        }
        char next = url.charAt(prefix.length());
        return next == '/' || next == '?' || next == '#';
    }

    /** 解析目标主机，任何一个地址落在内网/环回都拒绝。 */
    private Decision checkNotInternal(String host) {
        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(host);
        } catch (Exception e) {
            return Decision.reject("pgtUrl 主机无法解析: " + host);
        }
        if (addresses.length == 0) {
            return Decision.reject("pgtUrl 主机无法解析: " + host);
        }
        for (InetAddress address : addresses) {
            if (address.isLoopbackAddress() || address.isLinkLocalAddress()
                    || address.isSiteLocalAddress() || address.isAnyLocalAddress()
                    || address.isMulticastAddress()) {
                return Decision.reject("pgtUrl 解析到内网/环回地址，已拒绝外呼: " + host);
            }
            if (IpUtils.isPrivate(address.getHostAddress())) {
                return Decision.reject("pgtUrl 解析到私网地址，已拒绝外呼: " + host);
            }
        }
        return Decision.ok();
    }

    /**
     * 代理授权票据回调：GET {@code pgtUrl?pgtId=...&pgtIou=...}，2xx 视为成功。
     * 失败只返回 false，不抛异常——规范要求回调失败时仍然签发 ST，只是不发 PGT。
     */
    public boolean deliverProxyGrantingTicket(String pgtUrl, String pgtId, String pgtIou) {
        String separator = pgtUrl.contains("?") ? "&" : "?";
        String target = pgtUrl + separator
                + "pgtId=" + urlEncode(pgtId)
                + "&pgtIou=" + urlEncode(pgtIou);
        try {
            HttpResponse<String> response = send(target, null);
            int status = response.statusCode();
            if (status >= 200 && status < 300) {
                return true;
            }
            log.warn("CAS 代理回调返回非 2xx: status={}, pgtUrl={}", status, pgtUrl);
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.warn("CAS 代理回调被中断: pgtUrl={}", pgtUrl);
            return false;
        } catch (Exception e) {
            log.warn("CAS 代理回调失败: pgtUrl={}, err={}", pgtUrl, e.getMessage());
            return false;
        }
    }

    /**
     * 单点登出 back-channel：POST 表单 {@code logoutRequest=<samlp:LogoutRequest>}。
     * CAS 的 SLO 就是用 SAML 报文承载的。失败由调用方记 warn + 审计，不阻塞登出。
     */
    public boolean deliverLogoutRequest(String logoutUrl, String logoutRequest) {
        if (logoutUrl == null || logoutUrl.isBlank()) {
            return false;
        }
        String url = logoutUrl.trim();
        Decision decision = checkNotInternalHostOf(url);
        if (!decision.acceptable()) {
            log.warn("CAS 登出回调地址未通过内网校验，已跳过: url={}, reason={}", url, decision.reason());
            return false;
        }
        try {
            String body = "logoutRequest=" + urlEncode(logoutRequest);
            HttpResponse<String> response = send(url, body);
            int status = response.statusCode();
            if (status >= 200 && status < 300) {
                return true;
            }
            log.warn("CAS 登出回调返回非 2xx: status={}, url={}", status, url);
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.warn("CAS 登出回调被中断: url={}", url);
            return false;
        } catch (Exception e) {
            log.warn("CAS 登出回调失败: url={}, err={}", url, e.getMessage());
            return false;
        }
    }

    /** 登出回调地址来自管理员配置，仍按不可信目标处理：http/https + 非内网。 */
    private Decision checkNotInternalHostOf(String url) {
        URI uri;
        try {
            uri = new URI(url);
        } catch (Exception e) {
            return Decision.reject("不是合法 URL: " + e.getMessage());
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme) && !"http".equals(scheme)) {
            return Decision.reject("协议必须是 http 或 https，当前为 " + scheme);
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            return Decision.reject("缺少主机名");
        }
        return checkNotInternal(host);
    }

    /** 双检锁惰性构建共享 HttpClient；构建本身无副作用，可安全重复执行。 */
    private HttpClient client() {
        HttpClient local = httpClient;
        if (local == null) {
            synchronized (this) {
                local = httpClient;
                if (local == null) {
                    local = HttpClient.newBuilder()
                            .connectTimeout(Duration.ofMillis(Math.max(500L, connectTimeoutMillis)))
                            .followRedirects(HttpClient.Redirect.NEVER)
                            .build();
                    httpClient = local;
                }
            }
        }
        return local;
    }

    private HttpResponse<String> send(String url, String formBody) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofMillis(Math.max(500L, readTimeoutMillis)));
        if (formBody == null) {
            builder.GET();
        } else {
            builder.header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(formBody, StandardCharsets.UTF_8));
        }
        return client().send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private static String urlEncode(String value) {
        return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8);
    }
}

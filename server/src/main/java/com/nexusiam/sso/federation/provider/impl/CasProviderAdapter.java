package com.nexusiam.sso.federation.provider.impl;

import com.nexusiam.sso.federation.provider.AbstractProviderAdapter;
import com.nexusiam.sso.federation.provider.AuthorizePlan;
import com.nexusiam.sso.federation.provider.FederationHttpClient;
import com.nexusiam.sso.federation.provider.FederationHttpResponse;
import com.nexusiam.sso.federation.provider.ProviderCallbackContext;
import com.nexusiam.sso.federation.provider.ProviderConfig;
import com.nexusiam.sso.federation.provider.ProviderException;
import com.nexusiam.sso.federation.provider.ProviderUserInfo;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.sso.federation.vo.ProviderFieldSpec;
import com.nexusiam.sso.federation.vo.UpstreamTestResultVO;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 上游 CAS 服务端登录（NexusIAM 作为 CAS 客户端 / 代理方）。
 *
 * <p>CAS 与 OAuth2 的结构差异必须显式处理：</p>
 * <ol>
 *   <li>没有 {@code state} 参数。这里把 state 编进 {@code service} 查询串，
 *       CAS 回调时会在其后追加 {@code &ticket=}，两者都能从 query 里读到；</li>
 *   <li>票据校验时传的 {@code service} 必须与 {@code /login} 时<b>逐字节一致</b>，
 *       否则 CAS 返回 {@code INVALID_SERVICE}。因此两处共用同一个构造方法；</li>
 *   <li>校验端点用 {@code format=JSON}，返回
 *       {@code {"serviceResponse":{"authenticationSuccess":{"user":..,"attributes":{..}}}}}
 *       或 {@code authenticationFailure}。CAS 的单值属性有时是字符串、有时是单元素数组，
 *       两种都要能吃。</li>
 * </ol>
 *
 * <p>CAS 协议本身不涉及 client_id/secret（票据校验靠 service 白名单），
 * 因此这类上游的「凭据自检」实际是协议连通性自检。</p>
 */
@Slf4j
@Component
public class CasProviderAdapter extends AbstractProviderAdapter {

    private static final String DEFAULT_LOGIN_PATH = "/login";
    private static final String DEFAULT_VALIDATE_PATH = "/p3/serviceValidate";

    public CasProviderAdapter(FederationHttpClient http) {
        super(http);
    }

    @Override
    public String type() {
        return "CAS";
    }

    @Override
    protected String defaultScope() {
        return "";
    }

    /** 上游是 CAS 时，端点由管理员配置，域名不受本模块控制，一律按自定义端点做 SSRF 校验。 */
    @Override
    protected boolean builtInEndpoints() {
        return false;
    }

    private String serverUrl(ProviderConfig config) {
        return ProviderConfig.trimSlash(config.require("serverUrl"));
    }

    private String loginUrl(ProviderConfig config) {
        return serverUrl(config) + config.str("loginPath", DEFAULT_LOGIN_PATH);
    }

    private String validateUrl(ProviderConfig config) {
        return serverUrl(config) + config.str("validatePath", DEFAULT_VALIDATE_PATH);
    }

    /**
     * 构造 {@code service} 值。
     *
     * <p>/login 与 /serviceValidate 必须用同一个值，因此只此一处实现。</p>
     */
    private String serviceUrl(ProviderConfig config, String redirectUri, String state) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("state", state);
        String extra = config.str("extraServiceParams");
        if (extra != null && !extra.isBlank()) {
            for (String pair : extra.split("&")) {
                int eq = pair.indexOf('=');
                if (eq > 0) {
                    params.putIfAbsent(pair.substring(0, eq).trim(), pair.substring(eq + 1).trim());
                }
            }
        }
        return FederationHttpClient.withQuery(redirectUri, params);
    }

    @Override
    public AuthorizePlan planAuthorize(ProviderConfig config, String redirectUri, String state, String nonce) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("service", serviceUrl(config, redirectUri, state));
        if (config.bool("renew", false)) {
            params.put("renew", "true");
        }
        if (config.bool("gateway", false)) {
            params.put("gateway", "true");
        }
        return AuthorizePlan.of(FederationHttpClient.withQuery(loginUrl(config), params));
    }

    @Override
    public ProviderUserInfo authenticate(ProviderConfig config, ProviderCallbackContext context) {
        String ticket = context.getTicket() != null ? context.getTicket() : context.getAuthorizationCode();
        if (ticket == null || ticket.isBlank()) {
            throw new ProviderException("CAS 回调中没有 ticket 参数");
        }
        String service = serviceUrl(config, context.getRedirectUri(), context.getState());
        Map<String, String> params = new LinkedHashMap<>();
        params.put("ticket", ticket);
        params.put("service", service);
        params.put("format", "JSON");
        String url = FederationHttpClient.withQuery(validateUrl(config), params);
        // 服务票据是一次性的，重放会得到 INVALID_TICKET，绝不重试
        FederationHttpResponse response = http.getOnce(url, jsonAcceptHeaders(), false);
        if (!response.is2xx()) {
            throw new ProviderException("CAS 票据校验请求失败，HTTP " + response.status(),
                    response.status(), response.snippet(), response.endpoint());
        }
        Map<String, Object> body = response.json();
        Map<String, Object> serviceResponse = asMap(body.get("serviceResponse"));
        if (serviceResponse == null) {
            throw new ProviderException("CAS 响应中缺少 serviceResponse 节点: " + response.snippet(),
                    response.status(), response.snippet(), response.endpoint());
        }
        Map<String, Object> failure = asMap(serviceResponse.get("authenticationFailure"));
        if (failure != null) {
            String code = FederationHttpResponse.pick(failure, "code");
            String description = FederationHttpResponse.pick(failure, "description");
            throw new ProviderException("CAS 拒绝票据" + (code == null ? "" : "（" + code + "）")
                            + (description == null ? "" : ": " + description.trim()),
                    response.status(), code + (description == null ? "" : " " + description.trim()),
                    response.endpoint());
        }
        Map<String, Object> success = asMap(serviceResponse.get("authenticationSuccess"));
        if (success == null) {
            throw new ProviderException("CAS 响应中既无 authenticationSuccess 也无 authenticationFailure: "
                    + response.snippet(), response.status(), response.snippet(), response.endpoint());
        }
        String principal = FederationHttpResponse.pick(success, "user");
        if (principal == null) {
            throw new ProviderException("CAS 认证成功响应中缺少 user（主体标识）: " + response.snippet(),
                    response.status(), response.snippet(), response.endpoint());
        }
        Map<String, Object> claims = new LinkedHashMap<>();
        Map<String, Object> attributes = asMap(success.get("attributes"));
        if (attributes != null) {
            // CAS 的单值属性可能是字符串，也可能是单元素数组，统一拍平
            attributes.forEach((key, value) -> claims.put(key, flatten(value)));
        }
        claims.put("user", principal);

        ProviderUserInfo info = mapGenericUser(claims);
        info.setExternalId(principal);
        info.setUsername(principal);
        if (info.getDisplayName() == null) {
            info.setDisplayName(principal);
        }
        // CAS 服务端不声明邮箱验证状态，除非管理员在 attribute_mapping 里显式映射了
        // emailVerified 对应的属性；这里保守地按未验证处理
        info.setEmailVerified(boolClaim(claims, "email_verified", "emailVerified"));
        return info;
    }

    private Object flatten(Object value) {
        if (value instanceof List<?> list && list.size() == 1) {
            return list.get(0);
        }
        return value;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> asMap(Object value) {
        return value instanceof Map<?, ?> map ? (Map<String, Object>) map : null;
    }

    @Override
    public UpstreamTestResultVO verify(ProviderConfig config) {
        long startedAt = System.currentTimeMillis();
        List<UpstreamTestResultVO.Step> steps = new ArrayList<>();
        String validateUrl = validateUrl(config);
        try {
            // 用一个必然无效的服务票据去校验：CAS 服务端会返回
            // authenticationFailure(INVALID_TICKET)，这恰好证明地址正确且协议可用
            Map<String, String> params = new LinkedHashMap<>();
            params.put("ticket", "ST-0000000-nexusiam-probe");
            params.put("service", config.str("probeService", "https://nexusiam.invalid/sso/probe"));
            params.put("format", "JSON");
            FederationHttpResponse response = http.getOnce(
                    FederationHttpClient.withQuery(validateUrl, params), jsonAcceptHeaders(), false);
            boolean speaksCas = false;
            String detail = response.snippet();
            if (response.is2xx() || response.status() == 400) {
                try {
                    Map<String, Object> body = response.json();
                    Map<String, Object> serviceResponse = asMap(body.get("serviceResponse"));
                    if (serviceResponse != null) {
                        speaksCas = serviceResponse.containsKey("authenticationFailure")
                                || serviceResponse.containsKey("authenticationSuccess");
                        Map<String, Object> failure = asMap(serviceResponse.get("authenticationFailure"));
                        if (failure != null) {
                            detail = FederationHttpResponse.pick(failure, "code") + " "
                                    + FederationHttpResponse.pick(failure, "description");
                        }
                    }
                } catch (ProviderException e) {
                    log.warn("[federation] CAS 自检响应不是 JSON: {}", e.getMessage());
                }
            }
            steps.add(step("票据校验端点探测", speaksCas, response.latencyMs(), response.endpoint(),
                    response.status(), detail));
            if (speaksCas) {
                Map<String, Object> info = new LinkedHashMap<>();
                info.put("serverUrl", serverUrl(config));
                info.put("loginUrl", loginUrl(config));
                info.put("validateUrl", validateUrl);
                info.put("protocolResponse", detail);
                return ok(startedAt, validateUrl,
                        "CAS 服务端可达且协议正常：对无效票据返回了标准的 serviceResponse 失败结构（"
                                + detail + "），这正是探测所期望的结果", info, steps);
            }
            return failed(startedAt, validateUrl,
                    "CAS 服务端没有返回可识别的 serviceResponse 结构。请检查 serverUrl 与 validatePath"
                            + "（CAS 3.x 用 /p3/serviceValidate，2.x 用 /serviceValidate）",
                    response.status(), detail, steps);
        } catch (ProviderException e) {
            log.warn("[federation] CAS 自检失败: {}", e.getMessage());
            steps.add(step("自检中断", false, System.currentTimeMillis() - startedAt,
                    e.getEndpoint() == null ? validateUrl : e.getEndpoint(), e.getUpstreamStatus(),
                    e.getMessage()));
            return failed(startedAt, e, steps);
        }
    }

    @Override
    public ProviderCatalogVO catalog() {
        List<ProviderFieldSpec> fields = new ArrayList<>();
        fields.add(text("serverUrl", "CAS 服务端地址", true, "https://cas.example.com/cas",
                "不含末尾斜杠；内网地址需运维开启 nexusiam.federation.allow-private-endpoints"));
        fields.add(text("loginPath", "登录路径", false, DEFAULT_LOGIN_PATH, "CAS 默认 /login"));
        fields.add(text("validatePath", "票据校验路径", false, DEFAULT_VALIDATE_PATH,
                "CAS 3.x 用 /p3/serviceValidate（能返回属性），2.x 用 /serviceValidate"));
        fields.add(text("probeService", "自检用 service 值", false,
                "https://iam.example.com/sso/upstream/cas/callback",
                "必须已在 CAS 的 service 白名单里，否则自检会返回 INVALID_SERVICE"));
        fields.add(text("extraServiceParams", "附加 service 查询参数", false, "theme=nexusiam",
                "形如 a=1&b=2，会拼进 service URL"));
        fields.add(ProviderFieldSpec.builder()
                .name("renew").label("强制重新认证 renew").widget("switch").required(false)
                .defaultValue("false").help("true 表示忽略上游已有的单点登录会话").build());
        fields.add(ProviderFieldSpec.builder()
                .name("gateway").label("静默尝试 gateway").widget("switch").required(false)
                .defaultValue("false").help("true 表示上游没有会话时直接返回而不弹登录页").build());
        return catalogBuilder("CAS（上游）", "STANDARD",
                "以 CAS 客户端身份对接上游 CAS 服务端：/login 跳转 + /p3/serviceValidate 票据校验")
                .fields(fields)
                .authorizeEndpointSample("{serverUrl}/login?service={回调地址}?state=...")
                .defaultButtonText("统一身份认证")
                .build();
    }
}

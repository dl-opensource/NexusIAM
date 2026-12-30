package com.nexusiam.app.provisioning;

import com.nexusiam.common.util.JsonUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.util.UriUtils;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * 向下游 SCIM 2.0 端点推送账号的唯一出站实现。
 *
 * <p><b>幂等是第一属性。</b>重试是常态调用方，每个动作都先按 {@code matchAttribute} 查重：
 * 查到就改，查不到才建；删除时对方回 404 视为已完成。缺这一层时，
 * 「POST 成功但响应超时」会在重试时建出第二个账号，而第三方 SaaS 里的重复账号不可自动修复。</p>
 *
 * <p><b>凭据只进请求头。</b>{@link ProvisioningConfig#authHeaderValue()} 的明文不出现在任何返回值、
 * 日志或投递台账里；台账的 {@code request_url} 是下游地址，不含 query 里的令牌
 * （SCIM 鉴权不走 query）。</p>
 *
 * <p><b>不做私网地址阻断</b>，与 {@code WebhookDispatcher} 同一口径：目标地址由租户管理员填写，
 * 指向企业内部系统（AD 桥、内网 CRM）是常见部署。因此 {@code app:write} 实际带有
 * 「让服务器向该地址发请求」的能力，需在权限授予时按此理解，
 * 而不是靠一个多数部署都要关掉的开关。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ScimProvisioningClient {

    private static final MediaType SCIM_JSON = MediaType.parseMediaType("application/scim+json");
    private static final int MAX_BODY = 4000;

    private final AppProvisioningProperties properties;

    /**
     * 一次出站的结果。{@code success} 只表示「下游状态已经与期望一致」，
     * 包括「本来就不存在，无需创建/删除」这类空操作。
     *
     * <p>{@code method} 是实际发出的动词（{@code POST}/{@code PUT}/{@code DELETE}），台账必须记录：
     * 排查重复账号时首先要确定那次是 POST 还是 PUT。</p>
     */
    public record Outcome(boolean success, int status, String method, String remoteId, String body, String error) {

        static Outcome ok(String method, int status, String remoteId, String body) {
            return new Outcome(true, status, method, remoteId, body, null);
        }

        static Outcome fail(String method, int status, String body, String error) {
            return new Outcome(false, status, method, null, body, error);
        }

        static Outcome transport(String method, String error) {
            return new Outcome(false, 0, method, null, null, error);
        }
    }

    // ============================== 三个动作 ==============================

    /**
     * 让下游的账号与载荷一致。
     *
     * @param knownRemoteId 台账里记着的下游 id（上次成功时留下的）。非空就直接 {@code PUT}，
     *                      省掉一次查重；对方回 404 说明那边删过号，回落到按属性查重。
     */
    public Outcome upsert(ProvisioningConfig config, String matchAttribute, String matchValue,
                          String payload, String knownRemoteId) {
        String base = config.usersUrl();
        if (hasText(knownRemoteId)) {
            Outcome put = put(base, knownRemoteId, payload, config);
            if (put.status() != 404) {
                return put;
            }
            log.debug("下游已无 resource {}，回落到按 {} 查重", knownRemoteId, matchAttribute);
        }
        String remoteId = resolve(base, matchAttribute, matchValue, config);
        if (remoteId != null) {
            return put(base, remoteId, payload, config);
        }
        Outcome created = post(base, payload, config);
        if (created.status() == 409) {
            // 并发或按别的属性撞了唯一约束：再查一次，查得到就改成更新
            String existing = resolve(base, matchAttribute, matchValue, config);
            if (existing != null) {
                return put(base, existing, payload, config);
            }
            return Outcome.fail("POST", 409, created.body(),
                    "下游已存在同 " + matchAttribute + " 或同 userName 的账号，但按 " + matchAttribute
                            + " 查不到它。请确认开通参数里的 matchAttribute 与下游实际的唯一键一致");
        }
        return created;
    }

    /**
     * 把下游账号置为 {@code active=false}。
     *
     * <p>下游查不到这个人时<b>不建号</b>：从一个从未开通过的账号"停用"出一个禁用账号，
     * 除了在对方系统里多一条脏数据没有任何收益。这算成功（下游已经是期望状态）。</p>
     */
    public Outcome deactivate(ProvisioningConfig config, String matchAttribute, String matchValue,
                              String payload, String knownRemoteId) {
        String base = config.usersUrl();
        String remoteId = hasText(knownRemoteId)
                ? knownRemoteId : resolve(base, matchAttribute, matchValue, config);
        if (!hasText(remoteId)) {
            return Outcome.ok("PUT", 200, null, "下游不存在该账号，无需停用");
        }
        Outcome put = put(base, remoteId, payload, config);
        if (put.status() == 404) {
            return Outcome.ok("PUT", 404, remoteId, "下游已无该账号，视为停用完成");
        }
        return put;
    }

    /** 删除下游账号，对方回 404 视为已完成（幂等）。 */
    public Outcome delete(ProvisioningConfig config, String matchAttribute, String matchValue,
                          String knownRemoteId) {
        String base = config.usersUrl();
        String remoteId = hasText(knownRemoteId)
                ? knownRemoteId : resolve(base, matchAttribute, matchValue, config);
        if (!hasText(remoteId)) {
            return Outcome.ok("DELETE", 200, null, "下游不存在该账号，无需删除");
        }
        try {
            int status = client(config).method(HttpMethod.DELETE)
                    .uri(uri(userUrl(base, remoteId)))
                    .headers(headers -> applyAuth(headers, config))
                    .retrieve()
                    .toBodilessEntity()
                    .getStatusCode()
                    .value();
            return Outcome.ok("DELETE", status, remoteId, "已删除");
        } catch (RestClientResponseException e) {
            int status = e.getStatusCode().value();
            if (status == 404) {
                return Outcome.ok("DELETE", 404, remoteId, "下游已无该账号，视为删除完成");
            }
            return Outcome.fail("DELETE", status, truncate(e.getResponseBodyAsString()), describe(status));
        } catch (Exception e) {
            return Outcome.transport("DELETE", transportMessage(e));
        }
    }

    /**
     * 连通性自检：拉一条用户。
     *
     * <p>刻意读 {@code /Users} 而不是 {@code /ServiceProviderConfig}：后者不鉴权也可能返回 200，
     * 「配置能通」就成了假阳性；而真正推送要访问的就是 {@code /Users}，鉴权、路径、内容类型
     * 三个最容易配错的东西都在这一条请求里。</p>
     */
    public Outcome probe(ProvisioningConfig config) {
        try {
            String body = client(config).get()
                    .uri(uri(config.usersUrl() + "?count=1&startIndex=1"))
                    .headers(headers -> {
                        applyAuth(headers, config);
                        headers.setAccept(List.of(SCIM_JSON, MediaType.APPLICATION_JSON));
                    })
                    .retrieve()
                    .body(String.class);
            return Outcome.ok("GET", 200, null, truncate(body));
        } catch (RestClientResponseException e) {
            int status = e.getStatusCode().value();
            return Outcome.fail("GET", status, truncate(e.getResponseBodyAsString()), describe(status));
        } catch (Exception e) {
            return Outcome.transport("GET", transportMessage(e));
        }
    }

    // ============================== 内部实现 ==============================

    /** 按 {@code matchAttribute} 查下游 account id；查不到或下游不支持 filter 时返回 {@code null}。 */
    private String resolve(String base, String matchAttribute, String matchValue, ProvisioningConfig config) {
        String filter = ScimUserPayload.filter(matchAttribute, matchValue);
        String url = base + "?filter=" + UriUtils.encodeQueryParam(filter, StandardCharsets.UTF_8) + "&count=1";
        try {
            String body = client(config).get()
                    .uri(uri(url))
                    .headers(headers -> {
                        applyAuth(headers, config);
                        headers.setAccept(List.of(SCIM_JSON, MediaType.APPLICATION_JSON));
                    })
                    .retrieve()
                    .body(String.class);
            return resourceId(body);
        } catch (RestClientResponseException e) {
            // 400/501：下游不认 filter。此时仍要能建号/改号，所以当作「查不到」继续走，
            // 由随后的 POST 409 兜底 —— 那一步会给出「查重条件对不上」的明确提示。
            log.debug("下游查重失败 status={} filter={}: {}", e.getStatusCode().value(), filter,
                    truncate(e.getResponseBodyAsString()));
            return null;
        } catch (Exception e) {
            log.debug("下游查重异常 filter={}: {}", filter, e.getMessage());
            return null;
        }
    }

    /** 从 SCIM 列表响应里取出第一条 {@code Resources[].id}。 */
    private String resourceId(String body) {
        Map<String, Object> map = JsonUtils.toMap(body);
        if (map == null) {
            return null;
        }
        List<?> resources = asList(map.get("Resources"));
        if (resources == null) {
            resources = asList(map.get("resources"));
        }
        if (resources == null || resources.isEmpty()) {
            return null;
        }
        if (!(resources.get(0) instanceof Map<?, ?> resource)) {
            return null;
        }
        Object id = resource.get("id");
        return id == null || String.valueOf(id).isBlank() ? null : String.valueOf(id);
    }

    private static List<?> asList(Object value) {
        return value instanceof List<?> list ? list : null;
    }

    private Outcome post(String base, String payload, ProvisioningConfig config) {
        try {
            String body = client(config).post()
                    .uri(uri(base))
                    .contentType(SCIM_JSON)
                    .headers(headers -> {
                        applyAuth(headers, config);
                        headers.setAccept(List.of(SCIM_JSON, MediaType.APPLICATION_JSON));
                    })
                    .body(payload)
                    .retrieve()
                    .body(String.class);
            return Outcome.ok("POST", 201, idOf(body), truncate(body));
        } catch (RestClientResponseException e) {
            int status = e.getStatusCode().value();
            return Outcome.fail("POST", status, truncate(e.getResponseBodyAsString()), describe(status));
        } catch (Exception e) {
            return Outcome.transport("POST", transportMessage(e));
        }
    }

    private Outcome put(String base, String remoteId, String payload, ProvisioningConfig config) {
        try {
            String body = client(config).put()
                    .uri(uri(userUrl(base, remoteId)))
                    .contentType(SCIM_JSON)
                    .headers(headers -> {
                        applyAuth(headers, config);
                        headers.setAccept(List.of(SCIM_JSON, MediaType.APPLICATION_JSON));
                    })
                    .body(payload)
                    .retrieve()
                    .body(String.class);
            return Outcome.ok("PUT", 200, remoteId, truncate(body));
        } catch (RestClientResponseException e) {
            int status = e.getStatusCode().value();
            return Outcome.fail("PUT", status, truncate(e.getResponseBodyAsString()), describe(status));
        } catch (Exception e) {
            return Outcome.transport("PUT", transportMessage(e));
        }
    }

    private String idOf(String body) {
        Map<String, Object> map = JsonUtils.toMap(body);
        Object id = map == null ? null : map.get("id");
        return id == null || String.valueOf(id).isBlank() ? null : String.valueOf(id);
    }

    private RestClient client(ProvisioningConfig config) {
        int read = config.timeoutMs() <= 0 ? ProvisioningConfig.DEFAULT_TIMEOUT_MS : config.timeoutMs();
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofMillis(Math.min(properties.getConnectTimeoutMs(), read)));
        factory.setReadTimeout(Duration.ofMillis(read));
        return RestClient.builder().requestFactory(factory).build();
    }

    private void applyAuth(HttpHeaders headers, ProvisioningConfig config) {
        String value = config.authHeaderValue();
        if (value != null) {
            String name = config.authHeaderName() == null || config.authHeaderName().isBlank()
                    ? ProvisioningConfig.DEFAULT_AUTH_HEADER : config.authHeaderName();
            headers.set(name, value);
        }
        headers.set(HttpHeaders.USER_AGENT, "NexusIAM-Provisioning/1.0");
    }

    /** 用 {@code URI} 而不是字符串：RestClient 拿到字符串会当 URI 模板，把已编码好的 {@code %} 再编一次。 */
    private URI uri(String value) {
        return URI.create(value);
    }

    private String userUrl(String base, String remoteId) {
        return base + "/" + UriUtils.encodePathSegment(remoteId, StandardCharsets.UTF_8);
    }

    /** 把状态码翻成能直接照着做的中文，而不是把 401 原样摆给使用者。 */
    private String describe(int status) {
        if (status == 401 || status == 403) {
            return "下游拒绝认证（HTTP " + status + "）：请检查开通参数里的 bearerToken、authHeaderName 与 authScheme";
        }
        if (status == 404) {
            return "下游端点为 404：请确认 endpoint 指向 SCIM 基地址（通常以 /scim/v2 结尾）";
        }
        if (status == 429) {
            return "下游限流（HTTP 429）：已按退避策略重试";
        }
        if (status >= 500) {
            return "下游服务故障（HTTP " + status + "）：将按退避策略重试";
        }
        return "下游返回 HTTP " + status;
    }

    private String transportMessage(Exception e) {
        Throwable root = e;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        String message = root.getMessage();
        return "出站请求失败：" + (message == null || message.isBlank() ? root.getClass().getSimpleName() : message);
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static String truncate(String value) {
        if (value == null) {
            return null;
        }
        return value.length() <= MAX_BODY ? value : value.substring(0, MAX_BODY);
    }
}

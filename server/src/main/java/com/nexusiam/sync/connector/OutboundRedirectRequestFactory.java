package com.nexusiam.sync.connector;

import com.nexusiam.common.security.OutboundRedirects;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.client.ClientHttpRequest;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.http.client.ClientHttpResponse;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;

/**
 * 同步链路的出站传输：自行跟随重定向，并且<b>每一跳都重跑一次地址守卫</b>。
 *
 * <p>为什么必须自行跟随：{@link com.nexusiam.common.security.NoRedirectClientHttpRequestFactory}
 * 关掉了 JDK 的自动跳转，而 {@link SyncEndpointGuard} 只在 {@code baseUrl} / {@code fileUrl} 入口处
 * 校验一次。把 3xx 当普通响应交回会扩大攻击面：上游回一条指向 {@code http://169.254.169.254/} 的
 * {@code Location} 即可绕过守卫，且那一跳不出现在任何日志里。收口方式是让每一跳都重新校验一次。</p>
 *
 * <p>跟随规则本身不在本类：是否跟随、方法与请求体如何变化、跨源是否保留凭据，全在
 * {@link OutboundRedirects}，与联邦链路同一份。</p>
 *
 * <p>为什么实现在 {@link ClientHttpRequestFactory} 这一层而不是连接器层：SCIM / 钉钉 / 飞书 / 企微 /
 * CSV 各自有十几个调用点，把跳转循环写进业务代码即要求每一处都自行实现。放在传输层，
 * 连接器拿到的永远是「最终那一条响应」，状态码处理、JSON 解析、异常包装全部保持原样。</p>
 */
public final class OutboundRedirectRequestFactory implements ClientHttpRequestFactory {

    /** 每一跳都要重跑一次的判定；不允许时抛运行时异常（连接器侧是 fatal 的 {@link ConnectorException}）。 */
    public interface EndpointVerifier {
        void assertAllowed(String url);
    }

    private final ClientHttpRequestFactory delegate;
    private final EndpointVerifier verifier;

    public OutboundRedirectRequestFactory(ClientHttpRequestFactory noRedirectFactory, EndpointVerifier verifier) {
        this.delegate = noRedirectFactory;
        this.verifier = verifier;
    }

    @Override
    public ClientHttpRequest createRequest(URI uri, HttpMethod httpMethod) {
        return new RedirectAwareRequest(delegate, verifier, uri, httpMethod);
    }

    /**
     * 一次逻辑请求：请求头与请求体先缓冲住，跳转时原样（或按规范降级后）重放到下一跳。
     *
     * <p>缓冲是必须的：{@code POST} 的载荷在 {@code getBody()} 上只写一次，而 307/308 要求把它
     * 完整地重放到新地址。好在同步链路的载荷都是几十 KB 以内的 JSON，不值得为它做流式重放。</p>
     */
    private static final class RedirectAwareRequest implements ClientHttpRequest {

        private final ClientHttpRequestFactory transport;
        private final EndpointVerifier verifier;
        private final URI initialUri;
        private final HttpMethod initialMethod;
        private final HttpHeaders headers = new HttpHeaders();
        private final ByteArrayOutputStream bodyBuffer = new ByteArrayOutputStream();

        private RedirectAwareRequest(ClientHttpRequestFactory transport, EndpointVerifier verifier,
                                     URI initialUri, HttpMethod initialMethod) {
            this.transport = transport;
            this.verifier = verifier;
            this.initialUri = initialUri;
            this.initialMethod = initialMethod;
        }

        @Override
        public HttpMethod getMethod() {
            return initialMethod;
        }

        @Override
        public URI getURI() {
            return initialUri;
        }

        @Override
        public HttpHeaders getHeaders() {
            return headers;
        }

        @Override
        public OutputStream getBody() {
            return bodyBuffer;
        }

        @Override
        public ClientHttpResponse execute() throws IOException {
            URI currentUri = initialUri;
            HttpMethod currentMethod = initialMethod;
            HttpHeaders currentHeaders = headers;
            byte[] currentBody = bodyBuffer.toByteArray();
            for (int hop = 0; ; hop++) {
                ClientHttpRequest request = transport.createRequest(currentUri, currentMethod);
                request.getHeaders().putAll(currentHeaders);
                if (currentBody != null && currentBody.length > 0) {
                    request.getBody().write(currentBody);
                }
                ClientHttpResponse response = request.execute();
                int status = response.getStatusCode().value();
                URI next = OutboundRedirects.target(status,
                        response.getHeaders().getFirst(HttpHeaders.LOCATION), currentUri.toString());
                if (next == null) {
                    // 不是跳转，或 Location 解析不出来：原样交给 RestClient，按它原本的状态码语义处理
                    return response;
                }
                response.close();
                if (hop >= OutboundRedirects.MAX_HOPS) {
                    throw ConnectorException.connectFailed("出站重定向超过 " + OutboundRedirects.MAX_HOPS
                            + " 跳，已停止跟随（最后一次的跳转目标: " + endpointOf(next) + "）", null);
                }
                // 这一行是整个类存在的理由：下一跳的目标必须和入口目标过同一道闸
                verifier.assertAllowed(next.toString());
                if (!OutboundRedirects.sameOrigin(currentUri.toString(), next)) {
                    currentHeaders = OutboundRedirects.stripCredentials(currentHeaders);
                }
                if (currentMethod == HttpMethod.POST && OutboundRedirects.rewritesToGet(status)) {
                    currentMethod = HttpMethod.GET;
                    currentBody = null;
                    currentHeaders = withoutEntityHeaders(currentHeaders);
                }
                currentUri = next;
            }
        }

        /** 降级成 GET 之后，描述那个已经不存在的请求体的头也必须一起去掉。 */
        private static HttpHeaders withoutEntityHeaders(HttpHeaders source) {
            HttpHeaders copy = new HttpHeaders();
            source.forEach((key, values) -> {
                if (!HttpHeaders.CONTENT_TYPE.equalsIgnoreCase(key)
                        && !HttpHeaders.CONTENT_LENGTH.equalsIgnoreCase(key)) {
                    copy.addAll(key, values);
                }
            });
            return copy;
        }

        /** 报错里只给协议://主机:端口/路径，不给查询串——厂商接口把凭据放在 query 上。 */
        private static String endpointOf(URI uri) {
            StringBuilder sb = new StringBuilder();
            if (uri.getScheme() != null) {
                sb.append(uri.getScheme()).append("://");
            }
            if (uri.getHost() != null) {
                sb.append(uri.getHost());
            }
            if (uri.getPort() > 0) {
                sb.append(':').append(uri.getPort());
            }
            if (uri.getPath() != null) {
                sb.append(uri.getPath());
            }
            return sb.toString();
        }
    }
}

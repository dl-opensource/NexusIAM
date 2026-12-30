package com.nexusiam.sdk;

import com.nexusiam.sdk.testing.FakeNexusIam;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * 多租户容器：验证租户隔离，而非仅验证可获取 client。
 *
 * <p>测试替身按 {@code client_id} 签发不同令牌、按令牌回报不同租户码。
 * 两个租户共用同一份缓存令牌时，此处断言失败。</p>
 */
class NexusIamClientsTest {

    private FakeNexusIam server;
    private NexusIamClients clients;

    @BeforeEach
    void setUp() throws IOException {
        server = new FakeNexusIam();
        server.onRequest(NexusIamClientsTest::tenantAwareResponse);
        clients = NexusIamClients.builder()
                .settings("hzy", server.baseUrl(), "hzy-app", "hzy-secret")
                .settings("nxi", server.baseUrl(), "nxi-app", "nxi-secret")
                .build();
    }

    @AfterEach
    void tearDown() {
        clients.close();
        server.close();
    }

    @Test
    void 每个租户各自换一张令牌互不复用() {
        clients.of("hzy").access().me();
        clients.of("nxi").access().me();

        assertThat(server.tokenRequestCount())
                .as("两个租户必须各换取一次，共用一次即表明缓存被跨租户复用")
                .isEqualTo(2);
        assertThat(server.openApiRequests())
                .extracting(request -> request.header("Authorization"))
                .containsExactly("Bearer token-hzy-app", "Bearer token-nxi-app");
    }

    @Test
    void 同一租户重复调用只换一次令牌() {
        clients.of("hzy").access().me();
        clients.of("hzy").access().me();
        clients.of("hzy").access().me();

        assertThat(server.tokenRequestCount()).isEqualTo(1);
    }

    /**
     * 模拟同一租户的两个 Pod：配置完全相同，各自新建一个容器。
     *
     * <p>服务端的 access_token 是自包含 JWT，同一 {@code client_id} 可并存任意多张。
     * 以每次换令牌签发不同字符串作为探针：两个实例必须各持一张并各自复用。
     * 若令牌缓存为静态或存在共享层，{@code tokenRequestCount} 会为 1，
     * 后获取的令牌会覆盖先前的令牌。
     */
    @Test
    void 同一套凭据的两个实例各持一张令牌互不覆盖() {
        AtomicInteger issued = new AtomicInteger();
        server.onRequest(request -> {
            if (request.isTokenRequest()) {
                return new FakeNexusIam.Response(200, "{\"access_token\":\"pod-token-"
                        + issued.incrementAndGet() + "\",\"expires_in\":3600,\"scope\":\"openid\"}");
            }
            return new FakeNexusIam.Response(200,
                    "{\"code\":0,\"data\":{\"tenantId\":1,\"tenantCode\":\"hzy\"}}");
        });

        NexusIamClients podB = NexusIamClients.builder()
                .settings("hzy", server.baseUrl(), "hzy-app", "hzy-secret")
                .build();
        try {
            clients.of("hzy").access().me();
            podB.of("hzy").access().me();
            clients.of("hzy").access().me();   // 不因另一实例换取令牌而失效
            podB.of("hzy").access().me();

            assertThat(server.tokenRequestCount())
                    .as("两个 Pod 各换取一张；仅换取 1 张表明令牌缓存被跨实例共享")
                    .isEqualTo(2);
            assertThat(server.openApiRequests())
                    .extracting(request -> request.header("Authorization"))
                    .as("各实例持有自身令牌并复用，不使用另一实例新换取的令牌")
                    .containsExactly("Bearer pod-token-1", "Bearer pod-token-2",
                            "Bearer pod-token-1", "Bearer pod-token-2");
        } finally {
            podB.close();
        }
    }

    @Test
    void 取未注册的key时报出已注册的key() {
        assertThatThrownBy(() -> clients.of("sz"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("未注册的租户: sz")
                .hasMessageContaining("hzy")
                .hasMessageContaining("nxi");
    }

    @Test
    void 暴露的视图不可修改() {
        assertThat(clients.keys()).containsExactly("hzy", "nxi");
        assertThatThrownBy(() -> clients.asMap().clear())
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void 自检通过时返回自身便于链式调用() {
        assertThat(clients.verifyTenantCodes()).isSameAs(clients);
    }

    @Test
    void 凭据串到同一个应用时自检失败并列出不符项() {
        // 模拟两套配置的 secret 相同：无论使用哪张令牌，/me 均返回 hzy
        server.onRequest(request -> request.isTokenRequest()
                ? new FakeNexusIam.Response(200, "{\"access_token\":\"t\",\"expires_in\":3600,\"scope\":\"openid\"}")
                : new FakeNexusIam.Response(200,
                        "{\"code\":0,\"data\":{\"tenantId\":1,\"tenantCode\":\"hzy\"}}"));

        assertThatThrownBy(() -> clients.verifyTenantCodes())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("nxi -> hzy")
                .hasMessageContaining("凭据与租户码不一致");
    }

    @Test
    void 重复注册同一个key直接报错() {
        assertThatThrownBy(() -> NexusIamClients.builder()
                .settings("hzy", "https://a.example.com", "id-1", "secret-1")
                .settings("hzy", "https://b.example.com", "id-2", "secret-2"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("重复注册的租户 key: hzy");
    }

    @Test
    void 一套凭据都没注册时拒绝构建() {
        assertThatThrownBy(() -> NexusIamClients.builder().build())
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("至少要注册一套凭据");
    }

    @Test
    void key不能为空白() {
        assertThatThrownBy(() -> NexusIamClients.builder()
                .settings("  ", "https://a.example.com", "id", "secret"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("租户 key 不能为空");
    }

    /**
     * 令牌按 client_id 区分，{@code /me} 按令牌回报租户码。
     *
     * <p>改为固定应答仍可使多数用例通过，但无法验证令牌错配：两个租户
     * 会获得相同的 Bearer，断言仍然通过。</p>
     */
    private static FakeNexusIam.Response tenantAwareResponse(FakeNexusIam.Request request) {
        if (request.isTokenRequest()) {
            String clientId = clientIdOf(request);
            return new FakeNexusIam.Response(200,
                    "{\"access_token\":\"token-" + clientId + "\",\"expires_in\":3600,\"scope\":\"openid\"}");
        }
        String token = request.header("Authorization").substring("Bearer ".length());
        String clientId = token.substring("token-".length());
        String tenantCode = clientId.substring(0, clientId.lastIndexOf('-'));
        if ("/open/v1/me".equals(request.path())) {
            return new FakeNexusIam.Response(200, "{\"code\":0,\"data\":{"
                    + "\"tenantId\":1,\"tenantCode\":\"" + tenantCode + "\","
                    + "\"appCode\":\"" + tenantCode + "\",\"clientId\":\"" + clientId + "\","
                    + "\"protocol\":\"oidc\",\"scopes\":[\"openid\"]}}");
        }
        return new FakeNexusIam.Response(200,
                "{\"code\":0,\"data\":{\"records\":[],\"total\":0,\"pageNum\":1,\"pageSize\":20,\"pages\":0}}");
    }

    /** 从 {@code Basic base64(client_id:client_secret)} 中取出 client_id。 */
    private static String clientIdOf(FakeNexusIam.Request request) {
        String basic = request.header("Authorization").substring("Basic ".length());
        String raw = new String(Base64.getDecoder().decode(basic), StandardCharsets.UTF_8);
        return raw.substring(0, raw.indexOf(':'));
    }
}

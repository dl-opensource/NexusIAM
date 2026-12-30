package com.nexusiam.sdk.auth;

import com.nexusiam.sdk.NexusIamClient;
import com.nexusiam.sdk.exception.NexusIamAuthException;
import com.nexusiam.sdk.testing.FakeNexusIam;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ClientCredentialsTokenProviderTest {

    private FakeNexusIam server;
    private NexusIamClient client;

    @BeforeEach
    void setUp() throws IOException {
        server = new FakeNexusIam();
        client = NexusIamClient.builder(com.nexusiam.sdk.NexusIamSettings.builder()
                        .baseUrl(server.baseUrl())
                        .clientId("sample-client")
                        .clientSecret("sample-secret")
                        .scope("openid profile")
                        .build())
                .build();
    }

    @AfterEach
    void tearDown() {
        client.close();
        server.close();
    }

    @Test
    void 换令牌使用client_secret_basic且显式带scope() {
        client.access().me();

        FakeNexusIam.Request tokenRequest = server.requests().stream()
                .filter(FakeNexusIam.Request::isTokenRequest)
                .findFirst()
                .orElseThrow();

        String expected = "Basic " + java.util.Base64.getEncoder()
                .encodeToString("sample-client:sample-secret".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertThat(tokenRequest.header("Authorization")).isEqualTo(expected);
        assertThat(tokenRequest.header("Content-Type")).contains("application/x-www-form-urlencoded");
        assertThat(tokenRequest.body())
                .contains("grant_type=client_credentials")
                .contains("scope=openid+profile");
    }

    @Test
    void 同一实例内复用令牌() {
        client.access().me();
        client.access().grants();
        client.users().list(new com.nexusiam.sdk.model.UserQuery());

        assertThat(server.tokenRequestCount()).isEqualTo(1);
    }

    @Test
    void 令牌作废后会重新换一张() {
        client.access().me();
        // 通过一次 401 触发作废，对应令牌被其他实例轮换的故障场景
        server.onRequest(request -> request.isTokenRequest()
                ? new FakeNexusIam.Response(200, "{\"access_token\":\"token-2\",\"expires_in\":3600}")
                : new FakeNexusIam.Response(401, "{\"code\":2013,\"message\":\"invalid_token\"}"));

        assertThatThrownBy(() -> client.access().me()).isInstanceOf(RuntimeException.class);
        assertThat(server.tokenRequestCount()).isEqualTo(2);
    }

    @Test
    void 无效scope的错误会翻译成可执行的提示() {
        server.onRequest(request -> new FakeNexusIam.Response(400,
                "{\"error\":\"invalid_scope\",\"error_description\":\"Invalid scope: audit\"}"));

        assertThatThrownBy(() -> client.access().me())
                .isInstanceOf(NexusIamAuthException.class)
                .hasMessageContaining("invalid_scope")
                .hasMessageContaining("scope 不在该应用已登记的范围内");
    }

    @Test
    void 客户端凭据错误时提示去查client_id与授权模式() {
        server.onRequest(request -> new FakeNexusIam.Response(401,
                "{\"error\":\"invalid_client\"}"));

        assertThatThrownBy(() -> client.access().me())
                .isInstanceOf(NexusIamAuthException.class)
                .hasMessageContaining("client_id 或 client_secret 不正确");
    }

    @Test
    void 换令牌端点返回HTML时给出传输层错误() {
        server.onRequest(request -> new FakeNexusIam.Response(200, "<html>login</html>"));

        assertThatThrownBy(() -> client.access().me())
                .isInstanceOf(NexusIamAuthException.class)
                .hasMessageContaining("不是合法 JSON");
    }

    @Test
    void 令牌响应缺少expires_in时按保守有效期处理() {
        server.onRequest(request -> request.isTokenRequest()
                ? new FakeNexusIam.Response(200, "{\"access_token\":\"t\",\"scope\":\"openid\"}")
                : new FakeNexusIam.Response(200, "{\"code\":0,\"data\":{}}"));

        client.access().me();

        assertThat(server.tokenRequestCount()).isEqualTo(1);
    }
}

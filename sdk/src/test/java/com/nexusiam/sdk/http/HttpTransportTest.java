package com.nexusiam.sdk.http;

import com.nexusiam.sdk.NexusIamClient;
import com.nexusiam.sdk.exception.NexusIamApiException;
import com.nexusiam.sdk.exception.NexusIamTransportException;
import com.nexusiam.sdk.model.GroupMemberRequest;
import com.nexusiam.sdk.model.UserQuery;
import com.nexusiam.sdk.testing.FakeNexusIam;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class HttpTransportTest {

    private static final String TOKEN_OK = """
            {"access_token":"token-1","expires_in":3600,"scope":"openid"}""";

    private FakeNexusIam server;
    private NexusIamClient client;

    @BeforeEach
    void setUp() throws IOException {
        server = new FakeNexusIam();
        client = NexusIamClient.of(server.baseUrl(), "sample-client", "sample-secret");
    }

    @AfterEach
    void tearDown() {
        client.close();
        server.close();
    }

    @Test
    void 收到401后作废令牌并重试一次() {
        AtomicInteger openCalls = new AtomicInteger();
        server.onRequest(request -> {
            if (request.isTokenRequest()) {
                return new FakeNexusIam.Response(200, TOKEN_OK);
            }
            if (openCalls.getAndIncrement() == 0) {
                return new FakeNexusIam.Response(401, "{\"code\":2013,\"message\":\"invalid_token\"}");
            }
            return new FakeNexusIam.Response(200,
                    "{\"code\":0,\"data\":{\"tenantId\":7,\"tenantCode\":\"hzy\"}}");
        });

        var me = client.access().me();

        assertThat(me.tenantCode()).isEqualTo("hzy");
        assertThat(openCalls.get()).as("应当只重试一次").isEqualTo(2);
        assertThat(server.tokenRequestCount()).as("重试前必须换新令牌").isEqualTo(2);
    }

    @Test
    void 重试后仍然401时抛出业务异常而不是无限重试() {
        AtomicInteger openCalls = new AtomicInteger();
        server.onRequest(request -> {
            if (request.isTokenRequest()) {
                return new FakeNexusIam.Response(200, TOKEN_OK);
            }
            openCalls.incrementAndGet();
            return new FakeNexusIam.Response(401, "{\"code\":2013,\"message\":\"invalid_token\"}");
        });

        assertThatThrownBy(() -> client.access().me())
                .isInstanceOf(NexusIamApiException.class)
                .satisfies(e -> assertThat(((NexusIamApiException) e).code()).isEqualTo(2013));

        assertThat(openCalls.get()).isEqualTo(2);
    }

    @Test
    void 业务错误在HTTP200上也要抛异常并带上traceId() {
        server.onRequest(request -> request.isTokenRequest()
                ? new FakeNexusIam.Response(200, TOKEN_OK)
                : new FakeNexusIam.Response(200,
                "{\"code\":3000,\"message\":\"缺少权限码 user:read\",\"traceId\":\"trace-9\"}"));

        assertThatThrownBy(() -> client.users().list(new UserQuery()))
                .isInstanceOf(NexusIamApiException.class)
                .satisfies(thrown -> {
                    NexusIamApiException e = (NexusIamApiException) thrown;
                    assertThat(e.code()).isEqualTo(NexusIamApiException.CODE_FORBIDDEN);
                    assertThat(e.httpStatus()).isEqualTo(200);
                    assertThat(e.traceId()).isEqualTo("trace-9");
                    assertThat(e.isAuthorizationProblem()).isTrue();
                    assertThat(e.isTokenProblem()).isFalse();
                });
    }

    @Test
    void 网关返回非信封时按传输失败处理() {
        server.onRequest(request -> request.isTokenRequest()
                ? new FakeNexusIam.Response(200, TOKEN_OK)
                : new FakeNexusIam.Response(502, "<html>Bad Gateway</html>"));

        assertThatThrownBy(() -> client.access().me())
                .isInstanceOf(NexusIamTransportException.class)
                .satisfies(thrown -> {
                    NexusIamTransportException e = (NexusIamTransportException) thrown;
                    assertThat(e.httpStatus()).isEqualTo(502);
                    assertThat(e.isConnectivityProblem())
                            .as("已获得响应即不属于连接层失败").isFalse();
                });
    }

    @Test
    void 连接不上时标记为连接层失败() {
        try (NexusIamClient broken = NexusIamClient.of("http://127.0.0.1:1", "c", "s")) {
            assertThatThrownBy(() -> broken.access().me())
                    .isInstanceOf(NexusIamTransportException.class)
                    .satisfies(thrown -> assertThat(((NexusIamTransportException) thrown).isConnectivityProblem())
                            .isTrue());
        }
    }

    @Test
    void 移除成员时DELETE的请求体一定会发出去() {
        client.groups().removeMembers(31, new GroupMemberRequest(List.of(7L, 8L)));

        FakeNexusIam.Request request = server.lastOpenApiRequest();
        assertThat(request.method()).isEqualTo("DELETE");
        assertThat(request.body()).contains("\"userIds\":[7,8]");
    }

    @Test
    void 查询参数跳过空值并对中文做编码() {
        UserQuery query = new UserQuery()
                .setKeyword("张 三")
                .setStatus(null)
                .setPageSize(50);

        client.users().list(query);

        String rawQuery = server.lastOpenApiRequest().rawQuery();
        assertThat(rawQuery)
                .contains("keyword=%E5%BC%A0+%E4%B8%89")
                .contains("pageSize=50")
                .doesNotContain("status=");
    }

    @Test
    void 路径段里的空格编成20而不是加号() {
        // 查询串中的 + 按 form 语义表示空格，路径段中的 + 是字面量加号：
        // 服务端会匹配 "a+b" 而非 "a b"，路径无法匹配
        assertThat(HttpTransport.segment("a b")).isEqualTo("a%20b");
        assertThat(HttpTransport.segment("张 三")).isEqualTo("%E5%BC%A0%20%E4%B8%89");
        // 输入中的真实加号不得被替换为空格
        assertThat(HttpTransport.segment("a+b")).isEqualTo("a%2Bb");
        assertThat(HttpTransport.segment("1/2")).isEqualTo("1%2F2");
    }

    @Test
    void 请求体不会把未赋值的字段发成null() {
        client.users().update(11, new com.nexusiam.sdk.model.UserUpdateRequest().setNickname("张三"));

        String body = server.lastOpenApiRequest().body();
        assertThat(body).contains("\"nickname\":\"张三\"").doesNotContain("null");
    }
}

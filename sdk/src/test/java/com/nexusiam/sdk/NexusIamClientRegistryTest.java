package com.nexusiam.sdk;

import com.nexusiam.sdk.testing.FakeNexusIam;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * 动态注册表：验证配置变更后行为随之变更，且未变更的租户不受影响。
 *
 * <p>以 {@code tokenRequestCount} 作为探针：发生一次换令牌即表明实例被重建（令牌缓存丢失）。
 * 因此不应重建与必须重建两种预期均可用同一计数断言。</p>
 */
class NexusIamClientRegistryTest {

    private FakeNexusIam server;
    private NexusIamClientRegistry registry;

    @BeforeEach
    void setUp() throws IOException {
        server = new FakeNexusIam();
        server.onRequest(NexusIamClientRegistryTest::tenantAwareResponse);
        registry = NexusIamClientRegistry.builder()
                .settings("hzy", settings("hzy-app", "hzy-secret"))
                .settings("nxi", settings("nxi-app", "nxi-secret"))
                .build();
    }

    @AfterEach
    void tearDown() {
        registry.close();
        server.close();
    }

    @Test
    void 按key取到对应的实例() {
        assertThat(registry.of("hzy").access().me().clientId()).isEqualTo("hzy-app");
        assertThat(registry.of("nxi").access().me().clientId()).isEqualTo("nxi-app");
        assertThat(registry.keys()).containsExactly("hzy", "nxi");
    }

    @Test
    void 未注册的key只报错不创建实例() {
        assertThatThrownBy(() -> registry.of("sz"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("未注册的租户: sz")
                .hasMessageContaining("hzy");

        assertThat(registry.keys()).as("外部传入的 key 不得触发实例创建").containsExactly("hzy", "nxi");
    }

    @Test
    void 凭据没变时重复刷新不重建也不丢令牌() {
        registry.of("hzy").access().me();
        assertThat(server.tokenRequestCount()).isEqualTo(1);

        assertThat(registry.refresh("hzy", settings("hzy-app", "hzy-secret")))
                .as("配置完全相同，不应重建")
                .isFalse();

        registry.of("hzy").access().me();
        assertThat(server.tokenRequestCount())
                .as("沿用原实例，令牌仍在缓存中")
                .isEqualTo(1);
    }

    /** 回归约束：{@code NexusIamSettings.equals} 不比较 secret，用其判等会遗漏该场景。 */
    @Test
    void 只改secret也必须重建() {
        registry.of("hzy").access().me();
        assertThat(server.tokenRequestCount()).isEqualTo(1);

        assertThat(registry.refresh("hzy", settings("hzy-app", "rotated-secret")))
                .as("secret 参与指纹比较")
                .isTrue();

        registry.of("hzy").access().me();
        assertThat(server.tokenRequestCount())
                .as("旧实例的令牌不得继续使用：其对应的密钥已作废")
                .isEqualTo(2);
    }

    @Test
    void 重建后用新的凭据换令牌() {
        registry.of("hzy").access().me();
        registry.refresh("hzy", settings("hzy-app", "rotated-secret"));
        registry.of("hzy").access().me();

        assertThat(tokenRequestSecrets())
                .as("换令牌时携带的 secret 必须为新值")
                .containsExactly("hzy-secret", "rotated-secret");
    }

    @Test
    void 改scope或改地址同样触发重建() {
        registry.of("hzy").access().me();

        assertThat(registry.refresh("hzy", NexusIamSettings.builder()
                .baseUrl(server.baseUrl())
                .clientId("hzy-app")
                .clientSecret("hzy-secret")
                .scope("openid profile")
                .build()))
                .as("scope 决定令牌的权限范围，变更后必须重新换取")
                .isTrue();
    }

    @Test
    void 刷新可以新增一个租户() {
        assertThat(registry.refresh("sz", settings("sz-app", "sz-secret"))).isTrue();

        assertThat(registry.keys()).containsExactly("hzy", "nxi", "sz");
        assertThat(registry.of("sz").access().me().clientId()).isEqualTo("sz-app");
    }

    @Test
    void 删除后立刻取不到() {
        assertThat(registry.remove("nxi")).isTrue();
        assertThat(registry.remove("nxi")).as("重复删除返回 false").isFalse();

        assertThat(registry.keys()).containsExactly("hzy");
        assertThatThrownBy(() -> registry.of("nxi")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void 全量对账一次完成增删改() {
        registry.of("hzy").access().me();
        registry.of("nxi").access().me();
        assertThat(server.tokenRequestCount()).isEqualTo(2);

        NexusIamClientRegistry.Changes changes = registry.reloadAll(Map.of(
                "hzy", settings("hzy-app", "hzy-secret"),   // 没变
                "sz", settings("sz-app", "sz-secret")));    // 新增；nxi 不在清单里 → 删除

        assertThat(changes.added()).containsExactly("sz");
        assertThat(changes.updated()).isEmpty();
        assertThat(changes.removed()).containsExactly("nxi");
        assertThat(changes.isEmpty()).isFalse();

        assertThat(registry.keys()).containsExactly("hzy", "sz");
        assertThatThrownBy(() -> registry.of("nxi")).isInstanceOf(IllegalArgumentException.class);

        registry.of("hzy").access().me();
        assertThat(server.tokenRequestCount())
                .as("hzy 配置未变更，其令牌不应被丢弃")
                .isEqualTo(2);
    }

    @Test
    void 清单没变化时对账不产生任何变更() {
        Map<String, NexusIamSettings> same = new LinkedHashMap<>();
        same.put("hzy", settings("hzy-app", "hzy-secret"));
        same.put("nxi", settings("nxi-app", "nxi-secret"));

        assertThat(registry.reloadAll(same).isEmpty()).isTrue();
    }

    @Test
    void 关闭后不再提供客户端() {
        registry.close();

        assertThatThrownBy(() -> registry.of("hzy"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("已关闭");
    }

    @Test
    void key不能为空白() {
        assertThatThrownBy(() -> registry.refresh("  ", settings("a", "b")))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("租户 key 不能为空");
    }

    // ============================== 测试替身 ==============================

    private NexusIamSettings settings(String clientId, String secret) {
        return NexusIamSettings.builder()
                .baseUrl(server.baseUrl())
                .clientId(clientId)
                .clientSecret(secret)
                .build();
    }

    /** 按 client_id 签发令牌，按令牌回报 client_id，用于暴露凭据错配。 */
    private static FakeNexusIam.Response tenantAwareResponse(FakeNexusIam.Request request) {
        if (request.isTokenRequest()) {
            String clientId = basicPart(request.header("Authorization"), 0);
            return new FakeNexusIam.Response(200,
                    "{\"access_token\":\"token-" + clientId + "\",\"expires_in\":3600,\"scope\":\"openid\"}");
        }
        String clientId = request.header("Authorization").substring("Bearer token-".length());
        return new FakeNexusIam.Response(200, "{\"code\":0,\"data\":{"
                + "\"tenantId\":1,\"tenantCode\":\"" + clientId + "\","
                + "\"appCode\":\"" + clientId + "\",\"clientId\":\"" + clientId + "\"}}");
    }

    /** 每次换令牌携带的 secret，按发生顺序记录。 */
    private List<String> tokenRequestSecrets() {
        return server.requests().stream()
                .filter(FakeNexusIam.Request::isTokenRequest)
                .map(request -> basicPart(request.header("Authorization"), 1))
                .toList();
    }

    /** 从 {@code Basic base64(client_id:client_secret)} 中取第 n 段。 */
    private static String basicPart(String header, int index) {
        String raw = new String(Base64.getDecoder().decode(header.substring("Basic ".length())),
                StandardCharsets.UTF_8);
        return raw.split(":", 2)[index];
    }
}

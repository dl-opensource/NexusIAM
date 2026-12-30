package com.nexusiam.sdk;

import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class NexusIamSettingsTest {

    private static NexusIamSettings.Builder valid() {
        return NexusIamSettings.builder()
                .baseUrl("https://nxi.example.com")
                .clientId("app-client")
                .clientSecret("s3cret");
    }

    @Test
    void 端点由根地址派生且去掉尾部斜杠() {
        NexusIamSettings settings = NexusIamSettings.builder()
                .baseUrl("https://nxi.example.com///")
                .clientId("app-client")
                .clientSecret("s3cret")
                .build();

        assertThat(settings.baseUrl()).isEqualTo("https://nxi.example.com");
        assertThat(settings.tokenEndpoint()).isEqualTo("https://nxi.example.com/oauth2/token");
        assertThat(settings.openApiBase()).isEqualTo("https://nxi.example.com/open/v1");
    }

    @Test
    void scope为空时回落到openid() {
        assertThat(valid().scope("").build().scope()).isEqualTo(NexusIamSettings.DEFAULT_SCOPE);
        assertThat(valid().scope("   ").build().scope()).isEqualTo(NexusIamSettings.DEFAULT_SCOPE);
        assertThat(NexusIamSettings.builder()
                .baseUrl("https://nxi.example.com").clientId("c").clientSecret("s").build().scope())
                .isEqualTo(NexusIamSettings.DEFAULT_SCOPE);
    }

    @Test
    void scope内部多余空白被归一() {
        assertThat(valid().scope("  openid   profile ").build().scope()).isEqualTo("openid profile");
    }

    @Test
    void 缺少必填项在构造期就失败() {
        assertThatThrownBy(() -> NexusIamSettings.builder().clientId("c").clientSecret("s").build())
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("baseUrl");

        assertThatThrownBy(() -> NexusIamSettings.builder()
                .baseUrl("https://nxi.example.com").clientSecret("s").build())
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("clientId");

        assertThatThrownBy(() -> NexusIamSettings.builder()
                .baseUrl("https://nxi.example.com").clientId("c").build())
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("clientSecret");
    }

    @Test
    void baseUrl必须是http或https() {
        assertThatThrownBy(() -> valid().baseUrl("nxi.example.com").build())
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("http");
    }

    @Test
    void 非正的超时与负的提前量都拒绝() {
        assertThatThrownBy(() -> valid().connectTimeout(Duration.ZERO).build())
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> valid().readTimeout(Duration.ofSeconds(-1)).build())
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> valid().tokenRefreshSkew(Duration.ofSeconds(-1)).build())
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void 提前量可以是零() {
        assertThat(valid().tokenRefreshSkew(Duration.ZERO).build().tokenRefreshSkew())
                .isEqualTo(Duration.ZERO);
    }

    @Test
    void toString不含客户端密钥() {
        String text = valid().clientSecret("do-not-leak-me").build().toString();

        assertThat(text).doesNotContain("do-not-leak-me").contains("app-client");
    }
}

package com.nexusiam.sdk.auth;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AccessTokenTest {

    @Test
    void 提前量之内就应视为过期() {
        AccessToken token = new AccessToken("t", Instant.now().plusSeconds(30), List.of("openid"));

        assertThat(token.isExpired(Duration.ofSeconds(60))).isTrue();
        assertThat(token.isExpired(Duration.ofSeconds(10))).isFalse();
        assertThat(token.isExpired(Duration.ZERO)).isFalse();
    }

    @Test
    void 没有过期时间时给一个保守兜底而不是永不过期() {
        AccessToken token = new AccessToken("t", null, null);

        assertThat(token.expiresAt()).isAfter(Instant.now());
        assertThat(token.isExpired(Duration.ZERO)).isFalse();
        assertThat(token.isExpired(Duration.ofMinutes(6)))
                .as("兜底有效期必须有限，否则等于永不过期")
                .isTrue();
        assertThat(token.scopes()).isEmpty();
    }

    @Test
    void 令牌原文不能为空() {
        assertThatThrownBy(() -> new AccessToken(" ", Instant.now(), List.of()))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void toString不回显令牌原文() {
        AccessToken token = new AccessToken("very-secret-token", Instant.now(), List.of("openid"));

        assertThat(token.toString())
                .doesNotContain("very-secret-token")
                .contains("openid");
    }

    @Test
    void 能判断令牌里是否带某个scope() {
        AccessToken token = new AccessToken("t", Instant.now(), List.of("openid", "profile"));

        assertThat(token.hasScope("openid")).isTrue();
        assertThat(token.hasScope("audit")).isFalse();
    }
}

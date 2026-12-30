package com.nexusiam.sdk.autoconfigure;

import com.nexusiam.sdk.NexusIamClient;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.context.annotation.ImportCandidates;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

class NexusIamAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(NexusIamAutoConfiguration.class));

    private static String[] completeConfig() {
        return new String[]{
                "nexusiam.openapi.base-url=https://nxi.example.com",
                "nexusiam.openapi.client-id=sample-client",
                "nexusiam.openapi.client-secret=s3cr3t"
        };
    }

    @Test
    void 自动配置类登记在imports文件里才能被框架发现() {
        // 其他用例显式给出配置类，绕过 imports 文件；此处直接读取该文件，
        // 否则遗漏登记时用例仍全部通过，而应用侧无法获得该 bean。
        var candidates = ImportCandidates.load(AutoConfiguration.class, getClass().getClassLoader());

        assertThat(candidates.getCandidates()).contains(NexusIamAutoConfiguration.class.getName());
    }

    @Test
    void 没配baseUrl时不注册任何bean() {
        runner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).doesNotHaveBean(NexusIamClient.class);
        });
    }

    @Test
    void 配齐三项后客户端可直接注入() {
        runner.withPropertyValues(completeConfig()).run(context -> {
            assertThat(context).hasSingleBean(NexusIamClient.class);

            NexusIamClient client = context.getBean(NexusIamClient.class);
            assertThat(client.settings().baseUrl()).isEqualTo("https://nxi.example.com");
            assertThat(client.settings().tokenEndpoint()).isEqualTo("https://nxi.example.com/oauth2/token");
            assertThat(client.settings().openApiBase()).isEqualTo("https://nxi.example.com/open/v1");
            assertThat(client.settings().scope()).isEqualTo("openid");
        });
    }

    @Test
    void 配置项按名字绑定到settings() {
        runner.withPropertyValues(completeConfig())
                .withPropertyValues(
                        "nexusiam.openapi.scope=openid profile",
                        "nexusiam.openapi.connect-timeout=3s",
                        "nexusiam.openapi.read-timeout=45s",
                        "nexusiam.openapi.token-refresh-skew=30s")
                .run(context -> {
                    var settings = context.getBean(NexusIamClient.class).settings();
                    assertThat(settings.scope()).isEqualTo("openid profile");
                    assertThat(settings.connectTimeout()).isEqualTo(Duration.ofSeconds(3));
                    assertThat(settings.readTimeout()).isEqualTo(Duration.ofSeconds(45));
                    assertThat(settings.tokenRefreshSkew()).isEqualTo(Duration.ofSeconds(30));
                });
    }

    @Test
    void 调用方自己声明的客户端优先() {
        NexusIamClient mine = NexusIamClient.of("https://mine.example.com", "mine", "secret");

        runner.withPropertyValues(completeConfig())
                .withBean("myClient", NexusIamClient.class, () -> mine)
                .run(context -> {
                    assertThat(context).hasSingleBean(NexusIamClient.class);
                    assertThat(context.getBean(NexusIamClient.class).settings().baseUrl())
                            .isEqualTo("https://mine.example.com");
                });
    }

    @Test
    void 只配了地址缺密钥时启动失败且原因指向配置项() {
        runner.withPropertyValues(
                        "nexusiam.openapi.base-url=https://nxi.example.com",
                        "nexusiam.openapi.client-id=sample-client")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).hasRootCauseMessage("clientSecret 不能为空");
                });
    }
}

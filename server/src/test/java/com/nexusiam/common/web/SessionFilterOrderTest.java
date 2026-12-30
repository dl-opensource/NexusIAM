package com.nexusiam.common.web;

import com.nexusiam.testsupport.InMemoryCacheConfiguration;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.security.SecurityProperties;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.annotation.Order;
import org.springframework.core.io.ClassPathResource;
import org.springframework.session.config.annotation.web.http.EnableSpringHttpSession;

import java.io.IOException;
import java.util.List;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 会话过滤器的顺序：租户隔离依赖该顺序。
 *
 * <p><b>cookie 名称带租户后缀。</b>会话过滤器必须排在租户解析<b>之后</b>：
 * 读取会话时租户必须已解析完成，cookie 名才能正确拼接。Boot 的默认顺序是
 * {@code SessionRepositoryFilter.DEFAULT_ORDER}（{@code MIN_VALUE + 50}），
 * 而 {@code TenantResolveFilter} 是 {@code HIGHEST_PRECEDENCE + 10}：
 * <b>数值更小者先执行</b>，因此默认顺序已落在租户解析之后。
 * 该顺序是<b>隐式</b>的，仅由 Boot 常量决定；本测试从 {@code application.yml}
 * 读取顺序并固定，同时断言该属性不被删除。</p>
 *
 * <p><b>另一条破坏隔离的路径在集成测试中。</b>测试排除了 Boot 的 Redis 会话自动配置，
 * {@code SpringHttpSessionConfiguration} 未被 import 时不存在 {@code SessionRepositoryFilter}，
 * 会话回退到 Tomcat 的 {@code server.servlet.session.cookie.name}（{@code NEXUSIAM_SESSION}）：
 * 单个 cookie 全站共用，租户之间仍然互通，且页面与监控均无异常表现。
 * {@code InMemoryCacheConfiguration} 上的 {@link EnableSpringHttpSession} 恢复该链路，
 * 本测试断言该注解不被移除，否则测试环境与生产使用不同的会话机制。</p>
 *
 * <p>写入侧另有一项约束：cookie 在请求结束时写入，此时租户上下文必须仍然存在，
 * 因此租户解析过滤器必须包在会话过滤器外层，其清空上下文的 finally 落在写 cookie 之后。</p>
 */
class SessionFilterOrderTest {

    private static final int SESSION_FILTER_ORDER = sessionFilterOrder();

    @Test
    @DisplayName("会话过滤器排在租户解析之后：不排对，所有租户都去读平台租户那颗 _T0")
    void sessionFilterRunsAfterTenantResolution() {
        assertThat(SESSION_FILTER_ORDER)
                .as("会话过滤器必须晚于 TenantResolveFilter，cookie 名里的租户后缀才拼得对")
                .isGreaterThan(orderOf(TenantResolveFilter.class));
    }

    @Test
    @DisplayName("会话过滤器排在 Spring Security 之前：否则 SecurityContext 写进 Tomcat 会话而不是 Spring Session")
    void sessionFilterRunsBeforeSpringSecurity() {
        assertThat(SESSION_FILTER_ORDER)
                .as("Spring Security 的链在 -100，会话过滤器必须位于其外层，SecurityContext 才会写入 Spring Session")
                .isLessThan(SecurityProperties.DEFAULT_FILTER_ORDER);
    }

    @Test
    @DisplayName("集成测试也把 Spring Session 拉起来：否则台架里只有一颗全站共用的 cookie")
    void testHarnessActivatesSpringSession() {
        assertThat(InMemoryCacheConfiguration.class.getAnnotation(EnableSpringHttpSession.class))
                .as("测试排掉了 Boot 的会话自动配置，没人 import SpringHttpSessionConfiguration "
                        + "就没有 SessionRepositoryFilter，会话退回 Tomcat 的 NEXUSIAM_SESSION")
                .isNotNull();
    }

    // ============================== 夹具 ==============================

    /** 从 application.yml 里读出真正生效的会话过滤器顺序。 */
    private static int sessionFilterOrder() {
        try {
            List<org.springframework.core.env.PropertySource<?>> sources =
                    new YamlPropertySourceLoader().load("application", new ClassPathResource("application.yml"));
            Object value = sources.stream()
                    .map(source -> source.getProperty("spring.session.servlet.filter-order"))
                    .filter(Objects::nonNull)
                    .findFirst()
                    .orElseThrow(() -> new IllegalStateException(
                            "application.yml 里没有 spring.session.servlet.filter-order："
                                    + "会话过滤器的顺序会退回 Boot 的默认值（MIN_VALUE + 50），"
                                    + "排到租户解析前面，租户隔离失效"));
            return Integer.parseInt(String.valueOf(value));
        } catch (IOException e) {
            throw new IllegalStateException("读不到 application.yml", e);
        }
    }

    private static int orderOf(Class<?> filterClass) {
        Order order = filterClass.getAnnotation(Order.class);
        assertThat(order).as(filterClass.getSimpleName() + " 上必须有 @Order").isNotNull();
        return order.value();
    }
}

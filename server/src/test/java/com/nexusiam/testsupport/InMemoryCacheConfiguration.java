package com.nexusiam.testsupport;

import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.convert.DurationStyle;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.session.MapSession;
import org.springframework.session.MapSessionRepository;
import org.springframework.session.SessionRepository;
import org.springframework.session.config.annotation.web.http.EnableSpringHttpSession;

import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 集成测试的进程内缓存：把两个 Redis 模板换成本进程内存实现，并给 Spring Session 换一个内存仓储。
 *
 * <p>本仓 Redis 一律按类型注入 {@code StringRedisTemplate} / {@code RedisTemplate}，无一处直接获取
 * {@code RedisConnectionFactory}，因此提供同类型的两个 {@code @Primary} Bean 即可，注入点与业务代码
 * 均无需修改。测试属性排除 {@code RedisAutoConfiguration}（{@code spring.data.redis.*} 发起连接的入口）
 * 与 {@code SessionAutoConfiguration}（创建 Redis 会话仓储），Lettuce 客户端不会被创建。
 *
 * <p>仍需提供一个 {@code RedisConnectionFactory} 桩件：生产的 {@code RedisConfig} 无条件装配，
 * 两个 {@code @Bean} 方法按类型要求该 Bean，缺失会导致上下文启动失败。{@code RedisConfig} 只将工厂注入
 * 模板、不发起连接，注入点取得的仍是上述两个 {@code @Primary} 内存模板；桩件被实际调用时返回 null
 * 并立即暴露。
 *
 * <p>会话仓储换成 {@link MapSessionRepository}，留在堆内、与内置库同生命周期。
 *
 * <p><b>{@link EnableSpringHttpSession} 不可移除</b>：排除 {@code SessionAutoConfiguration} 后没有配置
 * import {@code SpringHttpSessionConfiguration}，因此不存在 {@code SessionRepositoryFilter}，会话回退到
 * Tomcat 的 {@code server.servlet.session.cookie.name}（{@code NEXUSIAM_SESSION}），单个 cookie 全站
 * 共用，按租户拆分会话失效且页面与监控均无异常表现。该注解恢复该配置，使过滤器与
 * {@code TenantScopedSessionIdResolver} 保持生产语义，{@code SessionFilterOrderTest} 固定这一点。</p>
 */
@Configuration(proxyBeanMethods = false)
@EnableSpringHttpSession
public class InMemoryCacheConfiguration {

    @Bean
    public InMemoryRedis inMemoryRedis() {
        return new InMemoryRedis();
    }

    @Bean
    public RedisConnectionFactory redisConnectionFactory() {
        return Mockito.mock(RedisConnectionFactory.class);
    }

    /**
     * 方法名刻意与生产 {@code RedisConfig} 的 {@code stringRedisTemplate} 错开。
     * 两个 {@code @Configuration} 声明同名 Bean 时，后注册的那个会<b>静默覆盖</b>前一个
     * （不报错，{@code @Primary} 也无法恢复：同名只剩一份定义，无法择一）。
     * 错开名称后两份定义并存，{@code @Primary} 才实际决定注入目标。
     */
    @Bean
    @Primary
    public StringRedisTemplate inMemoryStringRedisTemplate(InMemoryRedis store) {
        return new InMemoryStringRedisTemplate(store);
    }

    /** 同上：名字必须与 {@code RedisConfig.redisTemplate} 不同。 */
    @Bean
    @Primary
    public RedisTemplate<String, Object> inMemoryObjectRedisTemplate(InMemoryRedis store) {
        return new InMemoryObjectRedisTemplate(store);
    }

    /**
     * Spring Session 的内存仓储。超时沿用 {@code spring.session.timeout}（yml 里绑的是
     * {@code SESSION_TIMEOUT}），避免测试里的会话寿命与生产出现两套口径。
     */
    @Bean
    @Primary
    public SessionRepository<MapSession> inMemorySessionRepository(
            @Value("${spring.session.timeout:30m}") String timeout) {
        MapSessionRepository repository = new MapSessionRepository(new ConcurrentHashMap<>());
        repository.setDefaultMaxInactiveInterval(parseDuration(timeout));
        return repository;
    }

    private static Duration parseDuration(String timeout) {
        try {
            return DurationStyle.detectAndParse(timeout);
        } catch (RuntimeException e) {
            // 配置错误不应导致测试启动失败：回退为 30 分钟，与 yml 中的默认值一致
            return Duration.ofMinutes(30);
        }
    }
}
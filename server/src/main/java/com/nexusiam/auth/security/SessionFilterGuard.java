package com.nexusiam.auth.security;

import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.session.web.http.SessionRepositoryFilter;
import org.springframework.stereotype.Component;

/**
 * 会话过滤器必须在场，缺失时不允许启动。
 *
 * <p><b>为什么值得为它阻止一次启动。</b>按租户拆分会话的载体是
 * {@code SessionRepositoryFilter}：它读会话、写会话、写 cookie 时都走
 * {@link TenantScopedSessionIdResolver}，cookie 名里的租户后缀因此才一致。
 * 过滤器一旦不在（自动配置被排除、Redis 版本回退而未引入 {@code SpringHttpSessionConfiguration}、
 * 依赖被删），会话就退回 Tomcat 的 {@code server.servlet.session.cookie.name}：
 * <b>全站一个 cookie，所有租户共用</b>，租户隔离静默失效，登录态、审计归属、
 * 协议端点的租户判定全部发生跨租户混淆，且界面上无任何异常表现。</p>
 *
 * <p>这种「配错即静默降级」的形态比直接报错危险：它不会使健康检查失败，
 * 不会使日志出现异常，只会在跨租户读到其他租户会话时才被发现，此时已无法追溯现场。
 * 因此这里选择启动失败而不是记一条 WARN：缺少该过滤器即意味着隔离未生效，
 * 不允许以一个共用 cookie 的形态运行。</p>
 */
@Component
public class SessionFilterGuard {

    private final ObjectProvider<SessionRepositoryFilter> sessionRepositoryFilter;

    public SessionFilterGuard(ObjectProvider<SessionRepositoryFilter> sessionRepositoryFilter) {
        this.sessionRepositoryFilter = sessionRepositoryFilter;
    }

    @PostConstruct
    void requireSessionRepositoryFilter() {
        if (sessionRepositoryFilter.getIfAvailable() == null) {
            throw new IllegalStateException(
                    "容器里没有 SessionRepositoryFilter：会话将退回 Tomcat 的单颗 NEXUSIAM_SESSION，"
                            + "所有租户共用它，租户隔离失效。"
                            + "请确认 spring-session-data-redis 在类路径上、"
                            + "且 Spring Session 的自动配置没有被 spring.autoconfigure.exclude 排掉"
                            + "（集成测试里由 InMemoryCacheConfiguration 的 @EnableSpringHttpSession 补上）。");
        }
    }
}

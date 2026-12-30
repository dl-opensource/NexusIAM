package com.nexusiam.app.service;

import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.common.tenant.AppTenantDirectory;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.Optional;

/**
 * {@link AppTenantDirectory} 的实现：直接复用 {@link AppService#findByClientId}。
 *
 * <p>那个方法<b>刻意跨租户</b>（client_id 全局唯一，{@code orderByDesc(id).last("LIMIT 1")}），
 * 正是这里需要的口径：过滤器还不知道该按哪个租户查，它要问的就是「这个 client_id 属于谁」。</p>
 *
 * <p><b>刻意不捕获异常。</b>本方法运行在整条过滤器链的最前面，数据库不可用会使所有协议端点报错，
 * 这是预期行为：捕获之后上下文会回落到默认租户，用户在登录页收到
 * 「用户不存在」，运维据此排查不存在的账号问题，真实原因（数据库不可用）被隐藏。
 * 数据库不可用时整站已不可用，此处返回 500 不产生额外损失。</p>
 *
 * <p>查不到（client_id 没注册）返回 empty 是另一回事：那是正常输入，
 * 回落默认租户之后由 Spring Authorization Server 自己拒绝非法客户端。</p>
 */
@Service
@RequiredArgsConstructor
public class AppTenantDirectoryImpl implements AppTenantDirectory {

    private final AppService appService;

    @Override
    public Optional<Long> tenantIdOfClient(String clientId) {
        return appOfClient(clientId).map(AppRef::tenantId);
    }

    /**
     * 一次查询同时回答「属于哪个租户」与「授权模式是什么」。
     *
     * <p>两个问题在授权端点上由同一个调用方（{@code OidcTenantIsolationProvider}）先后提出，
     * 拆成两个方法各自查一次就会出现「租户等值用的是 A 时刻的行、授权模式用的是 B 时刻的行」。
     * 应用被改租户不是常见操作，但真发生时两个判定对不上是最难查的一类故障。</p>
     */
    @Override
    public Optional<AppRef> appOfClient(String clientId) {
        if (clientId == null || clientId.isBlank()) {
            return Optional.empty();
        }
        AppEntity app = appService.findByClientId(clientId);
        if (app == null) {
            return Optional.empty();
        }
        return Optional.of(new AppRef(app.getTenantId(), app.getId(), app.getCode(), app.getAuthorizationMode()));
    }

    @Override
    public Optional<Long> tenantIdOfApp(Long appId) {
        if (appId == null) {
            return Optional.empty();
        }
        AppEntity app = appService.findById(appId);
        return app == null ? Optional.empty() : Optional.ofNullable(app.getTenantId());
    }
}

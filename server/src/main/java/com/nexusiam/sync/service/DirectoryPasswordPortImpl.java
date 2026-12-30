package com.nexusiam.sync.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.ConnectorRegistry;
import com.nexusiam.sync.connector.IdentitySourceConnector;
import com.nexusiam.sync.connector.LdapConnector;
import com.nexusiam.sync.connector.SourceConfig;
import com.nexusiam.sync.engine.SyncEngine;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.entity.UserLinkEntity;
import com.nexusiam.sync.mapper.IdSourceMapper;
import com.nexusiam.sync.mapper.UserLinkMapper;
import com.nexusiam.sync.spi.DirectoryPasswordPort;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * 外部目录口令校验的实现：绑定关系 → 身份源显式命中 → 连接器 bind。
 *
 * <p>三道闸的顺序是刻意的：先查绑定再装配配置，未绑定的本地账号（绝大多数）连凭据解密都不会触发，
 * 开关关闭时既有登录链路只多一次索引查询，行为不变。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class DirectoryPasswordPortImpl implements DirectoryPasswordPort {

    private final UserLinkMapper userLinkMapper;
    private final IdSourceMapper idSourceMapper;
    private final ConnectorRegistry connectorRegistry;
    /**
     * 配置装配复用引擎的 {@code toSourceConfig}（解密 config、还原 matchKeys），与
     * {@code SyncPushRetryService} 同一手法用 {@link ObjectProvider} 延迟取，不另行实现一份解密逻辑。
     */
    private final ObjectProvider<SyncEngine> syncEngineProvider;

    @Override
    public Optional<VerifiedSource> verify(long tenantId, Long userId, String username, String email,
                                           String password) {
        // 空口令连库都不查：AD 对「DN 正确 + 空密码」的 simple bind 会返回成功
        if (userId == null || password == null || password.isBlank()) {
            return Optional.empty();
        }
        // 必须已有 ID_SOURCE 绑定，否则任何本地账号都能拿域口令来撞库并接管账号。
        // 租户手写隔离：每一处谓词都显式带 tenant_id，不依赖任何拦截器。
        List<UserLinkEntity> links = userLinkMapper.selectList(new LambdaQueryWrapper<UserLinkEntity>()
                .eq(UserLinkEntity::getTenantId, tenantId)
                .eq(UserLinkEntity::getUserId, userId)
                .eq(UserLinkEntity::getProviderKind, UserLinkEntity.KIND_ID_SOURCE)
                .eq(UserLinkEntity::getStatus, SyncConstants.SOURCE_ACTIVE)
                .orderByAsc(UserLinkEntity::getProviderId));
        Set<Long> sourceIds = new LinkedHashSet<>();
        for (UserLinkEntity link : links) {
            if (link.getProviderId() != null) {
                sourceIds.add(link.getProviderId());
            }
        }
        if (sourceIds.isEmpty()) {
            return Optional.empty();
        }
        List<IdSourceEntity> sources = idSourceMapper.selectList(new LambdaQueryWrapper<IdSourceEntity>()
                .eq(IdSourceEntity::getTenantId, tenantId)
                .in(IdSourceEntity::getId, sourceIds)
                .eq(IdSourceEntity::getStatus, SyncConstants.SOURCE_ACTIVE)
                .in(IdSourceEntity::getType, List.of(SyncConstants.TYPE_LDAP, SyncConstants.TYPE_AD))
                // 一个人可能绑了两个域：按 id 升序逐个试，结果可复现，不靠数据库返回顺序
                .orderByAsc(IdSourceEntity::getId));
        for (IdSourceEntity source : sources) {
            Optional<VerifiedSource> verified = verifyAgainst(source, username, email, password);
            if (verified.isPresent()) {
                return verified;
            }
        }
        return Optional.empty();
    }

    private Optional<VerifiedSource> verifyAgainst(IdSourceEntity source, String username, String email,
                                                   String password) {
        IdentitySourceConnector connector = connectorRegistry.find(source.getType()).orElse(null);
        // 只有 LDAP 家族能 bind；AdConnector 继承 LdapConnector，一个 instanceof 覆盖两种类型
        if (!(connector instanceof LdapConnector ldap)) {
            return Optional.empty();
        }
        SourceConfig cfg;
        try {
            cfg = syncEngineProvider.getObject().toSourceConfig(source);
        } catch (RuntimeException e) {
            log.warn("身份源 {} 配置装配失败，本次口令校验按失败处理: {}",
                    source.getId(), e.getClass().getSimpleName());
            return Optional.empty();
        }
        // 缺省即关闭：键不存在、值不是显式真，都不许当放行方向
        if (!cfg.boolVal(SyncConstants.CONFIG_ALLOW_DIRECTORY_BIND, false)) {
            return Optional.empty();
        }
        if (!ldap.verifyPassword(cfg, username, email, password)) {
            return Optional.empty();
        }
        return Optional.of(new VerifiedSource(source.getId(), source.getType()));
    }
}
package com.nexusiam.sync.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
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
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 域口令校验的<b>准入判据</b>：绑定关系 → 身份源显式命中 → 才轮到连接器 bind。
 *
 * <p>桩库按 wrapper 里确实写下的谓词过滤行，而不是无条件返回夹具：谓词漏写一项
 * （尤其是手写的 {@code tenant_id}），别的租户或已停用的源就会被放进来，测试当场失败。
 * 这样「跨租户不可用」「停用不可用」才是被验证的行为，而不是一句注释。</p>
 *
 * <p>另一半固定缺省方向：{@code allowDirectoryBind} 不存在或为假都必须等于关闭，
 * 任何一项缺省都不许朝放行方向解释；配置装配失败同样按失败处理，不把异常抛成 500。</p>
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class DirectoryPasswordPortImplTest {

    private static final long TENANT = 1L;
    private static final long OTHER_TENANT = 2L;
    private static final Long USER_ID = 42L;
    private static final Long SOURCE_ID = 9L;
    private static final String USERNAME = "alice";
    private static final String EMAIL = "alice@example.com";
    private static final String PASSWORD = "S3cret-pass";

    @Mock
    private UserLinkMapper userLinkMapper;
    @Mock
    private IdSourceMapper idSourceMapper;
    @Mock
    private ConnectorRegistry connectorRegistry;
    @Mock
    private ObjectProvider<SyncEngine> syncEngineProvider;
    @Mock
    private SyncEngine syncEngine;
    @Mock
    private LdapConnector ldapConnector;

    private DirectoryPasswordPortImpl port;
    private LambdaQueryWrapper<UserLinkEntity> linkWrapper;
    private LambdaQueryWrapper<IdSourceEntity> sourceWrapper;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UserLinkEntity.class);
        TableInfoHelper.initTableInfo(assistant, IdSourceEntity.class);
    }

    @BeforeEach
    void setUp() {
        port = new DirectoryPasswordPortImpl(userLinkMapper, idSourceMapper, connectorRegistry, syncEngineProvider);
        lenient().when(syncEngineProvider.getObject()).thenReturn(syncEngine);
        lenient().when(connectorRegistry.find(anyString())).thenReturn(Optional.of(ldapConnector));
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    // ============================== 空口令 ==============================

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   ", "\t\n"})
    @DisplayName("空 / 纯空白 / null 口令：库都不查，目录更不连")
    void blankPasswordNeverTouchesDatabaseOrDirectory(String password) {
        assertTrue(port.verify(TENANT, USER_ID, USERNAME, EMAIL, password).isEmpty());

        verifyNoInteractions(userLinkMapper, idSourceMapper, ldapConnector);
    }

    // ============================== 绑定关系 ==============================

    @Test
    @DisplayName("没有 ID_SOURCE 绑定的本地账号：绝不触达目录，也不去查身份源")
    void userWithoutLinkNeverReachesDirectory() {
        givenLinks();
        givenSources(source(SOURCE_ID, TENANT, SyncConstants.TYPE_AD, SyncConstants.SOURCE_ACTIVE));

        assertTrue(port.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD).isEmpty());

        verify(idSourceMapper, never()).selectList(any());
        verifyNoInteractions(ldapConnector);
    }

    @Test
    @DisplayName("绑定行不是 ACTIVE：不可用")
    void inactiveLinkIsNotUsable() {
        givenLinks(link(TENANT, SOURCE_ID, "DISABLED"));
        givenSources(source(SOURCE_ID, TENANT, SyncConstants.TYPE_AD, SyncConstants.SOURCE_ACTIVE));

        assertTrue(port.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD).isEmpty());

        verifyNoInteractions(ldapConnector);
    }

    @Test
    @DisplayName("联邦那条 UPSTREAM_IDP 绑定不算身份源绑定：provider_kind 必须进谓词")
    void upstreamIdpLinkIsNotAnIdSourceLink() {
        UserLinkEntity federated = link(TENANT, SOURCE_ID, SyncConstants.SOURCE_ACTIVE);
        federated.setProviderKind(UserLinkEntity.KIND_UPSTREAM_IDP);
        givenLinks(federated);
        givenSources(source(SOURCE_ID, TENANT, SyncConstants.TYPE_AD, SyncConstants.SOURCE_ACTIVE));

        assertTrue(port.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD).isEmpty());

        verifyNoInteractions(ldapConnector);
    }

    @Test
    @DisplayName("别的租户的绑定行不可用")
    void crossTenantLinkIsNotUsable() {
        givenLinks(link(OTHER_TENANT, SOURCE_ID, SyncConstants.SOURCE_ACTIVE));
        givenSources(source(SOURCE_ID, OTHER_TENANT, SyncConstants.TYPE_AD, SyncConstants.SOURCE_ACTIVE));

        assertTrue(port.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD).isEmpty());

        verifyNoInteractions(ldapConnector);
    }

    // ============================== 身份源显式命中 ==============================

    @Test
    @DisplayName("跨租户的身份源不可用：绑定在本租户，源在别的租户")
    void crossTenantSourceIsNotUsable() {
        givenLinks(link(TENANT, SOURCE_ID, SyncConstants.SOURCE_ACTIVE));
        givenSources(source(SOURCE_ID, OTHER_TENANT, SyncConstants.TYPE_AD, SyncConstants.SOURCE_ACTIVE));

        assertTrue(port.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD).isEmpty());

        verifyNoInteractions(ldapConnector);
    }

    @Test
    @DisplayName("身份源已停用：不可用")
    void disabledSourceIsNotUsable() {
        givenLinks(link(TENANT, SOURCE_ID, SyncConstants.SOURCE_ACTIVE));
        givenSources(source(SOURCE_ID, TENANT, SyncConstants.TYPE_AD, SyncConstants.SOURCE_DISABLED));

        assertTrue(port.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD).isEmpty());

        verifyNoInteractions(ldapConnector);
    }

    @Test
    @DisplayName("非 LDAP / AD 类型：不可用")
    void nonDirectorySourceTypeIsNotUsable() {
        givenLinks(link(TENANT, SOURCE_ID, SyncConstants.SOURCE_ACTIVE));
        givenSources(source(SOURCE_ID, TENANT, SyncConstants.TYPE_SCIM, SyncConstants.SOURCE_ACTIVE));

        assertTrue(port.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD).isEmpty());

        verifyNoInteractions(ldapConnector);
    }

    @Test
    @DisplayName("config 里没有 allowDirectoryBind 键：缺省关闭，绝不 bind")
    void switchAbsentMeansOff() {
        givenEnabledSource(null);

        assertTrue(port.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD).isEmpty());

        verify(ldapConnector, never()).verifyPassword(any(), any(), any(), any());
    }

    @Test
    @DisplayName("allowDirectoryBind 显式为假：关闭，绝不 bind")
    void switchFalseMeansOff() {
        givenEnabledSource(false);

        assertTrue(port.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD).isEmpty());

        verify(ldapConnector, never()).verifyPassword(any(), any(), any(), any());
    }

    @Test
    @DisplayName("开关键不算凭据键：出参脱敏后仍是布尔真，控制台的开关才读得出、关得掉")
    void switchKeySurvivesCredentialMasking() {
        // isSensitiveKey 除了精确名单还按键名片段兜底。叫 passwordLogin 会命中 "password" 片段，
        // maskTree 把 true 换成 ******，开关永远显示关闭，而且再也关不掉——看着已经是关的，点一下反而是开。
        assertFalse(SourceConfigSecrets.isSensitiveKey(SyncConstants.CONFIG_ALLOW_DIRECTORY_BIND),
                "开关键被判成凭据键，出参会被脱敏成掩码");

        Map<String, Object> masked = new SourceConfigSecrets(null)
                .maskTree(Map.of(SyncConstants.CONFIG_ALLOW_DIRECTORY_BIND, Boolean.TRUE,
                        "bindPassword", "plain"));

        assertEquals(Boolean.TRUE, masked.get(SyncConstants.CONFIG_ALLOW_DIRECTORY_BIND));
        assertEquals(SourceConfigSecrets.MASK, masked.get("bindPassword"));
    }

    @Test
    @DisplayName("连接器不是 LDAP 家族：不装配配置也不 bind")
    void nonLdapConnectorIsNeverAskedToBind() {
        givenLinks(link(TENANT, SOURCE_ID, SyncConstants.SOURCE_ACTIVE));
        givenSources(source(SOURCE_ID, TENANT, SyncConstants.TYPE_AD, SyncConstants.SOURCE_ACTIVE));
        when(connectorRegistry.find(SyncConstants.TYPE_AD))
                .thenReturn(Optional.of(mock(IdentitySourceConnector.class)));

        assertTrue(port.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD).isEmpty());

        verify(syncEngine, never()).toSourceConfig(any());
        verifyNoInteractions(ldapConnector);
    }

    // ============================== bind 结果 ==============================

    @Test
    @DisplayName("开关开启且 bind 通过：返回命中的身份源，IAM 侧用户名 / 邮箱 / 口令原样递给连接器")
    void switchOnAndBindSucceedsReturnsSource() {
        SourceConfig cfg = givenEnabledSource(true);
        when(ldapConnector.verifyPassword(cfg, USERNAME, EMAIL, PASSWORD)).thenReturn(true);

        Optional<DirectoryPasswordPort.VerifiedSource> verified =
                port.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD);

        assertTrue(verified.isPresent());
        assertEquals(SOURCE_ID, verified.get().sourceId());
        assertEquals(SyncConstants.TYPE_AD, verified.get().sourceType());
    }

    @Test
    @DisplayName("bind 未通过：返回空，由调用方落进既有失败分支")
    void bindRejectionIsFailure() {
        SourceConfig cfg = givenEnabledSource(true);
        when(ldapConnector.verifyPassword(cfg, USERNAME, EMAIL, PASSWORD)).thenReturn(false);

        assertTrue(port.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD).isEmpty());
    }

    @Test
    @DisplayName("配置装配失败（凭据解密不了）：按失败处理，不抛出去也不 bind")
    void configAssemblyFailureIsFailClosed() {
        givenLinks(link(TENANT, SOURCE_ID, SyncConstants.SOURCE_ACTIVE));
        IdSourceEntity source = source(SOURCE_ID, TENANT, SyncConstants.TYPE_AD, SyncConstants.SOURCE_ACTIVE);
        givenSources(source);
        when(syncEngine.toSourceConfig(source))
                .thenThrow(new BizException(ErrorCode.ID_SOURCE_CONNECT_FAILED, "身份源凭据解密失败"));

        assertTrue(port.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD).isEmpty());

        verifyNoInteractions(ldapConnector);
    }

    @Test
    @DisplayName("一个人绑了两个域：按源 id 升序逐个试，结果可复现")
    void multipleSourcesAreTriedInIdOrder() {
        givenLinks(link(TENANT, 10L, SyncConstants.SOURCE_ACTIVE), link(TENANT, SOURCE_ID, SyncConstants.SOURCE_ACTIVE));
        IdSourceEntity second = source(10L, TENANT, SyncConstants.TYPE_AD, SyncConstants.SOURCE_ACTIVE);
        IdSourceEntity first = source(SOURCE_ID, TENANT, SyncConstants.TYPE_AD, SyncConstants.SOURCE_ACTIVE);
        // 夹具刻意倒序给出：顺序必须来自 SQL 的 ORDER BY，而不是数据库碰巧的返回顺序
        givenSources(second, first);
        SourceConfig firstCfg = givenConfig(first, true);
        SourceConfig secondCfg = givenConfig(second, true);
        when(ldapConnector.verifyPassword(firstCfg, USERNAME, EMAIL, PASSWORD)).thenReturn(false);
        when(ldapConnector.verifyPassword(secondCfg, USERNAME, EMAIL, PASSWORD)).thenReturn(true);

        Optional<DirectoryPasswordPort.VerifiedSource> verified =
                port.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD);

        assertTrue(verified.isPresent());
        assertEquals(10L, verified.get().sourceId());
        InOrder order = inOrder(ldapConnector);
        order.verify(ldapConnector).verifyPassword(firstCfg, USERNAME, EMAIL, PASSWORD);
        order.verify(ldapConnector).verifyPassword(secondCfg, USERNAME, EMAIL, PASSWORD);
        assertTrue(sourceWrapper.getTargetSql().contains("ORDER BY id ASC"),
                "没有 ORDER BY，多域场景下先试哪个域就不可复现");
    }

    // ============================== 手写租户隔离 ==============================

    @Test
    @DisplayName("两条查询都显式带 tenant_id：本工程没有租户拦截器，漏写就是跨租户读")
    void tenantPredicateIsExplicitInBothQueries() {
        givenEnabledSource(true);

        port.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD);

        assertTrue(linkWrapper.getTargetSql().contains("tenant_id"));
        assertTrue(sourceWrapper.getTargetSql().contains("tenant_id"));
        Collection<Object> linkParams = linkWrapper.getParamNameValuePairs().values();
        Collection<Object> sourceParams = sourceWrapper.getParamNameValuePairs().values();
        assertTrue(linkParams.contains(TENANT));
        assertTrue(sourceParams.contains(TENANT));
        assertTrue(linkParams.contains(UserLinkEntity.KIND_ID_SOURCE));
        assertTrue(linkParams.contains(SyncConstants.SOURCE_ACTIVE));
        assertTrue(sourceParams.contains(SyncConstants.SOURCE_ACTIVE));
    }

    // ============================== 夹具与桩库 ==============================

    private SourceConfig givenEnabledSource(Boolean passwordLogin) {
        givenLinks(link(TENANT, SOURCE_ID, SyncConstants.SOURCE_ACTIVE));
        IdSourceEntity source = source(SOURCE_ID, TENANT, SyncConstants.TYPE_AD, SyncConstants.SOURCE_ACTIVE);
        givenSources(source);
        return givenConfig(source, passwordLogin);
    }

    private SourceConfig givenConfig(IdSourceEntity source, Boolean passwordLogin) {
        Map<String, Object> raw = new LinkedHashMap<>();
        raw.put("url", "ldaps://dc01.corp.example.com:636");
        raw.put("baseDn", "dc=corp,dc=example,dc=com");
        if (passwordLogin != null) {
            raw.put(SyncConstants.CONFIG_ALLOW_DIRECTORY_BIND, passwordLogin);
        }
        SourceConfig cfg = SourceConfig.builder()
                .sourceId(source.getId())
                .tenantId(source.getTenantId())
                .type(source.getType())
                .config(raw)
                .build();
        when(syncEngine.toSourceConfig(source)).thenReturn(cfg);
        return cfg;
    }

    /** 桩库只返回满足 wrapper 全部谓词的行；参数是懒填充的，读之前必须先 getTargetSql()。 */
    private void givenLinks(UserLinkEntity... rows) {
        when(userLinkMapper.selectList(any())).thenAnswer(invocation -> {
            LambdaQueryWrapper<UserLinkEntity> wrapper = invocation.getArgument(0);
            wrapper.getTargetSql();
            linkWrapper = wrapper;
            Collection<Object> params = wrapper.getParamNameValuePairs().values();
            return Arrays.stream(rows)
                    .filter(row -> params.containsAll(List.of(row.getTenantId(), row.getUserId(),
                            row.getProviderKind(), row.getStatus())))
                    .toList();
        });
    }

    /** 同上，并按 SQL 里写下的 ORDER BY id 升序返回。 */
    private void givenSources(IdSourceEntity... rows) {
        when(idSourceMapper.selectList(any())).thenAnswer(invocation -> {
            LambdaQueryWrapper<IdSourceEntity> wrapper = invocation.getArgument(0);
            wrapper.getTargetSql();
            sourceWrapper = wrapper;
            Collection<Object> params = wrapper.getParamNameValuePairs().values();
            List<IdSourceEntity> matched = new ArrayList<>(Arrays.stream(rows)
                    .filter(row -> params.containsAll(List.of(row.getTenantId(), row.getId(),
                            row.getStatus(), row.getType())))
                    .toList());
            matched.sort(Comparator.comparing(IdSourceEntity::getId));
            return matched;
        });
    }

    private static UserLinkEntity link(Long tenantId, Long sourceId, String status) {
        return UserLinkEntity.builder()
                .id(1L)
                .tenantId(tenantId)
                .userId(USER_ID)
                .providerType(SyncConstants.TYPE_AD)
                .providerKind(UserLinkEntity.KIND_ID_SOURCE)
                .providerId(sourceId)
                .openId("guid-alice")
                .status(status)
                .build();
    }

    /** IdSourceEntity 只有 @Data，没有 @Builder。 */
    private static IdSourceEntity source(Long id, Long tenantId, String type, String status) {
        IdSourceEntity entity = new IdSourceEntity();
        entity.setId(id);
        entity.setTenantId(tenantId);
        entity.setType(type);
        entity.setStatus(status);
        entity.setCode("corp-" + id);
        entity.setName("Corp AD " + id);
        return entity;
    }
}
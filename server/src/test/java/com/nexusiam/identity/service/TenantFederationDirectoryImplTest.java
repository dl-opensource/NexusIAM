package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.common.tenant.TenantFederationDirectory;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.identity.entity.TenantFederationEntity;
import com.nexusiam.identity.mapper.TenantFederationMapper;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 跨租户联邦目录：租户等值断言唯一的例外来源，因此它的每一条「返回 empty」都是安全断言。
 *
 * <p>固定三项事实：一是 guest 租户关闭 {@code federation_enabled} 后，<b>已建立</b>的授权
 * 必须立即失效（仅在创建时校验一次会使该开关不生效）；二是 CSV 的解析口径与界面声明一致
 * （留空 = 不限制，而非全部拒绝）；三是方向不可交换。</p>
 */
class TenantFederationDirectoryImplTest {

    private static final Long HOME = 7L;
    private static final Long GUEST = 9L;
    private static final Long APP_ID = 31L;

    private TenantFederationMapper federationMapper;
    private TenantResolver tenantResolver;
    private TenantFederationDirectoryImpl directory;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, TenantFederationEntity.class);
    }

    @BeforeEach
    void setUp() {
        federationMapper = mock(TenantFederationMapper.class);
        tenantResolver = mock(TenantResolver.class);
        directory = new TenantFederationDirectoryImpl(federationMapper, tenantResolver);
        guestOptedIn(true);
    }

    @Test
    @DisplayName("guest 租户关闭联邦开关后：已建立的授权立即失效，无需查库")
    void aGuestThatOptedOutInvalidatesAnExistingGrant() {
        guestOptedIn(false);

        assertTrue(directory.active(HOME, GUEST).isEmpty());
        verifyNoInteractions(federationMapper);
    }

    @Test
    @DisplayName("guest 租户查不到（被删了）时按未开启处理，不是按开启处理")
    void anUnknownGuestTenantIsTreatedAsOptedOut() {
        when(tenantResolver.resolveById(GUEST)).thenReturn(Optional.empty());

        assertTrue(directory.active(HOME, GUEST).isEmpty());
        verifyNoInteractions(federationMapper);
    }

    @Test
    @DisplayName("没有 ACTIVE 授权时返回 empty——调用方据此继续拒绝跨租户")
    void noActiveRowMeansNoException() {
        when(federationMapper.selectOne(any())).thenReturn(null);

        assertTrue(directory.active(HOME, GUEST).isEmpty());
    }

    @Test
    @DisplayName("方向不可交换，同租户对自己也不构成联邦")
    void theDirectionIsNotSwappableAndSelfFederationIsNotAThing() {
        assertTrue(directory.active(GUEST, HOME).isEmpty(), "反向要另有一条记录，不能由这一条推出来");
        assertTrue(directory.active(HOME, HOME).isEmpty());
        assertTrue(directory.active(null, GUEST).isEmpty());
        assertTrue(directory.active(HOME, null).isEmpty());
        verifyNoInteractions(federationMapper);
    }

    @Test
    @DisplayName("两个清单留空都表示不限制，与界面上那两句 tooltip 一致")
    void blankAllowListsMeanUnrestricted() {
        stubRow(null, null, 3600);

        TenantFederationDirectory.FederationRef ref = directory.active(HOME, GUEST).orElseThrow();

        assertTrue(ref.allowsApp(APP_ID));
        assertTrue(ref.allowsApp(999L));
        assertTrue(ref.allowsRole("ANY_ROLE"));
        assertFalse(ref.allowsApp(null), "应用 id 缺失时不得按「不限制」通过");
        assertFalse(ref.allowsRole(null));
    }

    @Test
    @DisplayName("清单非空时只放行清单内的项，角色编码大小写与空格不敏感")
    void nonBlankAllowListsAreExclusive() {
        stubRow("31, 32 ,bad", " reader , AUDITOR ", 600);

        TenantFederationDirectory.FederationRef ref = directory.active(HOME, GUEST).orElseThrow();

        assertEquals(Set.of(31L, 32L), ref.allowedAppIds(), "手填 CSV 里的错字忽略掉，不让整条授权失效");
        assertTrue(ref.allowsApp(31L));
        assertFalse(ref.allowsApp(33L));
        assertTrue(ref.allowsRole("reader"));
        assertTrue(ref.allowsRole("  Reader  "));
        assertFalse(ref.allowsRole("writer"));
        assertEquals(600, ref.sessionTtlSeconds());
    }

    @Test
    @DisplayName("TTL 缺失按 0 处理：调用方据此不收紧会话时长，而不是把会话缩成 0")
    void aMissingTtlDoesNotShrinkTheSessionToNothing() {
        stubRow(null, null, null);

        assertEquals(0, directory.active(HOME, GUEST).orElseThrow().sessionTtlSeconds());
    }

    private void guestOptedIn(boolean enabled) {
        when(tenantResolver.resolveById(GUEST)).thenReturn(Optional.of(
                new TenantResolver.TenantInfo(GUEST, "guest", "客租户", "ACTIVE", enabled)));
    }

    private void stubRow(String appIds, String roleCodes, Integer ttl) {
        TenantFederationEntity entity = new TenantFederationEntity();
        entity.setHomeTenantId(HOME);
        entity.setGuestTenantId(GUEST);
        entity.setAllowedAppIds(appIds);
        entity.setAllowedRoleCodes(roleCodes);
        entity.setSessionTtlSeconds(ttl);
        entity.setStatus("ACTIVE");
        when(federationMapper.selectOne(any())).thenReturn(entity);
    }
}
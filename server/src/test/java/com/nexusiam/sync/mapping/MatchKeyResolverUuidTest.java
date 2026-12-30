package com.nexusiam.sync.mapping;

import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.sync.mapper.UserLinkMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 固定 {@link MatchKeyResolver#KEY_UUID} 这一档匹配键。
 *
 * <p>它是五个匹配键里唯一不会误认用户的一档：值是系统生成的随机串，全局唯一且不可复用，
 * 命名空间不对就直接落空。相比之下 email 可改可复用、mobile 会被运营商回收，
 * 而源系统的自增 id 与本站自增主键<b>必然</b>重号，这也是 {@code id} 刻意不作为匹配键的原因
 * （那一条由 {@code FieldMapperUuidTargetTest} 覆盖）。</p>
 *
 * <p>本类要防的不是「uuid 匹配不上」，那只会让同步多建一个账号，可见；
 * 要防的是「uuid 在不该生效的地方生效」：{@code resolve} 命中即停止，
 * 一旦它被加入默认优先级，所有既有身份源的匹配行为会在一次升级里静默变化：
 * 而它们的源侧根本没有 uuid 这一列，变化表现为原本命中 username 的记录突然全部落空、批量建号。</p>
 */
class MatchKeyResolverUuidTest {

    private static final long TENANT = 7L;
    private static final long SOURCE_ID = 3L;
    private static final String UUID = "3f9a1c7b6d5e4f20817a6b5c4d3e2f10";

    private final UserDirectoryPort directory = mock(UserDirectoryPort.class);
    private final UserLinkMapper userLinkMapper = mock(UserLinkMapper.class);
    private final MatchKeyResolver resolver = new MatchKeyResolver(directory, userLinkMapper);

    @Test
    @DisplayName("配了 uuid 且命中：返回那个用户，matchedBy 记成 uuid，值先 trim")
    void theUuidTierMatchesOnAnExactLookup() {
        when(directory.findByUuid(TENANT, UUID)).thenReturn(Optional.of(principal(42L)));

        MatchKeyResolver.MatchResult result = resolver.resolve(TENANT, SOURCE_ID, "DATABASE",
                MappedUser.builder().uuid("  " + UUID + "  ").build(), List.of(MatchKeyResolver.KEY_UUID));

        assertTrue(result.matched());
        assertEquals(Long.valueOf(42L), result.getUserId());
        assertEquals(MatchKeyResolver.KEY_UUID, result.getMatchedBy(),
                "matchedBy 会被写进 nxi_user_link 与同步日志，它是「这条记录凭什么认到这个人」的唯一凭据");
        assertEquals(UUID, result.getMatchedValue(), "带空格的源值要先 trim 再记，否则台账里两种形状并存");
    }

    @Test
    @DisplayName("源值为空时这一档落空，继续往下走而不是整条判定为「没匹配上」")
    void aBlankSourceUuidSkipsTheTierAndContinues() {
        when(directory.findByUsername(TENANT, "u-1")).thenReturn(Optional.of(principal(42L)));

        MatchKeyResolver.MatchResult result = resolver.resolve(TENANT, SOURCE_ID, "DATABASE",
                MappedUser.builder().uuid("   ").username("u-1").build(),
                List.of(MatchKeyResolver.KEY_UUID, MatchKeyResolver.KEY_USERNAME));

        assertTrue(result.matched());
        assertEquals(MatchKeyResolver.KEY_USERNAME, result.getMatchedBy());
        // findByUuid 确实被问了（实参是 null），落空由 UserDirectoryPortImpl.selectOne 的空值守卫保证，
        // 不会真的发一条 WHERE uuid = NULL 出去
        verify(directory).findByUuid(TENANT, null);
    }

    @Test
    @DisplayName("没配 uuid 时它不参与：默认优先级里没有它，源侧有值也不查")
    void uuidIsInertUnlessItIsExplicitlyConfigured() {
        MatchKeyResolver.MatchResult result = resolver.resolve(TENANT, SOURCE_ID, "DATABASE",
                MappedUser.builder().uuid(UUID).username("u-1").build(), null);

        assertFalse(result.matched(), "默认档位里没有任何一档能命中，这条断言的夹具是干净的");
        verify(directory, never()).findByUuid(any(), any());
    }

    @Test
    @DisplayName("命中即停止：排在前面的一档命中了，后面的 uuid 就不再问")
    void theFirstHitStopsTheSearch() {
        when(directory.findByUsername(TENANT, "u-1")).thenReturn(Optional.of(principal(42L)));

        MatchKeyResolver.MatchResult result = resolver.resolve(TENANT, SOURCE_ID, "DATABASE",
                MappedUser.builder().username("u-1").uuid(UUID).build(),
                List.of(MatchKeyResolver.KEY_USERNAME, MatchKeyResolver.KEY_UUID));

        assertEquals(Long.valueOf(42L), result.getUserId());
        assertEquals(MatchKeyResolver.KEY_USERNAME, result.getMatchedBy());
        verify(directory, never()).findByUuid(any(), any());
    }

    @Test
    @DisplayName("查回来的主体连 id 都没有就不算命中：matchedBy 写了 uuid 而 userId 是 null 会污染台账")
    void aPrincipalWithoutAnIdIsNotAMatch() {
        when(directory.findByUuid(TENANT, UUID)).thenReturn(Optional.of(UserPrincipal.builder().uuid(UUID).build()));

        MatchKeyResolver.MatchResult result = resolver.resolve(TENANT, SOURCE_ID, "DATABASE",
                MappedUser.builder().uuid(UUID).build(), List.of(MatchKeyResolver.KEY_UUID));

        assertFalse(result.matched());
        assertNull(result.getUserId());
        assertNull(result.getMatchedBy(), "一个没有 userId 的 MatchResult 不该带着 matchedBy 走进台账");
    }

    private static UserPrincipal principal(long id) {
        return UserPrincipal.builder()
                .id(id)
                .tenantId(TENANT)
                .uuid(UUID)
                .username("u-1")
                .principalType(UserPrincipal.TYPE_USER)
                .build();
    }
}

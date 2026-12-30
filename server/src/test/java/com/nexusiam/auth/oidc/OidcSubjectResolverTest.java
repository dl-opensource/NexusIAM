package com.nexusiam.auth.oidc;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.nexusiam.app.service.OidcClientRegistrar;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserDirectoryPort;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 断言 {@link OidcSubjectResolver} 的三档取值与回落级联。
 *
 * <p>本类运行在<b>每一次令牌签发、每一次 /userinfo、每一张登出令牌</b>上，而它的错误形态
 * 都不是异常：返回 null 会使 {@code tokenCustomizer} 保持 SAS 写下的 {@code principal.getName()}
 * （登录名），于是接入方的账号关联键隐式变成可改可复用的用户名；返回空串会使令牌的
 * {@code sub} 为空串，严格的客户端库直接拒收整张 JWT；抛异常则影响终端用户的令牌请求。
 * 三种都不会出现在日志里，只表现为接入方系统的数据不一致。</p>
 *
 * <p>因此本类的判据是「任何一档、任何主体形态，都不返回 null 或空串」，
 * 而不是「三档各返回一个值」，后者在回落链断开时仍会通过。</p>
 *
 * <p>另有一条安全判据单独断言：回落要记 WARN（否则管理员无法发现配置了取不到值的来源），
 * 而 WARN 里<b>只能有用户 id，不能有邮箱</b>。日志文件会被采集、归档并交给运维排障，
 * 把邮箱写进去等于把个人信息扩散到访问控制更弱的位置。</p>
 */
class OidcSubjectResolverTest {

    private static final long TENANT = 7L;
    private static final long USER_ID = 11L;
    private static final String NUMERIC_ID = "11";
    /** 32 位小写十六进制，与 {@code CodecUtils.uuid()} 的产出同形。 */
    private static final String UUID = "3f9a1c7b6d5e4f20817a6b5c4d3e2f10";
    private static final String EMAIL = "zhangsan@acme.test";

    private ObjectProvider<UserDirectoryPort> directoryProvider;
    private UserDirectoryPort directory;
    private OidcSubjectResolver resolver;

    private Logger resolverLog;
    private Level originalLevel;
    private ListAppender<ILoggingEvent> appender;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        directoryProvider = mock(ObjectProvider.class);
        directory = mock(UserDirectoryPort.class);
        resolver = new OidcSubjectResolver(directoryProvider);

        resolverLog = (Logger) LoggerFactory.getLogger(OidcSubjectResolver.class);
        originalLevel = resolverLog.getLevel();
        appender = new ListAppender<>();
        appender.start();
        resolverLog.addAppender(appender);
        resolverLog.setLevel(Level.WARN);
    }

    @AfterEach
    void tearDown() {
        resolverLog.detachAppender(appender);
        appender.stop();
        // 还原继承关系：surefire 默认复用 JVM，把这个静态 logger 的级别留在 WARN
        // 会使同一轮里其它类的 DEBUG 断言无提示地失效
        resolverLog.setLevel(originalLevel);
    }

    // ==================== 默认档 ====================

    @Test
    @DisplayName("ID 档恒返回数字主键，且连 ObjectProvider 都不碰——它是绝大多数应用的档位")
    void idTierIsTheDefaultAndNeverTouchesTheDirectory() {
        for (String raw : Arrays.asList("ID", "id", "  ID  ", null, "", "   ")) {
            assertEquals(NUMERIC_ID, resolver.resolve(principal(UUID, EMAIL), raw),
                    "sub 来源 " + raw + " 没有落到默认档");
        }
        verifyNoInteractions(directoryProvider, directory);
    }

    @Test
    @DisplayName("sourceOf 对它读不到的一切一律回落 ID：没有客户端、没有那个键、值是垃圾")
    void sourceOfFallsBackToIdForAnythingItCannotRead() {
        assertEquals(OidcSubjectResolver.SOURCE_ID, OidcSubjectResolver.sourceOf(null));
        // 内置控制台客户端不是 OidcClientRegistrar 写下的，ClientSettings 里没有这个标记
        assertEquals(OidcSubjectResolver.SOURCE_ID, OidcSubjectResolver.sourceOf(client(null)));
        assertEquals(OidcSubjectResolver.SOURCE_ID, OidcSubjectResolver.sourceOf(client("")));
        assertEquals(OidcSubjectResolver.SOURCE_ID, OidcSubjectResolver.sourceOf(client("USERNAME")));
        assertEquals(OidcSubjectResolver.SOURCE_ID, OidcSubjectResolver.sourceOf(client("email;drop")));
    }

    @Test
    @DisplayName("sourceOf 读的是镜像进 ClientSettings 的那一份，大小写与空格都不影响判定")
    void sourceOfReadsTheMirroredClientSetting() {
        assertEquals(OidcSubjectResolver.SOURCE_UUID, OidcSubjectResolver.sourceOf(client("uuid")));
        assertEquals(OidcSubjectResolver.SOURCE_UUID, OidcSubjectResolver.sourceOf(client("  UUID ")));
        assertEquals(OidcSubjectResolver.SOURCE_EMAIL, OidcSubjectResolver.sourceOf(client("Email")));
        assertEquals(OidcSubjectResolver.SOURCE_ID, OidcSubjectResolver.sourceOf(client("ID")));
        // 镜像那一步要是漏了，界面上选了 UUID 而令牌里还是数字主键，且全程无异常
        assertEquals(OidcSubjectResolver.SOURCE_UUID,
                OidcSubjectResolver.normalize(String.valueOf(client("UUID").getClientSettings()
                        .getSettings().get(OidcClientRegistrar.SETTING_SUB_SOURCE))));
    }

    // ==================== UUID 档 ====================

    @Test
    @DisplayName("UUID 档用主体快照里的 uuid，不去补查——新会话的快照一定带着它")
    void uuidTierUsesTheSnapshotValueWithoutReloading() {
        assertEquals(UUID, resolver.resolve(principal(UUID, EMAIL), "UUID"));
        verifyNoInteractions(directoryProvider, directory);
    }

    @Test
    @DisplayName("UUID 档取不到 uuid 时回落数字主键：升级前建立的会话快照里没有这一列")
    void uuidTierFallsBackToThePrimaryKeyWhenNoUuidCanBeFound() {
        when(directoryProvider.getIfAvailable()).thenReturn(directory);
        when(directory.findById(TENANT, USER_ID)).thenReturn(Optional.empty());

        assertEquals(NUMERIC_ID, resolver.resolve(principal(null, EMAIL), "UUID"));
        assertTrue(messages().stream().anyMatch(m -> m.contains("UUID") && m.contains(NUMERIC_ID)),
                "回落必须留痕，否则管理员看不出自己配的来源根本取不到值: " + messages());
    }

    // ==================== EMAIL 档 ====================

    @Test
    @DisplayName("EMAIL 档在用户有邮箱时就用邮箱")
    void emailTierUsesTheEmailWhenTheUserHasOne() {
        assertEquals(EMAIL, resolver.resolve(principal(UUID, EMAIL), "EMAIL"));
        verifyNoInteractions(directoryProvider, directory);
    }

    @Test
    @DisplayName("EMAIL 档的回落是 email → uuid → 数字主键，一级一级往下")
    void emailTierFallsBackToUuidThenToThePrimaryKey() {
        // 没有邮箱但有 uuid：回落 uuid。刻意不补查 —— 邮箱缺失是稳定状态，
        // 补查万一查出来就会让同一个会话中途换 sub，那正是本特性要排除的事
        assertEquals(UUID, resolver.resolve(principal(UUID, null), "EMAIL"));
        assertEquals(UUID, resolver.resolve(principal(UUID, "   "), "EMAIL"));
        verifyNoInteractions(directoryProvider, directory);

        when(directoryProvider.getIfAvailable()).thenReturn(directory);
        when(directory.findById(TENANT, USER_ID)).thenReturn(Optional.empty());
        // 两样都没有（旧快照），补查也查不到 → 数字主键
        assertEquals(NUMERIC_ID, resolver.resolve(principal(null, null), "EMAIL"));
    }

    // ==================== 惰性补查 ====================

    @Test
    @DisplayName("过期快照最多补查一次：补查是过渡期行为，不能变成每次签发都查一遍目录")
    void aStaleSnapshotIsReloadedExactlyOnce() {
        when(directoryProvider.getIfAvailable()).thenReturn(directory);
        when(directory.findById(TENANT, USER_ID)).thenReturn(Optional.of(principal(UUID, EMAIL)));

        assertEquals(UUID, resolver.resolve(principal(null, null), "UUID"));
        assertEquals(EMAIL, resolver.resolve(principal(null, null), "EMAIL"));
        verify(directory, times(2)).findById(TENANT, USER_ID);

        // 快照里有 email 就不该为 EMAIL 档补查（上一条已覆盖），这里钉 UUID 档的同款约束：
        // 快照里有 uuid 时一次都不查
        assertEquals(UUID, resolver.resolve(principal(UUID, null), "UUID"));
        verify(directory, times(2)).findById(TENANT, USER_ID);
    }

    @Test
    @DisplayName("补查抛异常时不外泄：签发路径绝不能把目录故障变成终端用户的令牌请求失败")
    void aReloadFailureNeverEscapesTheIssuancePath() {
        when(directoryProvider.getIfAvailable()).thenReturn(directory);
        when(directory.findById(anyLong(), anyLong())).thenThrow(new IllegalStateException("连接池耗尽"));

        assertEquals(NUMERIC_ID, resolver.resolve(principal(null, EMAIL), "UUID"));
        assertEquals(NUMERIC_ID, resolver.resolve(principal(null, null), "EMAIL"));
        assertEquals("10086", resolver.resolve(TENANT, 10086L, "UUID", "10086"));

        // 连 provider 都拿不到 bean 时同样要能签发
        when(directoryProvider.getIfAvailable()).thenReturn(null);
        assertEquals(NUMERIC_ID, resolver.resolve(principal(null, null), "UUID"));
    }

    // ==================== 兜底不变量 ====================

    @Test
    @DisplayName("任何一档、任何主体形状都不返回 null 或空串——这是本类的承重断言")
    void noTierEverReturnsNullOrBlank() {
        when(directoryProvider.getIfAvailable()).thenReturn(directory);
        when(directory.findById(any(), any())).thenReturn(Optional.empty());

        List<UserPrincipal> shapes = List.of(
                principal(UUID, EMAIL),
                principal(UUID, null),
                principal(null, EMAIL),
                principal(null, null),
                principal("   ", "   "),
                // 没有租户 id：load() 会提前返回 null，回落链必须自己站得住
                UserPrincipal.builder().id(USER_ID).uuid(UUID).email(EMAIL).build());

        for (UserPrincipal shape : shapes) {
            for (String source : Arrays.asList("ID", "UUID", "EMAIL", "垃圾值", null)) {
                String subject = resolver.resolve(shape, source);
                assertFalse(subject == null || subject.isBlank(),
                        "主体(id=" + shape.getId() + ", uuid=" + shape.getUuid()
                                + ", email=" + shape.getEmail() + ") 在来源 " + source
                                + " 下解析出了空 sub：接入方拿到一张 sub 为空的令牌会直接拒收，"
                                + "而 null 会让 tokenCustomizer 保持 SAS 写下的登录名 —— 两种都不该发生");
            }
        }
    }

    @Test
    @DisplayName("主体连 id 都没有时返回 null，让调用方保持 SAS 的默认 sub，而不是写一个空串进去")
    void aPrincipalWithoutAnIdResolvesToNullSoTheCallerKeepsTheSasDefault() {
        assertNull(resolver.resolve(null, "UUID"));
        assertNull(resolver.resolve(UserPrincipal.builder().uuid(UUID).build(), "UUID"));
        assertNull(resolver.resolve(UserPrincipal.builder().email(EMAIL).build(), "EMAIL"));
    }

    // ==================== 登出令牌那一档重载 ====================

    @Test
    @DisplayName("登出重载在默认档与机器会话上都不查目录：绝大多数部署所有 target 都是 ID 档")
    void theLogoutOverloadIsFreeOnTheDefaultTierAndForMachineSessions() {
        assertEquals("10086", resolver.resolve(TENANT, 10086L, null, "10086"));
        assertEquals("10086", resolver.resolve(TENANT, 10086L, "ID", "10086"));
        // userId == null 是机器会话（client_credentials / NHI），它没有 nxi_user 行可查
        assertEquals("svc-acme", resolver.resolve(TENANT, null, "UUID", "svc-acme"));
        assertEquals("svc-acme", resolver.resolve(TENANT, null, "EMAIL", "svc-acme"));
        verifyNoInteractions(directoryProvider, directory);
    }

    @Test
    @DisplayName("登出重载在 UUID / EMAIL 档按 (tenantId, userId) 补查主体，取到就用")
    void theLogoutOverloadResolvesUuidAndEmailThroughTheDirectory() {
        when(directoryProvider.getIfAvailable()).thenReturn(directory);
        when(directory.findById(TENANT, USER_ID)).thenReturn(Optional.of(principal(UUID, EMAIL)));

        assertEquals(UUID, resolver.resolve(TENANT, USER_ID, "UUID", NUMERIC_ID));
        assertEquals(EMAIL, resolver.resolve(TENANT, USER_ID, "EMAIL", NUMERIC_ID));
    }

    @Test
    @DisplayName("登出重载取不到主体时回落调用方给的值，绝不返回 null")
    void theLogoutOverloadFallsBackWhenThePrincipalCannotBeLoaded() {
        when(directoryProvider.getIfAvailable()).thenReturn(directory);
        when(directory.findById(anyLong(), anyLong())).thenReturn(Optional.empty());

        assertEquals(NUMERIC_ID, resolver.resolve(TENANT, USER_ID, "UUID", NUMERIC_ID));
        assertEquals(NUMERIC_ID, resolver.resolve(TENANT, USER_ID, "EMAIL", NUMERIC_ID));
        verify(directory, never()).findByUuid(any(), any());
    }

    // ==================== 日志里的个人信息 ====================

    @Test
    @DisplayName("回落 WARN 只报用户 id，绝不把邮箱写进日志")
    void fallbackWarningsNameTheUserIdAndNeverTheEmailAddress() {
        when(directoryProvider.getIfAvailable()).thenReturn(directory);
        when(directory.findById(any(), any())).thenReturn(Optional.empty());

        // 这一条是刻意挑的：主体<b>有</b>邮箱，UUID 档却因为取不到 uuid 而回落。
        // 于是「日志里没有邮箱」是一句真的会被违反的断言 —— 只要有人在消息里补一个
        // principal.getEmail()，这里立刻变红。反过来说，EMAIL 档的回落发生在邮箱缺失时，
        // 拿它当判据就是空转。
        resolver.resolve(principal(null, EMAIL), "UUID");
        resolver.resolve(principal(null, null), "EMAIL");
        resolver.resolve(TENANT, USER_ID, "UUID", NUMERIC_ID);
        resolver.resolve(principal(null, EMAIL), "USERNAME");

        List<String> logged = messages();
        assertFalse(logged.isEmpty(), "一条回落都没有被记录：要么是 WARN 被降级了，"
                + "要么是这个 appender 没挂上 —— 两种情况下本条断言都是空转");
        assertTrue(logged.stream().anyMatch(m -> m.contains(NUMERIC_ID)),
                "回落日志里连用户 id 都没有，运维没法定位是哪个人: " + logged);
        for (String message : logged) {
            assertFalse(message.contains(EMAIL),
                    "回落日志里出现了邮箱地址。日志文件会被采集、归档、交给运维排障，"
                            + "访问控制比令牌弱得多，个人信息不该散到那里去: " + message);
            assertFalse(message.contains("zhangsan"), "同上，邮箱的本地部分也不该出现: " + message);
        }
    }

    // ==================== 夹具 ====================

    private List<String> messages() {
        return appender.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
    }

    private static UserPrincipal principal(String uuid, String email) {
        return UserPrincipal.builder()
                .id(USER_ID)
                .tenantId(TENANT)
                .tenantCode("acme")
                .username("zhangsan")
                .displayName("张三")
                .uuid(uuid)
                .email(email)
                .principalType(UserPrincipal.TYPE_USER)
                .build();
    }

    /**
     * @param subSource 写进 {@code nexusiam.sub_source} 的值；传 null 表示这个键根本不存在
     */
    private static RegisteredClient client(String subSource) {
        ClientSettings.Builder settings = ClientSettings.builder();
        if (subSource != null) {
            settings.setting(OidcClientRegistrar.SETTING_SUB_SOURCE, subSource);
        }
        return RegisteredClient.withId("rc-1")
                .clientId("sample-oidc-app")
                .clientName("示例应用")
                .scope("openid")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://app.example.com/callback")
                .clientSettings(settings.build())
                .build();
    }
}

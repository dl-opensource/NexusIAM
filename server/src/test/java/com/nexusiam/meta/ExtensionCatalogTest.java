package com.nexusiam.meta;

import com.nexusiam.bootstrap.BuiltInCatalog;
import com.nexusiam.mfa.impl.factor.PushSenderRegistry;
import com.nexusiam.sso.federation.provider.ProviderRegistry;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.storage.StorageProvider;
import com.nexusiam.sync.service.IdentitySourceService;
import com.nexusiam.sync.vo.ConnectorCapabilityVO;
import com.nexusiam.sync.vo.SourceTypeVO;
import com.nexusiam.template.sms.SmsSenders;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 扩展点目录。
 *
 * <p>本用例断言的不是文案措辞，而是三条会静默出错的性质：
 * <b>可用性取自各模块自身的真实来源</b>（不在本类另建一份清单）、
 * <b>不可用的两种成因必须区分</b>（无实现与有实现但未配置，管理员的后续动作不同）、
 * 以及<b>每个配置入口的权限码均已播种</b>，最后一条是本项目对新增页面的强制约定。</p>
 */
class ExtensionCatalogTest {

    private final IdentitySourceService identitySourceService = mock(IdentitySourceService.class);
    private final ProviderRegistry providerRegistry = mock(ProviderRegistry.class);
    private final PushSenderRegistry pushSenderRegistry = mock(PushSenderRegistry.class);
    private final SmsSenders.SmsDispatchService smsDispatchService = mock(SmsSenders.SmsDispatchService.class);
    private final StorageProvider local = storage("LOCAL", true);
    private final StorageProvider s3 = storage("S3", true);

    private ExtensionCatalog catalog;

    /** 默认桩置于此处而非构造助手：助手在用例自身 stub 之后执行，会覆盖用例的桩。 */
    @BeforeEach
    void setUp() {
        when(identitySourceService.types()).thenReturn(List.of());
        when(providerRegistry.catalogs()).thenReturn(List.of());
        when(pushSenderRegistry.supports(anyString())).thenReturn(true);
        when(smsDispatchService.supports(anyString())).thenReturn(true);
        catalog = new ExtensionCatalog(identitySourceService, providerRegistry, pushSenderRegistry,
                smsDispatchService, List.of(local, s3));
    }

    private static StorageProvider storage(String type, boolean available) {
        StorageProvider provider = mock(StorageProvider.class);
        when(provider.type()).thenReturn(type);
        when(provider.available()).thenReturn(available);
        return provider;
    }

    private static SourceTypeVO source(String type, ConnectorCapabilityVO capabilities) {
        return new SourceTypeVO(type, capabilities != null, capabilities,
                List.of(), Set.of(), Set.of(), Set.of(), List.of(), List.of());
    }

    private static ExtensionPointVO pointOf(ExtensionCatalog catalog, String code) {
        return catalog.points().stream()
                .filter(point -> code.equals(point.getCode()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("缺少扩展点 " + code));
    }

    private static ExtensionPointVO.Item itemOf(ExtensionPointVO point, String type) {
        return point.getItems().stream()
                .filter(item -> type.equals(item.getType()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("扩展点 " + point.getCode() + " 缺少 " + type));
    }

    @Nested
    @DisplayName("目录形状与权限")
    class Shape {

        @Test
        @DisplayName("六个扩展点，顺序固定")
        void sixPointsInFixedOrder() {
            List<String> codes = catalog.points().stream().map(ExtensionPointVO::getCode).toList();
            assertEquals(List.of("IDENTITY_SOURCE", "UPSTREAM_IDP", "MFA_PUSH", "SMS", "MAIL", "STORAGE"), codes);
        }

        @Test
        @DisplayName("每个配置入口的权限码都已播种，且入口路由非空")
        void everyConfigPermissionIsSeeded() {
            Set<String> seeded = new LinkedHashSet<>();
            BuiltInCatalog.permissions().forEach(definition -> seeded.add(definition.code()));

            for (ExtensionPointVO point : catalog.points()) {
                assertNotNull(point.getConfigRoute(), point.getCode() + " 缺少配置入口");
                assertTrue(point.getConfigRoute().startsWith("/"), point.getCode() + " 入口必须是绝对路由");
                assertTrue(seeded.contains(point.getConfigPermission()),
                        point.getCode() + " 的入口权限码未播种: " + point.getConfigPermission());
                assertNotNull(point.getHowToExtend(), point.getCode() + " 缺少扩展说明");
            }
        }

        @Test
        @DisplayName("扩展说明一律点明要发版，不暗示可以运行时上传代码")
        void extensionIsAlwaysARelease() {
            for (ExtensionPointVO point : catalog.points()) {
                assertTrue(point.getHowToExtend().contains("发版"),
                        point.getCode() + " 的扩展说明必须说清需要发版");
            }
        }
    }

    @Nested
    @DisplayName("身份源连接器")
    class IdentitySources {

        @Test
        @DisplayName("七个能力位折算成中文标签，没开的位不出现")
        void capabilityBitsBecomeLabels() {
            when(identitySourceService.types()).thenReturn(List.of(
                    source("LDAP", new ConnectorCapabilityVO(true, true, true, false, false, false, true))));
            ExtensionPointVO.Item ldap = itemOf(pointOf(catalog, "IDENTITY_SOURCE"), "LDAP");

            assertEquals(List.of("全量拉取", "增量拉取", "组织树", "分页拉取"), ldap.getCapabilities());
            assertTrue(ldap.isAvailable());
            assertNull(ldap.getUnavailableReason());
            assertEquals("LDAP 目录", ldap.getLabel());
        }

        @Test
        @DisplayName("DDL 声明过但没注册连接器的类型标成不可用并说明原因")
        void unregisteredConnectorIsUnavailable() {
            when(identitySourceService.types()).thenReturn(List.of(SourceTypeVO.unavailable("SCIM")));
            ExtensionPointVO.Item scim = itemOf(pointOf(catalog, "IDENTITY_SOURCE"), "SCIM");

            assertFalse(scim.isAvailable());
            assertTrue(scim.getUnavailableReason().contains("没有注册"));
            assertEquals(List.of(), scim.getCapabilities());
        }

        @Test
        @DisplayName("没配中文名的新类型回落类型码，不显示空白")
        void unknownTypeFallsBackToItsCode() {
            when(identitySourceService.types()).thenReturn(List.of(
                    source("WORKDAY", new ConnectorCapabilityVO(true, false, false, false, false, false, false))));
            ExtensionPointVO.Item item = itemOf(pointOf(catalog, "IDENTITY_SOURCE"), "WORKDAY");

            assertEquals("WORKDAY", item.getLabel());
            assertEquals(List.of("全量拉取"), item.getCapabilities());
        }
    }

    @Nested
    @DisplayName("上游身份提供方")
    class Upstream {

        @Test
        @DisplayName("刻意未实现的类型原样带上 ProviderRegistry 给的原因")
        void unavailableUpstreamKeepsItsOwnReason() {
            String reason = "LDAP 是同步协议而非浏览器联邦登录协议，无法用于扫码/跳转登录";
            when(providerRegistry.catalogs()).thenReturn(List.of(ProviderCatalogVO.builder()
                    .type("LDAP").label("LDAP / Active Directory").group("ENTERPRISE")
                    .available(false).unavailableReason(reason).fields(List.of()).build()));

            ExtensionPointVO.Item ldap = itemOf(pointOf(catalog, "UPSTREAM_IDP"), "LDAP");
            assertFalse(ldap.isAvailable());
            // 原因必须来自那一位自己的真源，不能在目录里另写一句更笼统的
            assertEquals(reason, ldap.getUnavailableReason());
            assertEquals(List.of("企业协议"), ldap.getCapabilities());
        }

        @Test
        @DisplayName("分组与 PKCE 一起成为能力标签")
        void groupAndPkceBecomeCapabilities() {
            when(providerRegistry.catalogs()).thenReturn(List.of(ProviderCatalogVO.builder()
                    .type("GITHUB").label("GitHub").group("SOCIAL")
                    .available(true).supportsPkce(true).fields(List.of()).build()));

            ExtensionPointVO.Item github = itemOf(pointOf(catalog, "UPSTREAM_IDP"), "GITHUB");
            assertTrue(github.isAvailable());
            assertEquals(List.of("社交登录", "支持 PKCE"), github.getCapabilities());
        }
    }

    @Nested
    @DisplayName("短信与推送通道")
    class Channels {

        @Test
        @DisplayName("声明了但没注册发送实现的推送通道不可用")
        void declaredButUnregisteredPushIsUnavailable() {
            when(pushSenderRegistry.supports("WECOM")).thenReturn(false);
            ExtensionPointVO.Item wecom = itemOf(pointOf(catalog, "MFA_PUSH"), "WECOM");

            assertFalse(wecom.isAvailable());
            assertTrue(wecom.getUnavailableReason().contains("没有注册发送实现"));
        }

        @Test
        @DisplayName("站内推送不依赖移动端 SDK，企业 IM 通道真实出网")
        void pushCapabilitiesDistinguishInternalFromIm() {
            ExtensionPointVO point = pointOf(catalog, "MFA_PUSH");
            assertEquals(List.of("站内信 + 门户轮询", "不依赖移动端 SDK"),
                    itemOf(point, "INTERNAL").getCapabilities());
            assertEquals(List.of("真实出网的工作通知卡片", "无需接厂商回调"),
                    itemOf(point, "DINGTALK").getCapabilities());
        }

        @Test
        @DisplayName("MOCK 短信可用，但必须写明它不真实发送")
        void mockSmsSaysItDoesNotSend() {
            ExtensionPointVO.Item mock = itemOf(pointOf(catalog, "SMS"), "MOCK");

            assertTrue(mock.isAvailable());
            assertEquals(List.of("只记日志，不真实发送"), mock.getCapabilities());
        }

        @Test
        @DisplayName("声明了但没注册实现的短信服务商不可用，绝不静默当成可用")
        void declaredButUnregisteredSmsIsUnavailable() {
            when(smsDispatchService.supports("HUAWEI")).thenReturn(false);
            ExtensionPointVO.Item huawei = itemOf(pointOf(catalog, "SMS"), "HUAWEI");

            assertFalse(huawei.isAvailable());
            assertTrue(huawei.getUnavailableReason().contains("没有注册发送实现"));
        }

        @Test
        @DisplayName("邮件四家都有真实投递分支，扩展说明点明它不是按 Bean 分派")
        void mailIsSwitchBasedNotBeanBased() {
            ExtensionPointVO point = pointOf(catalog, "MAIL");
            assertEquals(4, point.getItems().size());
            point.getItems().forEach(item -> assertTrue(item.isAvailable(), item.getType()));
            assertTrue(point.getHowToExtend().contains("不是按 Bean 分派"));
        }
    }

    @Nested
    @DisplayName("对象存储")
    class Storage {

        @Test
        @DisplayName("配置不足的 S3 说「适配器已内置」，与「没有实现」区分开")
        void unconfiguredS3IsNotMissingImplementation() {
            when(s3.available()).thenReturn(false);
            ExtensionPointVO.Item item = itemOf(pointOf(catalog, "STORAGE"), "S3");

            assertFalse(item.isAvailable());
            assertTrue(item.getUnavailableReason().contains("适配器已内置"),
                    "配置不足与没有实现是两回事，原因不能混写");
            assertTrue(item.getCapabilities().contains("预签名 URL"));
        }

        @Test
        @DisplayName("可用的实现不带不可用原因")
        void availableImplementationsCarryNoReason() {
            ExtensionPointVO point = pointOf(catalog, "STORAGE");
            assertEquals(2, point.getItems().size());
            point.getItems().forEach(item -> {
                assertTrue(item.isAvailable(), item.getType());
                assertNull(item.getUnavailableReason(), item.getType());
            });
            assertEquals("本地磁盘", itemOf(point, "LOCAL").getLabel());
        }
    }
}
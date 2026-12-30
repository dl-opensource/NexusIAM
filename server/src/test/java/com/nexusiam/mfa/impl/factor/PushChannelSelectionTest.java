package com.nexusiam.mfa.impl.factor;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.mfa.impl.MfaPolicyService;
import com.nexusiam.mfa.impl.MfaProperties;
import com.nexusiam.mfa.impl.entity.PushChallengeEntity;
import com.nexusiam.mfa.impl.entity.PushDeviceEntity;
import com.nexusiam.mfa.impl.mapper.PushChallengeMapper;
import com.nexusiam.mfa.impl.mapper.PushDeviceMapper;
import com.nexusiam.mfa.spi.MfaPort;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.redis.core.HashOperations;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.lang.reflect.Field;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * PUSH 因子的通道收敛：不含 FCM/APNS，接入钉钉/飞书/企业微信，且「对外声明的通道」与「可下发的实现」严格一致。
 *
 * <p>固定五项：</p>
 * <ol>
 *   <li><b>可选清单里没有 FCM/APNS。</b>两者需要厂商 SDK 与 device token，本部署均不具备，
 *       留在下拉中即允许运维选择一个无法下发的通道。</li>
 *   <li><b>清单里的每一个通道都解析到真实实现，而不是通配兜底。</b>少注册一个 Bean 必须在启动期失败，
 *       不得等到登录时静默落到日志兜底。</li>
 *   <li><b>兜底实现不返回下发成功。</b>它只声明 {@code *}，被选中时如实报错。</li>
 *   <li><b>注册期即拒绝无法下发的通道</b>，而不是等用户被锁定在登录页时才报错。</li>
 *   <li><b>下发失败的真实原因必须返回调用方</b>，且该未下发的挑战不再停留在 PENDING。</li>
 * </ol>
 */
class PushChannelSelectionTest {

    private static final long TENANT = 7L;
    private static final long USER = 42L;
    private static final String BASE_URL = "https://iam.example.com";

    private PushDeviceMapper pushDeviceMapper;
    private PushChallengeMapper pushChallengeMapper;
    private DataCryptoService dataCryptoService;
    private StringRedisTemplate redis;
    private RecordingTransport transport;
    private PushAuthService service;

    /** LambdaQueryWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, PushDeviceEntity.class);
        TableInfoHelper.initTableInfo(assistant, PushChallengeEntity.class);
    }

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        pushDeviceMapper = mock(PushDeviceMapper.class);
        pushChallengeMapper = mock(PushChallengeMapper.class);
        dataCryptoService = mock(DataCryptoService.class);
        redis = mock(StringRedisTemplate.class);
        transport = new RecordingTransport();

        ValueOperations<String, String> valueOps = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(valueOps);
        HashOperations<String, Object, Object> hashOps = mock(HashOperations.class);
        doReturn(hashOps).when(redis).opsForHash();
        // insert 之后主键由数据库回填，mock 里手工补上：失败路径要靠它把挑战置为 EXPIRED
        when(pushChallengeMapper.insert(any(PushChallengeEntity.class))).thenAnswer(invocation -> {
            invocation.getArgument(0, PushChallengeEntity.class).setId(99L);
            return 1;
        });

        service = new PushAuthService(pushDeviceMapper, pushChallengeMapper, dataCryptoService,
                new MfaProperties(), registry(), redis);
        setField(service, "baseUrl", BASE_URL);
    }

    // ============================== 可选清单 ==============================

    @Test
    @DisplayName("可选通道只剩 INTERNAL + 三家企业 IM，FCM/APNS 已摘除")
    void selectableChannelsDropFcmAndApnsButKeepTheRealOnes() {
        List<String> providers = MfaPolicyService.supportedPushProviders();

        assertEquals(List.of("INTERNAL", "DINGTALK", "FEISHU", "WECOM"), providers);
        assertFalse(providers.contains("FCM"));
        assertFalse(providers.contains("APNS"));
    }

    @Test
    @DisplayName("清单里的每个通道都解析到真实现，不会落到通配兜底")
    void everySelectableChannelResolvesToARealSender() {
        PushSenderRegistry registry = registry();

        assertInstanceOf(InternalPushSender.class, registry.resolve("INTERNAL"));
        assertInstanceOf(ImPushSenders.DingTalkPushSender.class, registry.resolve("DINGTALK"));
        assertInstanceOf(ImPushSenders.FeishuPushSender.class, registry.resolve("FEISHU"));
        assertInstanceOf(ImPushSenders.WeComPushSender.class, registry.resolve("WECOM"));
        // 小写与空白也需识别，控制台传入的值不得因大小写而落到兜底
        assertInstanceOf(ImPushSenders.DingTalkPushSender.class, registry.resolve(" dingtalk "));
        assertInstanceOf(InternalPushSender.class, registry.resolve(null));
        MfaPolicyService.supportedPushProviders().forEach(provider -> assertTrue(registry.supports(provider)));
    }

    @Test
    @DisplayName("FCM/APNS 不再被认可，落到通配兜底后如实报错而不是返回下发成功")
    void removedChannelsAreNotSelectableAndFailHonestly() {
        PushSenderRegistry registry = registry();

        assertFalse(registry.supports("FCM"));
        assertFalse(registry.supports("APNS"));
        assertInstanceOf(LoggingPushSender.class, registry.resolve("FCM"));

        BizException e = assertThrows(BizException.class,
                () -> registry.resolve("FCM").send(PushSender.PushMessage.builder()
                        .tenantId(TENANT).userId(USER).provider("FCM").challengeId("c-1").build()));

        assertEquals(ErrorCode.OTP_SEND_FAILED, e.getErrorCode());
        assertTrue(e.getMessage().contains("没有可用的下发实现"), e.getMessage());
    }

    @Test
    @DisplayName("兜底实现只声明通配符：一旦它认领了具体通道，就可能把真实现挤掉")
    void loggingSenderOnlyDeclaresTheWildcard() {
        assertEquals(Set.of(LoggingPushSender.WILDCARD), new LoggingPushSender().providers());
    }

    @Test
    @DisplayName("漏注册一个发送实现就启动失败，而不是等用户登录时静默落到兜底")
    void registryFailsFastWhenADeclaredChannelHasNoSender() {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> new PushSenderRegistry(List.of(new InternalPushSender(Optional.empty()))));

        assertTrue(e.getMessage().contains("DINGTALK"), e.getMessage());
        assertTrue(e.getMessage().contains("FEISHU"), e.getMessage());
        assertTrue(e.getMessage().contains("WECOM"), e.getMessage());
    }

    // ============================== 设备注册的准入 ==============================

    @Test
    @DisplayName("注册一台 FCM 设备被当面拒绝，库里不落任何行")
    void registerDeviceRejectsAChannelNobodyImplements() {
        BizException e = assertThrows(BizException.class, () -> service.registerDevice(TENANT, USER,
                PushAuthService.PushDeviceForm.builder()
                        .provider("FCM")
                        .deviceName("我的手机")
                        .pushToken("device-token")
                        .build()));

        assertEquals(ErrorCode.VALIDATION_FAILED, e.getErrorCode());
        assertTrue(e.getMessage().contains("FCM"), e.getMessage());
        assertTrue(e.getMessage().contains("DINGTALK"), e.getMessage());
        verify(pushDeviceMapper, never()).insert(any(PushDeviceEntity.class));
    }

    @Test
    @DisplayName("企业 IM 通道缺凭据或缺收件人，注册期就点名说清，不留一台永远发不出去的设备")
    void registerDeviceRejectsAnImChannelWithoutCredentialsOrRecipient() {
        BizException noConfig = assertThrows(BizException.class, () -> service.registerDevice(TENANT, USER,
                PushAuthService.PushDeviceForm.builder().provider("DINGTALK").pushToken("u-1").build()));
        assertEquals(ErrorCode.VALIDATION_FAILED, noConfig.getErrorCode());
        assertTrue(noConfig.getMessage().contains("channelConfig"), noConfig.getMessage());

        BizException noRecipient = assertThrows(BizException.class, () -> service.registerDevice(TENANT, USER,
                PushAuthService.PushDeviceForm.builder()
                        .provider("WECOM")
                        .channelConfig(Map.of("corpId", "CORP", "corpSecret", "CS-654321", "agentId", 2002))
                        .build()));
        assertEquals(ErrorCode.VALIDATION_FAILED, noRecipient.getErrorCode());
        assertTrue(noRecipient.getMessage().contains("userid"), noRecipient.getMessage());

        verify(pushDeviceMapper, never()).insert(any(PushDeviceEntity.class));
    }

    @Test
    @DisplayName("INTERNAL 照常注册，provider 大小写归一")
    void registerDeviceStillAcceptsInternalAndNormalizesTheCase() {
        service.registerDevice(TENANT, USER, PushAuthService.PushDeviceForm.builder()
                .provider("internal")
                .deviceName("我的手机")
                .pushToken("device-token")
                .build());

        ArgumentCaptor<PushDeviceEntity> captor = ArgumentCaptor.forClass(PushDeviceEntity.class);
        verify(pushDeviceMapper).insert(captor.capture());
        assertEquals("INTERNAL", captor.getValue().getProvider());
    }

    // ============================== 下发失败必须如实返回调用方 ==============================

    @Test
    @DisplayName("钉钉缺 appSecret 时，登录侧看到的是「缺 appSecret」而不是一句通用提示")
    void issueChallengeSurfacesTheSendersReason() {
        givenDevice("DINGTALK", "{\"appKey\":\"AK\",\"agentId\":1001}");

        BizException e = assertThrows(BizException.class, () -> service.issueChallenge(
                TENANT, USER, null, "s-1", "门户", "10.0.0.8", null, null, null, null));

        assertEquals(ErrorCode.OTP_SEND_FAILED, e.getErrorCode());
        assertTrue(e.getMessage().contains("appSecret"), e.getMessage());
        assertTrue(e.getMessage().contains("钉钉"), e.getMessage());
        assertTrue(transport.calls().isEmpty(), "缺凭据就不该出网");
    }

    @Test
    @DisplayName("厂商回 errcode!=0 时同样判失败，理由原样带回")
    void issueChallengeFailsWhenTheVendorRejectsTheMessage() {
        givenDevice("DINGTALK", "{\"appKey\":\"AK\",\"appSecret\":\"SK-123456\",\"agentId\":1001}");
        transport.respond(new ImPushSenders.RawResponse(200,
                "{\"errcode\":0,\"access_token\":\"tok-dingtalk\",\"expires_in\":7200}"));
        transport.respond(new ImPushSenders.RawResponse(200, "{\"errcode\":60011,\"errmsg\":\"no privilege\"}"));

        BizException e = assertThrows(BizException.class, () -> service.issueChallenge(
                TENANT, USER, null, "s-1", "门户", "10.0.0.8", null, null, null, null));

        assertEquals(ErrorCode.OTP_SEND_FAILED, e.getErrorCode());
        assertTrue(e.getMessage().contains("errcode=60011"), e.getMessage());
        assertFalse(e.getMessage().contains("tok-dingtalk"), e.getMessage());
    }

    @Test
    @DisplayName("从未下发的挑战立刻置为 EXPIRED：否则前端轮询还能批准它，与刚回给用户的失败自相矛盾")
    void undeliveredChallengeIsExpiredInsteadOfStayingPending() {
        givenDevice("DINGTALK", "{\"appKey\":\"AK\",\"agentId\":1001}");

        assertThrows(BizException.class, () -> service.issueChallenge(
                TENANT, USER, null, "s-1", "门户", "10.0.0.8", null, null, null, null));

        ArgumentCaptor<PushChallengeEntity> captor = ArgumentCaptor.forClass(PushChallengeEntity.class);
        verify(pushChallengeMapper).updateById(captor.capture());
        assertEquals(PushChallengeEntity.STATUS_EXPIRED, captor.getValue().getStatus());
    }

    @Test
    @DisplayName("实际下发后才返回挑战，且卡片动作即本平台的批准页")
    void aRealDeliveryHandsBackTheApprovePageAsTheCardAction() {
        givenDevice("DINGTALK", "{\"appKey\":\"AK\",\"appSecret\":\"SK-123456\",\"agentId\":1001}");
        transport.respond(new ImPushSenders.RawResponse(200,
                "{\"errcode\":0,\"access_token\":\"tok-dingtalk\",\"expires_in\":7200}"));
        transport.respond(new ImPushSenders.RawResponse(200, "{\"errcode\":0,\"errmsg\":\"ok\",\"task_id\":1}"));

        MfaPort.MfaChallenge challenge = service.issueChallenge(
                TENANT, USER, null, "s-1", "门户", "10.0.0.8", null, null, null, null);

        assertEquals(2, transport.calls().size());
        RecordedCall sendCall = transport.calls().get(1);
        Map<?, ?> card = (Map<?, ?>) ((Map<?, ?>) JsonUtils.toMap(sendCall.payload()).get("msg")).get("action_card");
        assertEquals(BASE_URL + "/mfa/push/approve?challengeId=" + challenge.getChallengeId(),
                card.get("single_url"));
        verify(pushChallengeMapper, never()).updateById(any(PushChallengeEntity.class));
    }

    // ============================== 夹具 ==============================

    private void givenDevice(String provider, String channelConfig) {
        PushDeviceEntity entity = new PushDeviceEntity();
        entity.setId(3L);
        entity.setTenantId(TENANT);
        entity.setUserId(USER);
        entity.setDeviceName("张三的工作手机");
        entity.setPlatform("IM");
        entity.setProvider(provider);
        entity.setChannelConfig(channelConfig);
        entity.setPushTokenCipher("v1:AES:dek-7:AAAA");
        entity.setStatus("ACTIVE");
        when(pushDeviceMapper.selectList(any())).thenReturn(List.of(entity));
        when(dataCryptoService.decrypt(anyString())).thenReturn("u-dingtalk");
    }

    private PushSenderRegistry registry() {
        ImPushSenders.ImPushTokenCache tokenCache = new ImPushSenders.ImPushTokenCache(redis);
        return new PushSenderRegistry(List.of(
                new InternalPushSender(Optional.empty()),
                new ImPushSenders.DingTalkPushSender(transport, tokenCache),
                new ImPushSenders.FeishuPushSender(transport, tokenCache),
                new ImPushSenders.WeComPushSender(transport, tokenCache),
                new LoggingPushSender()));
    }

    /** {@code @Value} 注入的 baseUrl 在纯 Mockito 下只能靠反射补上。 */
    private static void setField(Object target, String name, Object value) {
        try {
            Field field = target.getClass().getDeclaredField(name);
            field.setAccessible(true);
            field.set(target, value);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("无法注入 " + name, e);
        }
    }

    private record RecordedCall(String method, String url, Map<String, String> headers, String contentType,
                                String payload) {
    }

    /** 出网抽象层的假实现：记录请求、回放脚本响应，不开 socket。 */
    private static final class RecordingTransport implements ImPushSenders.Transport {

        private final List<RecordedCall> calls = new ArrayList<>();
        private final Deque<ImPushSenders.RawResponse> scripted = new ArrayDeque<>();

        void respond(ImPushSenders.RawResponse response) {
            scripted.addLast(response);
        }

        List<RecordedCall> calls() {
            return calls;
        }

        @Override
        public ImPushSenders.RawResponse exchange(String method, String url, Map<String, String> headers,
                                                  String contentType, String payload) {
            calls.add(new RecordedCall(method, url, headers, contentType, payload));
            ImPushSenders.RawResponse next = scripted.pollFirst();
            return next == null ? new ImPushSenders.RawResponse(200, "{\"errcode\":0,\"code\":0}") : next;
        }
    }
}

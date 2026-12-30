package com.nexusiam.mfa.impl.factor;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.JsonUtils;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 三条企业 IM 推送通道的请求契约与成败判定（纯 Mockito，不开任何 socket）。
 *
 * <p>固定四项：</p>
 * <ol>
 *   <li><b>请求必须按各厂商契约拼装。</b>钉钉/企业微信把 access_token 放在 query 上、飞书放在
 *       {@code Authorization: Bearer}；飞书还要求 {@code content} 是卡片 JSON 的<b>字符串形态</b>。
 *       拼装错误时厂商返回参数错误，而不是下发失败却显示成功。</li>
 *   <li><b>HTTP 200 + 业务码非 0 必须判失败。</b>三家在鉴权失败、userid 不存在、应用未授权时
 *       都返回 200，只看状态码即构成虚假成功。</li>
 *   <li><b>缺凭据必须指明缺失的键名，且不发起任何出网请求。</b></li>
 *   <li><b>对外文本里不得出现 access_token / appSecret。</b>这些文本会进日志、进异常消息、
 *       最终回到登录页。</li>
 * </ol>
 */
class ImPushSendersContractTest {

    private static final long TENANT = 7L;
    private static final String ACTION_URL = "https://iam.example.com/mfa/push/approve?challengeId=c-1";
    private static final String APP_SECRET = "SK-123456";
    private static final String CORP_SECRET = "CS-654321";

    // ============================== 钉钉 ==============================

    @Test
    @DisplayName("钉钉：先 gettoken 再 asyncsend_v2，投递 action_card，single_url 即本平台的批准页")
    void dingTalkBuildsActionCardAndPostsToAsyncSendV2() {
        RecordingTransport transport = new RecordingTransport();
        transport.respond(token("tok-dingtalk"));
        transport.respond(new ImPushSenders.RawResponse(200, "{\"errcode\":0,\"errmsg\":\"ok\",\"task_id\":1}"));

        boolean sent = dingTalk(transport, cacheMiss()).send(dingTalkMessage("{\"appKey\":\"AK\","
                + "\"appSecret\":\"" + APP_SECRET + "\",\"agentId\":1001}"));

        assertTrue(sent);
        assertEquals(2, transport.calls().size());

        RecordedCall tokenCall = transport.calls().get(0);
        assertEquals("GET", tokenCall.method());
        assertTrue(tokenCall.url().startsWith("https://oapi.dingtalk.com/gettoken?"), tokenCall.url());
        assertTrue(tokenCall.url().contains("appkey=AK"), tokenCall.url());
        assertTrue(tokenCall.url().contains("appsecret=" + APP_SECRET), tokenCall.url());
        assertNull(tokenCall.payload());

        RecordedCall sendCall = transport.calls().get(1);
        assertEquals("POST", sendCall.method());
        assertTrue(sendCall.url().startsWith(
                "https://oapi.dingtalk.com/topapi/message/corpconversation/asyncsend_v2?"), sendCall.url());
        assertTrue(sendCall.url().contains("access_token=tok-dingtalk"), sendCall.url());
        assertEquals("application/json", sendCall.contentType());

        Map<String, Object> payload = JsonUtils.toMap(sendCall.payload());
        assertEquals(1001L, ((Number) payload.get("agent_id")).longValue());
        assertEquals("u-dingtalk", payload.get("userid_list"));
        Map<?, ?> msg = (Map<?, ?>) payload.get("msg");
        assertEquals("action_card", msg.get("msgtype"));
        Map<?, ?> card = (Map<?, ?>) msg.get("action_card");
        assertEquals(ACTION_URL, card.get("single_url"));
        assertEquals("打开 NexusIAM 确认", card.get("single_title"));
        assertTrue(String.valueOf(card.get("markdown")).contains("请核对数字：57"));
        assertTrue(String.valueOf(card.get("markdown")).contains("IP：10.0.0.8"));
    }

    @Test
    @DisplayName("钉钉：HTTP 200 但 errcode!=0 必须判失败——只看状态码就是把「一条都没发出去」报成成功")
    void dingTalkTreatsHttp200WithNonZeroErrcodeAsFailure() {
        RecordingTransport transport = new RecordingTransport();
        transport.respond(token("tok-dingtalk"));
        transport.respond(new ImPushSenders.RawResponse(200,
                "{\"errcode\":60011,\"errmsg\":\"no privilege to access the corpid\"}"));

        BizException e = assertThrows(BizException.class,
                () -> dingTalk(transport, cacheMiss()).send(dingTalkMessage(fullDingTalkConfig())));

        assertEquals(ErrorCode.OTP_SEND_FAILED, e.getErrorCode());
        assertTrue(e.getMessage().contains("errcode=60011"), e.getMessage());
    }

    @Test
    @DisplayName("钉钉：换令牌阶段非 2xx 就停手，绝不带着空令牌继续发消息")
    void dingTalkStopsWhenTheTokenCallIsNot2xx() {
        RecordingTransport transport = new RecordingTransport();
        transport.respond(new ImPushSenders.RawResponse(500, "upstream boom"));

        BizException e = assertThrows(BizException.class,
                () -> dingTalk(transport, cacheMiss()).send(dingTalkMessage(fullDingTalkConfig())));

        assertEquals(ErrorCode.OTP_SEND_FAILED, e.getErrorCode());
        assertTrue(e.getMessage().contains("HTTP 500"), e.getMessage());
        assertEquals(1, transport.calls().size());
    }

    @Test
    @DisplayName("钉钉：缺 appSecret 时点名缺哪个键，并且一步都不出网")
    void dingTalkNamesTheMissingCredentialAndNeverCallsOut() {
        RecordingTransport transport = new RecordingTransport();

        BizException e = assertThrows(BizException.class,
                () -> dingTalk(transport, cacheMiss()).send(dingTalkMessage("{\"appKey\":\"AK\",\"agentId\":1001}")));

        assertEquals(ErrorCode.OTP_SEND_FAILED, e.getErrorCode());
        assertTrue(e.getMessage().contains("appSecret"), e.getMessage());
        assertTrue(e.getMessage().contains("钉钉"), e.getMessage());
        assertTrue(transport.calls().isEmpty());
    }

    @Test
    @DisplayName("钉钉：缺 agentId 时同样当面说清，不出网")
    void dingTalkNamesTheMissingAgentId() {
        RecordingTransport transport = new RecordingTransport();

        BizException e = assertThrows(BizException.class,
                () -> dingTalk(transport, cacheMiss())
                        .send(dingTalkMessage("{\"appKey\":\"AK\",\"appSecret\":\"" + APP_SECRET + "\"}")));

        assertTrue(e.getMessage().contains("agentId"), e.getMessage());
        assertTrue(transport.calls().isEmpty());
    }

    @Test
    @DisplayName("钉钉：缓存里有令牌就不再换，只出网一次")
    void dingTalkReusesTheCachedToken() {
        RecordingTransport transport = new RecordingTransport();
        transport.respond(new ImPushSenders.RawResponse(200, "{\"errcode\":0}"));

        assertTrue(dingTalk(transport, cacheHit("tok-cached")).send(dingTalkMessage(fullDingTalkConfig())));

        assertEquals(1, transport.calls().size());
        assertTrue(transport.calls().get(0).url().contains("access_token=tok-cached"));
    }

    @Test
    @DisplayName("钉钉：厂商回显里的 access_token 与 appSecret 都不许出现在异常消息里")
    void dingTalkScrubsCredentialsOutOfTheVendorEcho() {
        RecordingTransport transport = new RecordingTransport();
        transport.respond(token("tok-dingtalk-secret"));
        transport.respond(new ImPushSenders.RawResponse(200, "{\"errcode\":88,\"errmsg\":\"rejected for "
                + "https://oapi.dingtalk.com/x?access_token=tok-dingtalk-secret&appsecret=" + APP_SECRET + "\"}"));

        BizException e = assertThrows(BizException.class,
                () -> dingTalk(transport, cacheMiss()).send(dingTalkMessage(fullDingTalkConfig())));

        assertFalse(e.getMessage().contains("tok-dingtalk-secret"), e.getMessage());
        assertFalse(e.getMessage().contains(APP_SECRET), e.getMessage());
    }

    @Test
    @DisplayName("钉钉：出网异常里带着完整 URL，也要脱敏后再回给调用方")
    void dingTalkScrubsCredentialsOutOfTransportFailures() {
        RecordingTransport transport = new RecordingTransport();
        transport.failWith(new IllegalStateException("I/O error on GET request for "
                + "\"https://oapi.dingtalk.com/gettoken?appkey=AK&appsecret=" + APP_SECRET + "\""));

        BizException e = assertThrows(BizException.class,
                () -> dingTalk(transport, cacheMiss()).send(dingTalkMessage(fullDingTalkConfig())));

        assertEquals(ErrorCode.OTP_SEND_FAILED, e.getErrorCode());
        assertTrue(e.getMessage().contains("出网失败"), e.getMessage());
        assertFalse(e.getMessage().contains(APP_SECRET), e.getMessage());
    }

    @Test
    @DisplayName("钉钉：卡片标题按 UTF-8 字节截断，不在多字节字符中间切开")
    void dingTalkTruncatesTheCardTitleOnACodePointBoundary() {
        RecordingTransport transport = new RecordingTransport();
        transport.respond(token("tok-dingtalk"));
        transport.respond(new ImPushSenders.RawResponse(200, "{\"errcode\":0}"));
        PushSender.PushMessage message = dingTalkMessage(fullDingTalkConfig());
        message.setTitle("确".repeat(200));

        dingTalk(transport, cacheMiss()).send(message);

        Map<?, ?> card = (Map<?, ?>) ((Map<?, ?>) JsonUtils.toMap(transport.calls().get(1).payload())
                .get("msg")).get("action_card");
        String title = String.valueOf(card.get("title"));
        assertTrue(title.getBytes(StandardCharsets.UTF_8).length <= 128);
        // 128 / 3 = 42 个完整汉字；43 个就是 129 字节，超限
        assertEquals(42, title.length());
    }

    // ============================== 飞书 ==============================

    @Test
    @DisplayName("飞书：令牌走 Authorization 头不出现在 URL 上，content 必须是卡片 JSON 的字符串形态")
    void feishuPostsAnInteractiveCardWithTheTokenInTheHeader() {
        RecordingTransport transport = new RecordingTransport();
        transport.respond(new ImPushSenders.RawResponse(200,
                "{\"code\":0,\"msg\":\"ok\",\"tenant_access_token\":\"tok-feishu\",\"expire\":7200}"));
        transport.respond(new ImPushSenders.RawResponse(200, "{\"code\":0,\"msg\":\"success\",\"data\":{}}"));

        boolean sent = feishu(transport, cacheMiss()).send(feishuMessage("{\"appId\":\"cli_x\","
                + "\"appSecret\":\"" + APP_SECRET + "\"}"));

        assertTrue(sent);
        assertEquals(2, transport.calls().size());

        RecordedCall tokenCall = transport.calls().get(0);
        assertEquals("POST", tokenCall.method());
        assertEquals("https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal", tokenCall.url());
        Map<String, Object> tokenPayload = JsonUtils.toMap(tokenCall.payload());
        assertEquals("cli_x", tokenPayload.get("app_id"));
        assertEquals(APP_SECRET, tokenPayload.get("app_secret"));

        RecordedCall sendCall = transport.calls().get(1);
        assertEquals("POST", sendCall.method());
        assertEquals("https://open.feishu.cn/open-apis/im/v1/messages?receive_id_type=open_id", sendCall.url());
        assertEquals("Bearer tok-feishu", sendCall.headers().get("Authorization"));
        assertFalse(sendCall.url().contains("tok-feishu"), sendCall.url());

        Map<String, Object> payload = JsonUtils.toMap(sendCall.payload());
        assertEquals("ou-feishu", payload.get("receive_id"));
        assertEquals("interactive", payload.get("msg_type"));
        // 写成嵌套对象飞书会回参数错误，这一条是硬契约
        assertTrue(payload.get("content") instanceof String, "content 必须是字符串形态的卡片 JSON");
        Map<String, Object> card = JsonUtils.toMap((String) payload.get("content"));
        Map<?, ?> header = (Map<?, ?>) card.get("header");
        Map<?, ?> title = (Map<?, ?>) header.get("title");
        assertEquals("plain_text", title.get("tag"));
        assertEquals("NexusIAM 登录确认 - 门户", title.get("content"));
        List<?> elements = (List<?>) card.get("elements");
        assertEquals(2, elements.size());
        List<?> actions = (List<?>) ((Map<?, ?>) elements.get(1)).get("actions");
        Map<?, ?> button = (Map<?, ?>) actions.get(0);
        assertEquals("button", button.get("tag"));
        assertEquals(ACTION_URL, button.get("url"));
    }

    @Test
    @DisplayName("飞书：code!=0 判失败，并把厂商的 msg 一并带出来")
    void feishuTreatsNonZeroCodeAsFailure() {
        RecordingTransport transport = new RecordingTransport();
        transport.respond(new ImPushSenders.RawResponse(200,
                "{\"code\":0,\"tenant_access_token\":\"tok-feishu\",\"expire\":7200}"));
        transport.respond(new ImPushSenders.RawResponse(200,
                "{\"code\":230002,\"msg\":\"Bot ability is not activated\"}"));

        BizException e = assertThrows(BizException.class,
                () -> feishu(transport, cacheMiss()).send(feishuMessage(fullFeishuConfig())));

        assertEquals(ErrorCode.OTP_SEND_FAILED, e.getErrorCode());
        assertTrue(e.getMessage().contains("code=230002"), e.getMessage());
        assertTrue(e.getMessage().contains("Bot ability is not activated"), e.getMessage());
    }

    @Test
    @DisplayName("飞书：缺 appId 时点名缺哪个键，不出网")
    void feishuNamesTheMissingCredential() {
        RecordingTransport transport = new RecordingTransport();

        BizException e = assertThrows(BizException.class,
                () -> feishu(transport, cacheMiss()).send(feishuMessage("{\"appSecret\":\"" + APP_SECRET + "\"}")));

        assertTrue(e.getMessage().contains("appId"), e.getMessage());
        assertTrue(transport.calls().isEmpty());
    }

    @Test
    @DisplayName("飞书：receiveIdType 填了厂商不认的值就当面拒绝，不出网")
    void feishuRejectsAnUnknownReceiveIdType() {
        RecordingTransport transport = new RecordingTransport();

        BizException e = assertThrows(BizException.class,
                () -> feishu(transport, cacheMiss()).send(feishuMessage(
                        "{\"appId\":\"cli_x\",\"appSecret\":\"" + APP_SECRET + "\",\"receiveIdType\":\"mobile\"}")));

        assertTrue(e.getMessage().contains("receiveIdType"), e.getMessage());
        assertTrue(e.getMessage().contains("mobile"), e.getMessage());
        assertTrue(transport.calls().isEmpty());
    }

    @Test
    @DisplayName("飞书：receiveIdType 可配，并原样带到 query 上")
    void feishuHonoursTheConfiguredReceiveIdType() {
        RecordingTransport transport = new RecordingTransport();
        transport.respond(new ImPushSenders.RawResponse(200,
                "{\"code\":0,\"tenant_access_token\":\"tok-feishu\",\"expire\":7200}"));
        transport.respond(new ImPushSenders.RawResponse(200, "{\"code\":0}"));

        feishu(transport, cacheMiss()).send(feishuMessage(
                "{\"appId\":\"cli_x\",\"appSecret\":\"" + APP_SECRET + "\",\"receiveIdType\":\"user_id\"}"));

        assertTrue(transport.calls().get(1).url().endsWith("/im/v1/messages?receive_id_type=user_id"),
                transport.calls().get(1).url());
    }

    // ============================== 企业微信 ==============================

    @Test
    @DisplayName("企业微信：先 gettoken 再 message/send，投递 textcard，url 即本平台的批准页")
    void weComBuildsATextCardAndPostsToMessageSend() {
        RecordingTransport transport = new RecordingTransport();
        transport.respond(new ImPushSenders.RawResponse(200,
                "{\"errcode\":0,\"errmsg\":\"ok\",\"access_token\":\"tok-wecom\",\"expires_in\":7200}"));
        transport.respond(new ImPushSenders.RawResponse(200, "{\"errcode\":0,\"errmsg\":\"ok\",\"msgid\":\"m1\"}"));

        boolean sent = weCom(transport, cacheMiss()).send(weComMessage("{\"corpId\":\"CORP\","
                + "\"corpSecret\":\"" + CORP_SECRET + "\",\"agentId\":\"2002\"}"));

        assertTrue(sent);
        assertEquals(2, transport.calls().size());

        RecordedCall tokenCall = transport.calls().get(0);
        assertEquals("GET", tokenCall.method());
        assertTrue(tokenCall.url().startsWith("https://qyapi.weixin.qq.com/cgi-bin/gettoken?"), tokenCall.url());
        assertTrue(tokenCall.url().contains("corpid=CORP"), tokenCall.url());
        assertTrue(tokenCall.url().contains("corpsecret=" + CORP_SECRET), tokenCall.url());

        RecordedCall sendCall = transport.calls().get(1);
        assertEquals("POST", sendCall.method());
        assertTrue(sendCall.url().startsWith("https://qyapi.weixin.qq.com/cgi-bin/message/send?"), sendCall.url());
        assertTrue(sendCall.url().contains("access_token=tok-wecom"), sendCall.url());

        Map<String, Object> payload = JsonUtils.toMap(sendCall.payload());
        assertEquals("u-wecom", payload.get("touser"));
        assertEquals("textcard", payload.get("msgtype"));
        assertEquals(2002L, ((Number) payload.get("agentid")).longValue());
        Map<?, ?> card = (Map<?, ?>) payload.get("textcard");
        assertEquals(ACTION_URL, card.get("url"));
        assertEquals("确认登录", card.get("btntxt"));
        String description = String.valueOf(card.get("description"));
        assertTrue(description.contains("请核对数字：57"), description);
        assertTrue(description.contains("<br/>"), description);
    }

    @Test
    @DisplayName("企业微信：HTTP 200 但 errcode!=0 判失败")
    void weComTreatsNonZeroErrcodeAsFailure() {
        RecordingTransport transport = new RecordingTransport();
        transport.respond(new ImPushSenders.RawResponse(200,
                "{\"errcode\":0,\"access_token\":\"tok-wecom\",\"expires_in\":7200}"));
        transport.respond(new ImPushSenders.RawResponse(200,
                "{\"errcode\":81013,\"errmsg\":\"UserID not found\"}"));

        BizException e = assertThrows(BizException.class,
                () -> weCom(transport, cacheMiss()).send(weComMessage(fullWeComConfig())));

        assertEquals(ErrorCode.OTP_SEND_FAILED, e.getErrorCode());
        assertTrue(e.getMessage().contains("errcode=81013"), e.getMessage());
        assertTrue(e.getMessage().contains("UserID not found"), e.getMessage());
    }

    @Test
    @DisplayName("企业微信：缺 corpSecret 时点名缺哪个键，不出网")
    void weComNamesTheMissingCredential() {
        RecordingTransport transport = new RecordingTransport();

        BizException e = assertThrows(BizException.class,
                () -> weCom(transport, cacheMiss()).send(weComMessage("{\"corpId\":\"CORP\",\"agentId\":2002}")));

        assertTrue(e.getMessage().contains("corpSecret"), e.getMessage());
        assertTrue(transport.calls().isEmpty());
    }

    @Test
    @DisplayName("企业微信：agentId 不是数字时当面拒绝，不出网")
    void weComRejectsANonNumericAgentId() {
        RecordingTransport transport = new RecordingTransport();

        BizException e = assertThrows(BizException.class, () -> weCom(transport, cacheMiss()).send(weComMessage(
                "{\"corpId\":\"CORP\",\"corpSecret\":\"" + CORP_SECRET + "\",\"agentId\":\"abc\"}")));

        assertTrue(e.getMessage().contains("必须是数字"), e.getMessage());
        assertTrue(transport.calls().isEmpty());
    }

    // ============================== 三家共有的结果真实性 ==============================

    @Test
    @DisplayName("三家：没有 actionUrl 就没有可点的批准入口，这样的「下发成功」是假的，必须拒绝")
    void everyVendorRefusesToSendACardWithoutAnActionUrl() {
        for (PushSender sender : List.of(dingTalk(new RecordingTransport(), cacheMiss()),
                feishu(new RecordingTransport(), cacheMiss()), weCom(new RecordingTransport(), cacheMiss()))) {
            PushSender.PushMessage message = dingTalkMessage(fullDingTalkConfig());
            message.setProvider(providerOf(sender));
            message.setChannelConfig(configOf(sender));
            message.setPushToken(recipientOf(sender));
            message.setActionUrl(null);

            BizException e = assertThrows(BizException.class, () -> sender.send(message), providerOf(sender));
            assertTrue(e.getMessage().contains("actionUrl"), e.getMessage());
        }
    }

    @Test
    @DisplayName("三家：设备没有绑定收件人 userid 就说清是谁的问题，不出网")
    void everyVendorRefusesToSendWithoutARecipient() {
        RecordingTransport transport = new RecordingTransport();

        for (PushSender sender : List.of(dingTalk(transport, cacheMiss()), feishu(transport, cacheMiss()),
                weCom(transport, cacheMiss()))) {
            PushSender.PushMessage message = dingTalkMessage(configOf(sender));
            message.setPushToken(null);

            BizException e = assertThrows(BizException.class, () -> sender.send(message), providerOf(sender));
            assertTrue(e.getMessage().contains("没有绑定接收人"), e.getMessage());
        }
        assertTrue(transport.calls().isEmpty());
    }

    @Test
    @DisplayName("三家：channelConfig 不是 JSON 对象时如实报缺凭据，不出网")
    void everyVendorRejectsAGarbageChannelConfig() {
        RecordingTransport transport = new RecordingTransport();

        for (PushSender sender : List.of(dingTalk(transport, cacheMiss()), feishu(transport, cacheMiss()),
                weCom(transport, cacheMiss()))) {
            PushSender.PushMessage message = dingTalkMessage("not-json-at-all");

            assertThrows(BizException.class, () -> sender.send(message), providerOf(sender));
        }
        assertTrue(transport.calls().isEmpty());
    }

    @Test
    @DisplayName("三家：baseUrl 可覆盖（内网自建网关），但必须是 http(s)")
    void everyVendorAcceptsAnOverriddenBaseUrlAndRejectsANonHttpOne() {
        RecordingTransport transport = new RecordingTransport();
        transport.respond(token("tok-dingtalk"));
        transport.respond(new ImPushSenders.RawResponse(200, "{\"errcode\":0}"));
        dingTalk(transport, cacheMiss()).send(dingTalkMessage("{\"appKey\":\"AK\",\"appSecret\":\"" + APP_SECRET
                + "\",\"agentId\":1001,\"baseUrl\":\"https://im-gw.internal/dingtalk/\"}"));
        assertTrue(transport.calls().get(0).url().startsWith("https://im-gw.internal/dingtalk/gettoken?"),
                transport.calls().get(0).url());

        RecordingTransport rejected = new RecordingTransport();
        BizException e = assertThrows(BizException.class, () -> dingTalk(rejected, cacheMiss()).send(
                dingTalkMessage("{\"appKey\":\"AK\",\"appSecret\":\"" + APP_SECRET
                        + "\",\"agentId\":1001,\"baseUrl\":\"oapi.dingtalk.com\"}")));
        assertTrue(e.getMessage().contains("baseUrl"), e.getMessage());
        assertTrue(rejected.calls().isEmpty());
    }

    // ============================== 凭据回显掩码 ==============================

    @Test
    @DisplayName("channelConfig 回显：密钥掩掉，agentId 这类路由参数保留")
    void redactedChannelConfigMasksSecretsButKeepsRoutingParameters() {
        String redacted = ImPushSenders.redactedChannelConfig("{\"appKey\":\"AK\",\"appSecret\":\"" + APP_SECRET
                + "\",\"agentId\":1001,\"corp_secret\":\"" + CORP_SECRET + "\",\"receiveIdType\":\"open_id\"}");

        Map<String, Object> map = JsonUtils.toMap(redacted);
        assertEquals("AK", map.get("appKey"));
        assertEquals(1001L, ((Number) map.get("agentId")).longValue());
        assertEquals("open_id", map.get("receiveIdType"));
        assertEquals("******", map.get("appSecret"));
        assertEquals("******", map.get("corp_secret"));
        assertFalse(redacted.contains(APP_SECRET), redacted);
        assertFalse(redacted.contains(CORP_SECRET), redacted);
    }

    @Test
    @DisplayName("channelConfig 回显：空值与非 JSON 原样返回，不生成额外内容")
    void redactedChannelConfigLeavesBlankAndNonJsonAlone() {
        assertNull(ImPushSenders.redactedChannelConfig(null));
        assertEquals("", ImPushSenders.redactedChannelConfig(""));
        assertEquals("not-json", ImPushSenders.redactedChannelConfig("not-json"));
        assertDoesNotThrow(() -> ImPushSenders.redactedChannelConfig("{\"appSecret\":null}"));
    }

    // ============================== 夹具 ==============================

    private static ImPushSenders.DingTalkPushSender dingTalk(ImPushSenders.Transport transport,
                                                             ImPushSenders.ImPushTokenCache cache) {
        return new ImPushSenders.DingTalkPushSender(transport, cache);
    }

    private static ImPushSenders.FeishuPushSender feishu(ImPushSenders.Transport transport,
                                                         ImPushSenders.ImPushTokenCache cache) {
        return new ImPushSenders.FeishuPushSender(transport, cache);
    }

    private static ImPushSenders.WeComPushSender weCom(ImPushSenders.Transport transport,
                                                       ImPushSenders.ImPushTokenCache cache) {
        return new ImPushSenders.WeComPushSender(transport, cache);
    }

    private static String fullDingTalkConfig() {
        return "{\"appKey\":\"AK\",\"appSecret\":\"" + APP_SECRET + "\",\"agentId\":1001}";
    }

    private static String fullFeishuConfig() {
        return "{\"appId\":\"cli_x\",\"appSecret\":\"" + APP_SECRET + "\"}";
    }

    private static String fullWeComConfig() {
        return "{\"corpId\":\"CORP\",\"corpSecret\":\"" + CORP_SECRET + "\",\"agentId\":2002}";
    }

    private static String configOf(PushSender sender) {
        if (sender instanceof ImPushSenders.FeishuPushSender) {
            return fullFeishuConfig();
        }
        if (sender instanceof ImPushSenders.WeComPushSender) {
            return fullWeComConfig();
        }
        return fullDingTalkConfig();
    }

    private static String providerOf(PushSender sender) {
        return sender.providers().iterator().next();
    }

    private static String recipientOf(PushSender sender) {
        if (sender instanceof ImPushSenders.FeishuPushSender) {
            return "ou-feishu";
        }
        if (sender instanceof ImPushSenders.WeComPushSender) {
            return "u-wecom";
        }
        return "u-dingtalk";
    }

    private static PushSender.PushMessage dingTalkMessage(String channelConfig) {
        return message("DINGTALK", channelConfig, "u-dingtalk");
    }

    private static PushSender.PushMessage feishuMessage(String channelConfig) {
        return message("FEISHU", channelConfig, "ou-feishu");
    }

    private static PushSender.PushMessage weComMessage(String channelConfig) {
        return message("WECOM", channelConfig, "u-wecom");
    }

    private static PushSender.PushMessage message(String provider, String channelConfig, String recipient) {
        return PushSender.PushMessage.builder()
                .tenantId(TENANT)
                .userId(42L)
                .pushDeviceId(3L)
                .deviceName("张三的工作手机")
                .platform("IM")
                .provider(provider)
                .pushToken(recipient)
                .channelConfig(channelConfig)
                .challengeId("c-1")
                .title("NexusIAM 登录确认 - 门户")
                .body("有人正在尝试登录你的账号，若非本人操作请拒绝")
                .numberMatching(57)
                .context("{\"appName\":\"门户\",\"ip\":\"10.0.0.8\",\"requestedAt\":\"2026-09-01T10:15:30\"}")
                .expireAt(LocalDateTime.of(2026, 9, 1, 10, 17, 30))
                .actionUrl(ACTION_URL)
                .build();
    }

    private static ImPushSenders.RawResponse token(String accessToken) {
        return new ImPushSenders.RawResponse(200,
                "{\"errcode\":0,\"errmsg\":\"ok\",\"access_token\":\"" + accessToken + "\",\"expires_in\":7200}");
    }

    /** 永不命中的令牌缓存：使每个用例都执行完整的「换令牌 + 发消息」两次出网。 */
    private static ImPushSenders.ImPushTokenCache cacheMiss() {
        return new ImPushSenders.ImPushTokenCache(redis(null));
    }

    private static ImPushSenders.ImPushTokenCache cacheHit(String token) {
        return new ImPushSenders.ImPushTokenCache(redis(token));
    }

    @SuppressWarnings("unchecked")
    private static StringRedisTemplate redis(String cachedToken) {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        ValueOperations<String, String> ops = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(ops);
        when(ops.get(anyString())).thenReturn(cachedToken);
        return redis;
    }

    private record RecordedCall(String method, String url, Map<String, String> headers, String contentType,
                                String payload) {
    }

    /** 出网抽象层的假实现：逐条记录请求，按脚本回放响应，不开 socket。 */
    private static final class RecordingTransport implements ImPushSenders.Transport {

        private final List<RecordedCall> calls = new ArrayList<>();
        private final Deque<ImPushSenders.RawResponse> scripted = new ArrayDeque<>();
        private RuntimeException failure;

        void respond(ImPushSenders.RawResponse response) {
            scripted.addLast(response);
        }

        void failWith(RuntimeException e) {
            failure = e;
        }

        List<RecordedCall> calls() {
            return calls;
        }

        @Override
        public ImPushSenders.RawResponse exchange(String method, String url, Map<String, String> headers,
                                                  String contentType, String payload) {
            calls.add(new RecordedCall(method, url, headers, contentType, payload));
            if (failure != null) {
                throw failure;
            }
            ImPushSenders.RawResponse next = scripted.pollFirst();
            return next == null ? new ImPushSenders.RawResponse(200, "{\"errcode\":0,\"code\":0}") : next;
        }
    }
}

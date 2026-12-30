package com.nexusiam.sync.controller;

import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import com.nexusiam.sync.service.SyncCallbackService;
import com.nexusiam.sync.service.SyncCallbackVerifier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 回调接收端的状态码契约与「不成为枚举 oracle」这条性质（纯 Mockito，不起 Spring/MockMvc）。
 *
 * <p>这里刻意用真实的 HTTP 状态码而不是本仓常见的 {@code 200 + 业务码}：外部投递方普遍只看状态码，
 * 200 会被当成投递成功而不再重试，一次验签失败就此静默丢掉。所以「拒绝必须是 401、故障必须是 500」
 * 是这个端点的功能本身，不是风格选择。</p>
 *
 * <p>另一半断言是<b>响应逐字相同</b>：源不存在与签名不对如果回得不一样，任何人都能拿这个匿名端点
 * 扫出哪些 sourceId 存在、哪些配了实时同步。路径 ID 自己解析也是为这条性质服务的——绑定成
 * {@code Long} 时非数字段会在进方法前抛类型不匹配，全局处理器回 400 且带上原始值，与 401 分叉。</p>
 */
class SyncCallbackControllerTest {

    private static final String SOURCE_ID = "42";
    private static final Long PARSED_ID = 42L;
    private static final String TIMESTAMP = "1767000000000";
    private static final String DELIVERY = "delivery-0001";
    private static final String SIGNATURE = "sha256=" + "a".repeat(64);
    private static final byte[] BODY = "{\"event\":\"user.updated\"}".getBytes(StandardCharsets.UTF_8);

    private SyncCallbackService callbackService;
    private SyncCallbackController controller;

    @BeforeEach
    void setUp() {
        callbackService = mock(SyncCallbackService.class);
        controller = new SyncCallbackController(callbackService);
    }

    @Test
    @DisplayName("受理：200 + code 0，不带任何业务数据")
    void acceptedMapsToHttp200() {
        given(SyncCallbackService.Outcome.ACCEPTED);

        ResponseEntity<R<Void>> response = call(SOURCE_ID);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(response.getBody()).isNotNull();
        assertThat(response.getBody().getCode()).isEqualTo(ErrorCode.SUCCESS.getCode());
        assertThat(response.getBody().getData()).isNull();
    }

    @Test
    @DisplayName("拒绝：401 + UNAUTHENTICATED + 固定文案，绝不回 200")
    void rejectedMapsToHttp401WithAFixedMessage() {
        given(SyncCallbackService.Outcome.REJECTED);

        ResponseEntity<R<Void>> response = call(SOURCE_ID);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(response.getBody().getCode()).isEqualTo(ErrorCode.UNAUTHENTICATED.getCode());
        assertThat(response.getBody().getMessage()).isEqualTo(SyncCallbackController.REJECTED_MESSAGE);
        assertThat(response.getBody().getMessage()).doesNotContain(SOURCE_ID);
    }

    @Test
    @DisplayName("服务端故障：500 + INTERNAL_ERROR，让源系统告警而不是去改密钥")
    void failedMapsToHttp500() {
        given(SyncCallbackService.Outcome.FAILED);

        ResponseEntity<R<Void>> response = call(SOURCE_ID);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
        assertThat(response.getBody().getCode()).isEqualTo(ErrorCode.INTERNAL_ERROR.getCode());
        assertThat(response.getBody().getMessage()).isEqualTo(SyncCallbackController.FAILED_MESSAGE);
    }

    @Test
    @DisplayName("源不存在与签名不对：状态码、业务码、文案逐字相同，端点不是存在性探针")
    void unknownSourceAndBadSignatureAreIndistinguishable() {
        given(SyncCallbackService.Outcome.REJECTED);

        ResponseEntity<R<Void>> unknownSource = call("999999999");
        ResponseEntity<R<Void>> badSignature = call(SOURCE_ID);

        assertThat(unknownSource.getStatusCode()).isEqualTo(badSignature.getStatusCode());
        assertThat(unknownSource.getBody().getCode()).isEqualTo(badSignature.getBody().getCode());
        assertThat(unknownSource.getBody().getMessage()).isEqualTo(badSignature.getBody().getMessage());
        assertThat(unknownSource.getBody().getData()).isEqualTo(badSignature.getBody().getData());
    }

    @Test
    @DisplayName("非数字/超长路径 ID：解析成 null 交给服务层，回同一个 401 而不是 400")
    void malformedPathIdsDoNotProduceADifferentResponse() {
        given(SyncCallbackService.Outcome.REJECTED);
        ResponseEntity<R<Void>> baseline = call(SOURCE_ID);
        String[] malformed = {"abc", "42abc", "", "  ", "9".repeat(20), "4.2", "-1x"};

        for (String raw : malformed) {
            ResponseEntity<R<Void>> response = call(raw);

            assertThat(response.getStatusCode()).as("pathId=%s", raw).isEqualTo(baseline.getStatusCode());
            assertThat(response.getBody().getCode()).as("pathId=%s", raw).isEqualTo(baseline.getBody().getCode());
            assertThat(response.getBody().getMessage()).as("pathId=%s", raw)
                    .isEqualTo(baseline.getBody().getMessage());
        }

        // 一次性核对全部畸形 ID 都被解析成 null：逐个 verify(times(1)) 会累计计数而误判
        ArgumentCaptor<Long> ids = ArgumentCaptor.forClass(Long.class);
        verify(callbackService, times(malformed.length + 1))
                .receive(ids.capture(), eq(TIMESTAMP), eq(DELIVERY), eq(SIGNATURE), eq(BODY));
        assertThat(ids.getAllValues())
                .containsExactly(PARSED_ID, null, null, null, null, null, null, null);
    }

    @Test
    @DisplayName("路径 ID 前后空白被 trim 后照常解析，数字本身原样传下去")
    void numericPathIdIsTrimmedAndParsed() {
        given(SyncCallbackService.Outcome.ACCEPTED);

        call("  " + SOURCE_ID + "  ");

        verify(callbackService).receive(eq(PARSED_ID), eq(TIMESTAMP), eq(DELIVERY), eq(SIGNATURE), eq(BODY));
    }

    @Test
    @DisplayName("服务层抛意外异常：捕获并回固定文案的 500，不让全局处理器输出 ERROR 堆栈或回显输入")
    void unexpectedExceptionBecomesAGeneric500() {
        when(callbackService.receive(any(), any(), any(), any(), any()))
                .thenThrow(new IllegalStateException("boom with request details"));

        ResponseEntity<R<Void>> response = call(SOURCE_ID);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
        assertThat(response.getBody().getMessage()).isEqualTo(SyncCallbackController.FAILED_MESSAGE);
        assertThat(response.getBody().getMessage()).doesNotContain("boom");
    }

    @Test
    @DisplayName("请求体原始字节与三个头原样透传：不反序列化、不 trim、不归一化")
    void rawBodyAndHeadersArePassedThroughUntouched() {
        given(SyncCallbackService.Outcome.ACCEPTED);
        byte[] raw = {(byte) 0xFF, 0x00, 0x7B, 0x7D};
        String paddedSignature = " " + SIGNATURE + " ";

        controller.receive(SOURCE_ID, TIMESTAMP, DELIVERY, paddedSignature, raw);

        ArgumentCaptor<byte[]> body = ArgumentCaptor.forClass(byte[].class);
        verify(callbackService).receive(eq(PARSED_ID), eq(TIMESTAMP), eq(DELIVERY), eq(paddedSignature), body.capture());
        assertThat(body.getValue()).isSameAs(raw);
    }

    @Test
    @DisplayName("空头与空体：仍交给服务层判定，控制器自己不发明放行分支")
    void missingHeadersAndEmptyBodyStillReachTheService() {
        given(SyncCallbackService.Outcome.REJECTED);

        ResponseEntity<R<Void>> response = controller.receive(SOURCE_ID, null, null, null, null);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        verify(callbackService).receive(eq(PARSED_ID), isNull(), isNull(), isNull(), isNull());
    }

    @Test
    @DisplayName("URL 契约与安全放行规则用的是同一个字面量：/api/v1/sync/callback/{sourceId}，只开 POST")
    void mappingMatchesTheAnonymousAllowlistLiteral() throws NoSuchMethodException {
        RequestMapping type = SyncCallbackController.class.getAnnotation(RequestMapping.class);
        Method receive = SyncCallbackController.class.getMethod("receive",
                String.class, String.class, String.class, String.class, byte[].class);
        PostMapping method = receive.getAnnotation(PostMapping.class);

        assertThat(type.value()).containsExactly("/api/v1/sync/callback");
        assertThat(method.value()).containsExactly("/{sourceId}");
        // 与 SecurityConfig.PUBLIC_PATHS / ApiAccessRules 第一节里的 "/api/v1/sync/callback/*" 对齐；
        // 单星号不跨 "/"，所以 /api/v1/sync-jobs 那些需要权限点的端点不会被这条放行一并放开
        assertThat(String.join("", type.value()) + method.value()[0])
                .isEqualTo("/api/v1/sync/callback/{sourceId}");
        assertThat(SyncCallbackVerifier.HEADER_TIMESTAMP).isEqualTo("X-NexusIAM-Timestamp");
        assertThat(SyncCallbackVerifier.HEADER_DELIVERY).isEqualTo("X-NexusIAM-Delivery");
        assertThat(SyncCallbackVerifier.HEADER_SIGNATURE).isEqualTo("X-NexusIAM-Signature");
    }

    // ============================== 桩与断言辅助 ==============================

    private void given(SyncCallbackService.Outcome outcome) {
        when(callbackService.receive(any(), any(), any(), any(), any())).thenReturn(outcome);
    }

    private ResponseEntity<R<Void>> call(String pathId) {
        return controller.receive(pathId, TIMESTAMP, DELIVERY, SIGNATURE, BODY);
    }
}

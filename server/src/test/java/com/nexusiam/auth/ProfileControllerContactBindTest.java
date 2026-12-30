package com.nexusiam.auth;

import com.nexusiam.asset.AssetService;
import com.nexusiam.asset.vo.AssetVO;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.mfa.impl.MfaFactors;
import com.nexusiam.mfa.impl.factor.OtpService;
import com.nexusiam.mfa.spi.MfaPort;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.multipart.MultipartFile;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 本人自助绑定联系方式的控制器层约束（纯 Mockito，不起 Spring、不连 Redis）。
 *
 * <p>断言的是三条一旦写错即构成越权的规则：</p>
 * <ol>
 *   <li>被绑定的地址<b>只</b>取自校验通过的那份验证码载荷。请求体里没有 target 字段，
 *       载荷缺 target 即直接拒绝，否则「把验证码发到 A、却用它绑定 B」成立。</li>
 *   <li>验证码的渠道必须与要绑定的渠道一致。用邮箱验证码绑定手机号，写入的将是一个
 *       从未证明可接收的地址。</li>
 *   <li>tenantId / userId 一律取自安全上下文。{@code OtpService.verify} 依据这两个值阻止
 *       「用他人的 challengeId 绑定自己的地址」，传错即等于移除该防线。</li>
 * </ol>
 *
 * <p>另外断言「未知渠道必须显式拒绝」：{@code bindContact} 的分支是 if/else，
 * 静默回落会使 {@code DELETE /contacts/PHONE} 变成解绑手机号。</p>
 */
class ProfileControllerContactBindTest {

    private static final Long TENANT = 7L;
    private static final Long USER_ID = 31L;
    private static final String VERIFIED_EMAIL = "verified@example.com";
    private static final String PRESIGNED = "https://nexusiam.s3.us-east-1.amazonaws.com/k?X-Amz-Expires=604800";
    private static final String PROXY = "/api/v1/assets/raw/tenant-7/avatar/k.png";

    private AssetService assetService;
    private UserService userService;
    private OtpService otpService;
    private ProfileController controller;

    @BeforeEach
    void setUp() {
        assetService = mock(AssetService.class);
        userService = mock(UserService.class);
        otpService = mock(OtpService.class);
        controller = new ProfileController(assetService, userService, otpService);
        UserPrincipal principal = UserPrincipal.builder()
                .id(USER_ID)
                .tenantId(TENANT)
                .username("zhangsan")
                .locale("zh-CN")
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, List.of()));
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    // ============================== 绑定：地址只认载荷 ==============================

    @Test
    @DisplayName("绑定的地址取自校验通过的载荷，不是客户端能递进来的任何东西")
    void bindUsesTheTargetFromTheVerifiedPayload() {
        stubVerify(outcome(true, Map.of("target", VERIFIED_EMAIL, "channel", "EMAIL"), 0, "校验通过"));

        R<Map<String, Object>> result = controller.bindContact("EMAIL", bindRequest("ch-1", "123456"));

        verify(userService).bindEmail(TENANT, USER_ID, VERIFIED_EMAIL);
        assertEquals(Boolean.TRUE, result.getData().get("success"));
    }

    @Test
    @DisplayName("载荷里没有 target 时直接拒，绝不回落到请求体或账号上已有的地址")
    void bindRejectsAPayloadWithoutATarget() {
        stubVerify(outcome(true, Map.of("channel", "EMAIL"), 0, "校验通过"));

        BizException ex = assertThrows(BizException.class,
                () -> controller.bindContact("EMAIL", bindRequest("ch-1", "123456")));

        assertEquals(ErrorCode.OTP_INVALID.getCode(), ex.getCode());
        verify(userService, never()).bindEmail(anyLong(), anyLong(), any());
        verify(userService, never()).bindMobile(anyLong(), anyLong(), any(), any());
    }

    @Test
    @DisplayName("拿邮箱的验证码去绑手机号必须被拒，反过来也一样")
    void bindRejectsACodeFromTheOtherChannel() {
        stubVerify(outcome(true, Map.of("target", VERIFIED_EMAIL, "channel", OtpService.CHANNEL_EMAIL), 0, "校验通过"));
        BizException onMobile = assertThrows(BizException.class,
                () -> controller.bindContact("MOBILE", bindRequest("ch-1", "123456")));
        assertEquals(ErrorCode.BAD_REQUEST.getCode(), onMobile.getCode());

        stubVerify(outcome(true, Map.of("target", "13800000000", "channel", OtpService.CHANNEL_SMS), 0, "校验通过"));
        BizException onEmail = assertThrows(BizException.class,
                () -> controller.bindContact("EMAIL", bindRequest("ch-1", "123456")));
        assertEquals(ErrorCode.BAD_REQUEST.getCode(), onEmail.getCode());

        // 写进去的会是一个从未被证明可收信/可收短信的地址
        verify(userService, never()).bindEmail(anyLong(), anyLong(), any());
        verify(userService, never()).bindMobile(anyLong(), anyLong(), any(), any());
    }

    @Test
    @DisplayName("校验用的是会话里的租户与用户，不是请求里能改的值")
    void bindVerifiesAgainstTheSessionIdentity() {
        stubVerify(outcome(true, Map.of("target", VERIFIED_EMAIL, "channel", "EMAIL"), 0, "校验通过"));

        controller.bindContact("EMAIL", bindRequest("ch-1", "123456"));

        // OtpService.verify 靠这两个入参挡住「拿别人的 challengeId 绑自己的地址」
        verify(otpService).verify("ch-1", "123456", TENANT, USER_ID);
    }

    @Test
    @DisplayName("验证码填错是一个正常的返回结果而不是异常，剩余次数要如实回传")
    void wrongCodeComesBackAsAResultNotAnException() {
        stubVerify(outcome(false, null, 2, "验证码错误"));

        R<Map<String, Object>> result = controller.bindContact("EMAIL", bindRequest("ch-1", "000000"));

        assertEquals(Boolean.FALSE, result.getData().get("success"),
                "抛异常的话前端只能显示一句笼统的失败，「还有 N 次机会」就没了");
        assertEquals(2, result.getData().get("remainingAttempts"));
        assertEquals("验证码错误", result.getData().get("message"));
        verify(userService, never()).bindEmail(anyLong(), anyLong(), any());
    }

    @Test
    @DisplayName("拒绝未知渠道显式：if/else 静默回落会让 DELETE /contacts/PHONE 变成解绑手机号")
    void unknownChannelIsRejectedInsteadOfFallingBack() {
        BizException onUnbind = assertThrows(BizException.class, () -> controller.unbindContact("PHONE"));
        assertEquals(ErrorCode.BAD_REQUEST.getCode(), onUnbind.getCode());
        verify(userService, never()).unbindEmail(anyLong(), anyLong());
        verify(userService, never()).unbindMobile(anyLong(), anyLong());

        BizException onBind = assertThrows(BizException.class,
                () -> controller.bindContact("phone", bindRequest("ch-1", "123456")));
        assertEquals(ErrorCode.BAD_REQUEST.getCode(), onBind.getCode());
        verify(otpService, never()).verify(any(), any(), anyLong(), anyLong());
    }

    // ============================== 发码 ==============================

    @Test
    @DisplayName("发码前先做占用预检，并且验证码发到的是用户刚填的新地址")
    void sendCodePrechecksAvailabilityAndIssuesToTheNewAddress() {
        stubIssue(challenge());

        controller.sendContactCode("EMAIL", codeRequest(VERIFIED_EMAIL, null), new MockHttpServletRequest());

        verify(userService).requireEmailAvailable(TENANT, USER_ID, VERIFIED_EMAIL);
        verify(otpService).issue(eq(TENANT.longValue()), eq(USER_ID.longValue()),
                eq(MfaFactors.EMAIL_OTP), eq(VERIFIED_EMAIL),
                any(), any(), any(), any(), any(), any(), any(), any(), eq(false));
    }

    @Test
    @DisplayName("地址已被占用时一条验证码都不发：省掉用户填完码才被告知占用的来回")
    void sendCodeDoesNotIssueWhenTheAddressIsAlreadyTaken() {
        doThrow(new BizException(ErrorCode.USER_EXISTS, "邮箱已被占用"))
                .when(userService).requireEmailAvailable(TENANT, USER_ID, VERIFIED_EMAIL);

        assertThrows(BizException.class,
                () -> controller.sendContactCode("EMAIL", codeRequest(VERIFIED_EMAIL, null),
                        new MockHttpServletRequest()));

        verify(otpService, never()).issue(anyLong(), anyLong(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), eq(false));
    }

    @Test
    @DisplayName("手机号走 SMS_OTP 因子，地址为空时按渠道给出对应的提示")
    void sendCodeForMobileUsesTheSmsFactorAndRejectsABlankTarget() {
        stubIssue(challenge());
        controller.sendContactCode("MOBILE", codeRequest("13800000000", "+86"), new MockHttpServletRequest());
        verify(userService).requireMobileAvailable(TENANT, USER_ID, "13800000000");
        verify(otpService).issue(eq(TENANT.longValue()), eq(USER_ID.longValue()),
                eq(MfaFactors.SMS_OTP), eq("13800000000"),
                any(), any(), any(), any(), any(), any(), any(), any(), eq(false));

        BizException ex = assertThrows(BizException.class,
                () -> controller.sendContactCode("MOBILE", codeRequest("   ", null), new MockHttpServletRequest()));
        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        assertEquals("请填写要绑定的手机号", ex.getMessage(), "提示要说清是哪个渠道缺了地址");
    }

    @Test
    @DisplayName("下发失败如实报 OTP_SEND_FAILED，不返回一个用不了的 challengeId")
    void sendCodeReportsAFailureWhenOtpIssueReturnsNothing() {
        when(otpService.issue(anyLong(), anyLong(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), eq(false))).thenReturn(null);

        BizException ex = assertThrows(BizException.class,
                () -> controller.sendContactCode("EMAIL", codeRequest(VERIFIED_EMAIL, null),
                        new MockHttpServletRequest()));

        assertEquals(ErrorCode.OTP_SEND_FAILED.getCode(), ex.getCode());
    }

    // ============================== 头像 ==============================

    @Test
    @DisplayName("落库的是永久代理路径，不是对象存储那个 7 天就过期的预签名地址")
    void uploadAvatarPersistsThePermanentProxyPath() {
        MultipartFile file = new MockMultipartFile("file", "k.png", "image/png", new byte[]{1, 2, 3});
        AssetVO asset = new AssetVO();
        asset.setId(11L);
        asset.setUrl(PRESIGNED);
        asset.setRawUrl(PROXY);
        when(assetService.upload(eq(TENANT), any(), eq(AssetService.PURPOSE_AVATAR), isNull())).thenReturn(asset);

        R<Map<String, Object>> result = controller.uploadAvatar(file);

        verify(userService).updateAvatar(TENANT, USER_ID, PROXY);
        assertEquals(PROXY, result.getData().get("avatar"),
                "存预签名地址的话，一周后所有头像集体失效，还会顺着 OIDC picture 声明下发过期地址");
        assertEquals(11L, result.getData().get("assetId"));
    }

    // ============================== 桩与断言辅助 ==============================

    private void stubVerify(OtpService.VerifyOutcome outcome) {
        when(otpService.verify(any(), any(), any(), any())).thenReturn(outcome);
    }

    private void stubIssue(MfaPort.MfaChallenge value) {
        when(otpService.issue(anyLong(), anyLong(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), eq(false))).thenReturn(value);
    }

    private static OtpService.VerifyOutcome outcome(boolean success, Map<String, String> payload,
                                                    int remainingAttempts, String message) {
        OtpService.VerifyOutcome outcome = mock(OtpService.VerifyOutcome.class);
        when(outcome.isSuccess()).thenReturn(success);
        when(outcome.getPayload()).thenReturn(payload);
        when(outcome.getRemainingAttempts()).thenReturn(remainingAttempts);
        when(outcome.getMessage()).thenReturn(message);
        return outcome;
    }

    private static MfaPort.MfaChallenge challenge() {
        return MfaPort.MfaChallenge.builder()
                .challengeId("ch-1")
                .maskedTarget("v***@example.com")
                .expiresInSeconds(300)
                .resendAfterSeconds(60)
                .build();
    }

    private static ProfileController.ContactBindRequest bindRequest(String challengeId, String code) {
        ProfileController.ContactBindRequest request = new ProfileController.ContactBindRequest();
        request.setChallengeId(challengeId);
        request.setCode(code);
        return request;
    }

    private static ProfileController.ContactCodeRequest codeRequest(String target, String countryCode) {
        ProfileController.ContactCodeRequest request = new ProfileController.ContactCodeRequest();
        request.setTarget(target);
        request.setCountryCode(countryCode);
        return request;
    }

    @Test
    @DisplayName("解绑按渠道分派，渠道大小写不敏感，且用的是会话里的身份")
    void unbindDispatchesOnTheChannel() {
        controller.unbindContact("email");
        verify(userService).unbindEmail(TENANT, USER_ID);

        controller.unbindContact("MOBILE");
        verify(userService).unbindMobile(TENANT, USER_ID);
    }
}

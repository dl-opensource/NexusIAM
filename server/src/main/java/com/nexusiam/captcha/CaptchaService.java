package com.nexusiam.captcha;

import com.nexusiam.auth.support.AuthRateLimiter;
import com.nexusiam.brand.spi.BrandPort;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.CodecUtils;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;

/**
 * 图形验证码：出题、存答案、一次性核销。
 *
 * <p><b>Redis 故障时一律 fail closed。</b> 验证码是反自动化控制，高强度调用出现在脚本攻击登录端点时，
 * 而该流量本身可能使 Redis 超时。若读不到答案即放行，攻击者先使 Redis 超时即可关闭整条防线，
 * 监控上仅表现为缓存告警，不易与认证绕过关联。因此答案写入失败时不出题
 * （用户暂时无法登录优于下发无法核销的图），答案读取失败时判定校验失败。</p>
 *
 * <p><b>核销必须是一次性的。</b> 算式题面的答案空间为 0~18 共 19 个值，
 * 题面自身的熵不足以抵抗穷举。约束为一张图只允许猜测一次：票据无论对错都在核销时删除，
 * 穷举代价从 19 次请求变为 19 次完整出题，而出题受限流约束（见 {@link CaptchaKeys}）。
 * 删除用 {@code GETDEL} 一次往返完成；拆成 GET + DEL 两步时，并发提交可在两步之间同时读到答案，
 * 一次性约束失效。</p>
 *
 * <p><b>答案在 Redis 中为明文。</b> 值域仅 19 个，取得键的一方穷举即可还原哈希前的值，
 * 增加摘要只增加 CPU 开销而不提升安全性；能读取该 Redis 的一方同样能读取会话键，不在威胁模型内。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CaptchaService {

    /** 令牌前缀长度：足以在日志中关联，不足以拼出完整键从 Redis 读取答案。 */
    private static final int TOKEN_LOG_PREFIX = 8;

    /** 答案最长位数。个位数加减最大 18，取 8 位为后续形态预留空间，同时拒绝超长输入。 */
    private static final int MAX_CODE_LENGTH = 8;

    /** 令牌最长长度：票据会拼入 Redis key，不设上限会使键长度由匿名用户决定。 */
    private static final int MAX_TOKEN_LENGTH = 64;

    private static final int MIN_WIDTH = 60;
    private static final int MAX_WIDTH = 400;
    private static final int MIN_HEIGHT = 24;
    private static final int MAX_HEIGHT = 120;
    private static final int MIN_TTL_SECONDS = 30;
    private static final int MAX_TTL_SECONDS = 3600;
    private static final int MAX_NOISE_LINES = 20;

    /** 限流窗口。取 60 秒固定窗口，与 {@code AuthRateLimiter} 其余匿名接口一致。 */
    private static final int RATE_WINDOW_SECONDS = 60;
    private static final String RATE_ACTION = "获取图形验证码";
    private static final String UNKNOWN_IP = "unknown";

    private static final String PAGE_TYPE_LOGIN = "LOGIN";
    private static final String PAGE_TYPE_REGISTER = "REGISTER";
    private static final String CONFIG_ENABLE_CAPTCHA = "enableCaptcha";
    private static final String CONFIG_REGISTER_CAPTCHA = "registerCaptcha";

    private static final String DATA_URL_PREFIX = "data:image/png;base64,";

    private static final SecureRandom RANDOM = new SecureRandom();

    private final CaptchaProperties properties;
    private final CaptchaImageRenderer renderer;
    private final StringRedisTemplate redis;
    private final AuthRateLimiter rateLimiter;
    private final ObjectProvider<BrandPort> brandPortProvider;

    /** 一条 INFO 记录生效参数，出图异常时无需查阅 yml 即可确认当时配置。 */
    @PostConstruct
    public void logEffectiveConfig() {
        if (!CaptchaMode.isSupported(properties.getMode())) {
            log.warn("nexusiam.captcha.mode={} 暂不支持，回落到 {}", properties.getMode(), CaptchaMode.MODE_ARITHMETIC);
        }
        log.info("图形验证码 enabled={} mode={} size={}x{} ttl={}s 限流={}次/分/IP, {}次/分/租户",
                properties.isEnabled(), mode(), width(), height(), ttlSeconds(),
                properties.getMaxIssuesPerMinutePerIp(), properties.getMaxIssuesPerMinutePerTenant());
        if (properties.isEnabled()) {
            selfTestRendering();
        }
    }

    /**
     * 启动时渲染一张图并丢弃。
     *
     * <p>运行镜像缺字体时 AWT 不报错，仅绘制纯色空白图，
     * {@link CaptchaImageRenderer} 的字形探测会抛 IOException，但该异常延迟到首个用户
     * 打开登录页时才发生。此时租户通常已开启 {@code enableCaptcha}，出题端点恒失败、
     * 门户无法显示图片、全部用户无法登录，且线索仅存在于服务端日志。提前到启动阶段执行，
     * 问题在启动日志中立即可见。</p>
     *
     * <p>自检失败<b>不</b>阻断启动：验证码是防护能力而非核心功能，
     * 服务不可启动的影响大于验证码不可用。渲染器内部保证该错误仅记录一次。</p>
     */
    private void selfTestRendering() {
        try {
            renderer.renderPng("1+1=?", width(), height(), 0);
        } catch (Exception e) {
            log.error("图形验证码启动自检失败，租户开启人机校验后登录与注册将不可用：{}", e.getMessage());
        }
    }

    // ============================== 出题 ==============================

    /**
     * 下发一张新挑战。
     *
     * @param tenantId 租户 ID，为空时取 {@link TenantContext} 里按 Host 解析出的租户
     * @param clientIp 客户端 IP，由调用方用 {@code IpUtils.clientIp} 取（含反向代理头）
     * @throws BizException 总开关关闭、超出下发频率、Redis 答案写入失败，或图片渲染失败
     */
    public CaptchaView issue(Long tenantId, String clientIp) {
        if (!properties.isEnabled()) {
            // 正常情况下门户不会进入此分支：requiredForPage 已向前端返回不需要校验。
            // 进入此分支说明两侧配置不一致，返回可自助处置的提示。
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "人机校验已停用，请刷新页面后重试");
        }
        long tenant = tenantId == null ? TenantContext.PLATFORM_TENANT_ID : tenantId;
        throttle(tenant, clientIp);

        Challenge challenge = newChallenge();
        // 先写 Redis 再渲染：渲染失败会留下一条到 TTL 自动消失的孤儿键，
        // 但不会出现图已下发而答案未写入的挑战，该挑战必定校验失败。
        store(tenant, challenge);

        byte[] png;
        try {
            png = renderer.renderPng(challenge.expression(), width(), height(), noiseLines());
        } catch (IOException e) {
            log.error("生成验证码图片失败 tenant={} token={}: {}", tenant, prefix(challenge.token()), e.getMessage());
            throw new BizException(ErrorCode.INTERNAL_ERROR, "人机校验图片生成失败，请稍后再试", e);
        }

        log.debug("captcha issued tenant={} token={}", tenant, prefix(challenge.token()));
        return CaptchaView.builder()
                .captchaToken(challenge.token())
                .image(DATA_URL_PREFIX + Base64.getEncoder().encodeToString(png))
                .expiresInSeconds(ttlSeconds())
                .mode(mode())
                .width(width())
                .height(height())
                .build();
    }

    /**
     * 生成一道个位数加减法题，结果非负。
     *
     * <p>减法将被减数下限定为 2、减数上限定为被减数本身，使结果落在 0~8 而不出现负数：
     * 负数需额外绘制负号，且「9 - 4」与「4 - 9」在带旋转的图上易被误读为同一题。</p>
     */
    private Challenge newChallenge() {
        boolean addition = RANDOM.nextBoolean();
        int left;
        int right;
        if (addition) {
            left = 1 + RANDOM.nextInt(9);
            right = 1 + RANDOM.nextInt(9);
        } else {
            left = 2 + RANDOM.nextInt(8);
            right = 1 + RANDOM.nextInt(left);
        }
        int answer = addition ? left + right : left - right;
        String expression = left + (addition ? " + " : " - ") + right + " = ?";
        // 令牌取随机 UUID，与答案无派生关系：由答案无法算出令牌，由令牌无法推出答案。
        return new Challenge(CodecUtils.uuid(), expression, String.valueOf(answer));
    }

    private void store(long tenantId, Challenge challenge) {
        try {
            redis.opsForValue().set(CaptchaKeys.answer(tenantId, challenge.token()),
                    challenge.answer(), Duration.ofSeconds(ttlSeconds()));
        } catch (RuntimeException e) {
            log.error("验证码答案写入 Redis 失败 tenant={} token={}", tenantId, prefix(challenge.token()), e);
            throw new BizException(ErrorCode.CACHE_ERROR, "人机校验服务暂不可用，请稍后再试", e);
        }
    }

    // ============================== 核销 ==============================

    /**
     * 核销一张票据，无论成功与否均删除该票据。
     *
     * <p>总开关关闭时直接返回 {@code true}：此时系统未下发过挑战，任何票据在 Redis 中均查不到，
     * 若仍按查不到即失败处理，关闭功能会导致永久拒绝登录。</p>
     *
     * @return 票据有效且答案正确
     */
    public boolean verify(Long tenantId, String token, String code) {
        if (!properties.isEnabled()) {
            return true;
        }
        return consume(tenantId == null ? TenantContext.PLATFORM_TENANT_ID : tenantId, token, code);
    }

    /**
     * 校验入口的守卫：需要人机校验而票据缺失或答案错误时抛 {@link ErrorCode#CAPTCHA_FAILED}。
     *
     * <p>{@code required} 由调用方给出，本方法不决定业务策略：
     * 登录页与注册页的开关是两个不同的列，仅调用方知道当前处理的页面。
     * 需要由本服务解析开关时使用 {@link #requireVerifiedForPage}。</p>
     *
     * @param required 该场景是否要求人机校验；{@code false} 时立即返回，不访问 Redis
     */
    public void requireVerified(boolean required, Long tenantId, String token, String code) {
        if (!required) {
            return;
        }
        if (!properties.isEnabled()) {
            // 租户要求校验而运维关闭总开关时，两侧不一致必须记录日志，否则无法定位配置未生效的原因
            log.warn("租户 {} 要求人机校验，但 nexusiam.captcha.enabled=false，本次放行", tenantId);
            return;
        }
        if (token == null || token.isBlank() || code == null || code.isBlank()) {
            throw new BizException(ErrorCode.CAPTCHA_FAILED, "请先完成图中的人机校验");
        }
        if (!consume(tenantId == null ? TenantContext.PLATFORM_TENANT_ID : tenantId, token, code)) {
            throw new BizException(ErrorCode.CAPTCHA_FAILED, "人机校验失败，请重新获取验证码后再试");
        }
    }

    /**
     * 按页面类型解析开关后校验，供登录与注册单行接入。
     *
     * @param pageType {@code LOGIN} / {@code REGISTER} / {@code FORGOT} …，为空按 {@code LOGIN}
     * @param host     请求的 Host，用于解析自定义域名对应的租户配置
     */
    public void requireVerifiedForPage(Long tenantId, String pageType, String host, String token, String code) {
        requireVerified(requiredForPage(tenantId, pageType, host), tenantId, token, code);
    }

    /**
     * 某租户某页面当前是否需要人机校验。门户渲染表单前先调用本方法，避免渲染后端不校验的输入框。
     *
     * <p>总开关关闭时恒为 {@code false}，运维关闭后门户自动收起验证码框，
     * 不会出现前端要求图片而后端拒绝下发的状态。</p>
     */
    public boolean requiredForPage(Long tenantId, String pageType, String host) {
        if (!properties.isEnabled()) {
            return false;
        }
        BrandPort brandPort = brandPortProvider.getIfAvailable();
        if (brandPort == null) {
            return false;
        }
        long tenant = tenantId == null ? TenantContext.PLATFORM_TENANT_ID : tenantId;
        String type = pageType == null || pageType.isBlank() ? PAGE_TYPE_LOGIN : pageType.trim();
        BrandPort.LoginPageView page;
        try {
            page = brandPort.resolveLoginPage(tenant, type, host);
        } catch (RuntimeException e) {
            // 读不到配置时按不需要处理：数据库默认值为关闭。
            // 若按需要处理，品牌模块一次抖动会导致全站登录不可用：门户未渲染输入框，
            // 用户无法提交，其影响大于短暂缺少一道人机校验。
            log.error("读取页面人机校验配置失败 tenant={} pageType={}: {}", tenant, type, e.getMessage());
            return false;
        }
        if (page == null || page.config() == null) {
            return false;
        }
        Map<String, Object> config = page.config();
        // 注册页同时接受两个开关：早期仅有 enableCaptcha 一列，后续拆出 registerCaptcha，
        // 只读新列会使存量租户在升级后静默失去注册验证码
        if (PAGE_TYPE_REGISTER.equalsIgnoreCase(type)) {
            return flag(config.get(CONFIG_REGISTER_CAPTCHA)) || flag(config.get(CONFIG_ENABLE_CAPTCHA));
        }
        return flag(config.get(CONFIG_ENABLE_CAPTCHA));
    }

    public boolean isEnabled() {
        return properties.isEnabled();
    }

    /** 票据有效期（秒），下发结果与门户倒计时均取该值，避免两处独立计算。 */
    public int ttlSeconds() {
        return Math.min(MAX_TTL_SECONDS, Math.max(MIN_TTL_SECONDS, properties.getTtlSeconds()));
    }

    /**
     * 一次性核销的实现。
     *
     * <p>参数非法、票据不存在、跨租户、Redis 不可用，一律返回 {@code false} 且不区分原因：
     * 该判定位于匿名可达路径，向调用方区分票据过期与答案错误，
     * 会使脚本获得票据有效性探测能力。</p>
     */
    private boolean consume(long tenantId, String token, String code) {
        String trimmedToken = token == null ? "" : token.trim();
        if (trimmedToken.isEmpty() || trimmedToken.length() > MAX_TOKEN_LENGTH) {
            return false;
        }
        String normalized = normalizeCode(code);
        if (normalized.isEmpty() || normalized.length() > MAX_CODE_LENGTH) {
            return false;
        }

        String expected;
        try {
            expected = redis.opsForValue().getAndDelete(CaptchaKeys.answer(tenantId, trimmedToken));
        } catch (RuntimeException e) {
            // fail closed：读不到答案即无法证明本次提交正确
            log.error("验证码答案读取失败 tenant={} token={}", tenantId, prefix(trimmedToken), e);
            return false;
        }
        if (expected == null) {
            log.debug("captcha 票据不存在或已核销 tenant={} token={}", tenantId, prefix(trimmedToken));
            return false;
        }
        boolean matched = expected.equals(normalized);
        // 仅记录结果不记录答案：日志中出现正确答案会将绕过方式写入长期留存的文件
        log.debug("captcha 核销 tenant={} token={} matched={}", tenantId, prefix(trimmedToken), matched);
        return matched;
    }

    /**
     * 答案归一化：全角数字转为半角，去除所有空白。
     *
     * <p>中文输入法下会输入全角数字「１０」，
     * 逐字符比对会判定为错误，且用户无法识别输入差异。
     * 答案仅含数字，因此不需要大小写折叠。</p>
     */
    private static String normalizeCode(String code) {
        if (code == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(code.length());
        for (int i = 0; i < code.length(); i++) {
            char c = code.charAt(i);
            // \uFF10~\uFF19 是全角 0~9
            if (c >= '\uFF10' && c <= '\uFF19') {
                c = (char) ('0' + (c - '\uFF10'));
            }
            if (!Character.isWhitespace(c)) {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    /** {@code nxi_login_page_config} 的开关列为 TINYINT，快照中为 Integer；兼容反序列化后的 Boolean/String。 */
    private static boolean flag(Object value) {
        if (value instanceof Number number) {
            return number.intValue() == 1;
        }
        if (value instanceof Boolean bool) {
            return bool;
        }
        return value != null && "1".equals(String.valueOf(value).trim());
    }

    private void throttle(long tenantId, String clientIp) {
        String ip = clientIp == null || clientIp.isBlank() ? UNKNOWN_IP : clientIp.trim();
        rateLimiter.acquire(CaptchaKeys.issueByIp(ip), RATE_WINDOW_SECONDS,
                properties.getMaxIssuesPerMinutePerIp(), RATE_ACTION);
        rateLimiter.acquire(CaptchaKeys.issueByTenant(tenantId), RATE_WINDOW_SECONDS,
                properties.getMaxIssuesPerMinutePerTenant(), RATE_ACTION);
    }

    private int width() {
        return Math.min(MAX_WIDTH, Math.max(MIN_WIDTH, properties.getWidth()));
    }

    private int height() {
        return Math.min(MAX_HEIGHT, Math.max(MIN_HEIGHT, properties.getHeight()));
    }

    /** 本服务仅出算式题，配置不支持的形态时对外一律返回算式，不宣告无法下发的挑战形态。 */
    private String mode() {
        String mode = CaptchaMode.normalize(properties.getMode());
        return CaptchaMode.isSupported(mode) ? mode : CaptchaMode.MODE_ARITHMETIC;
    }

    private int noiseLines() {
        int min = Math.min(MAX_NOISE_LINES, Math.max(0, properties.getNoiseLinesMin()));
        int max = Math.min(MAX_NOISE_LINES, Math.max(min, properties.getNoiseLinesMax()));
        return min + RANDOM.nextInt(max - min + 1);
    }

    /** 日志仅保留令牌前缀，完整令牌可用于在 Redis 拼键读取答案。 */
    private static String prefix(String token) {
        return token == null ? "-" : token.substring(0, Math.min(TOKEN_LOG_PREFIX, token.length()));
    }

    /**
     * 一次出题的内部载体。{@code answer} 仅允许在本类中出现，
     * 不得进入视图对象、日志或异常消息。
     */
    private record Challenge(String token, String expression, String answer) {
    }
}

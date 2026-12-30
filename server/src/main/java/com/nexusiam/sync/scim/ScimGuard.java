package com.nexusiam.sync.scim;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantQuotaGuard;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * SCIM 层的守卫与报文小工具。
 *
 * <p>三件事：</p>
 * <ol>
 *   <li>租户解析：{@code /scim/v2/**} 落在无状态机器链上，没有会话。{@code MachineCredentialFilter}
 *       在 API Key / Bearer 校验通过后会把 {@code UserPrincipal.tenantId} 写进 {@link TenantContext}，
 *       因此这里优先读主体、回落到上下文，不允许出现 {@code tenantId = 0}（平台租户）上的写操作。
 *       拿到租户后还要当场再判一次租户可用性——见 {@link #requireTenantId()}。</li>
 *   <li>权限：SCIM 复用 {@code BuiltInCatalog} 已有的 {@code user:*} / {@code group:*} 权限点，
 *       不新造 {@code scim:*}，避免 {@code DataBootstrap} 需要额外播种。</li>
 *   <li>把 {@link BizException} 翻译成 SCIM 错误文档所需的 {@link ScimException}。</li>
 * </ol>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ScimGuard {

    /**
     * 租户可用性判据的唯一出处（{@link TenantResolver.TenantInfo#isActive()} 那一路）。
     *
     * <p>直接注入而不是 {@code ObjectProvider}：一个缺失就静默失效的安全闸门，比缺列
     * 更难发现——它不报错，只是少拦。</p>
     */
    private final TenantResolver tenantResolver;

    /**
     * 接口速率配额。这里用 {@code Optional} 而上面那个用直接注入，差别是刻意的：
     * 租户可用性是安全闸门，缺了必须启动失败；配额是商业约束，模块没装时放行
     * （与 {@code TenantRateLimitFilter} 同一口径）。
     */
    private final Optional<TenantQuotaGuard> quotaGuard;

    private static final DateTimeFormatter SCIM_INSTANT = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'");

    /** 关闭后仅要求「已通过机器凭证认证」，供内网 PoC 使用；默认开启。 */
    @Value("${nexusiam.scim.enforce-permissions:true}")
    private boolean enforcePermissions;

    /** 允许的最大返回条数，超出按 400 tooMany 处理。 */
    @Value("${nexusiam.scim.max-results:200}")
    private int maxResults;

    // ============================== 主体与租户 ==============================

    public UserPrincipal requirePrincipal() {
        return SecurityUtils.currentPrincipal()
                .orElseThrow(() -> ScimException.unauthenticated("A valid API key or bearer token is required"));
    }

    public long requireTenantId() {
        UserPrincipal principal = requirePrincipal();
        Long tenantId = principal.getTenantId() != null ? principal.getTenantId() : TenantContext.tenantId();
        if (tenantId == null || tenantId == TenantContext.PLATFORM_TENANT_ID) {
            throw ScimException.forbidden("The presented machine credential is not bound to a tenant");
        }
        assertTenantUsable(tenantId);
        acquireQuota(tenantId);
        return tenantId;
    }

    /**
     * 租户接口速率配额，判在租户归属确定之后。
     *
     * <p><b>为什么不在 {@code TenantRateLimitFilter} 里判。</b>那个过滤器跑在机器凭证认证之前，
     * 此刻 {@link TenantContext} 里是 {@code TenantResolveFilter} 填的<b>默认租户</b>——
     * 计数会记到一个与这枚凭据无关的租户上：调用方自己的额度不变，
     * 默认租户却被其他调用方的同步流量耗尽。与 {@link #assertTenantUsable} 是同一个成因、同一处补救。</p>
     *
     * <p>每个 SCIM 端点恰好调一次 {@link #requireTenantId()}，因此这里天然每请求计一次数。
     * 守卫自行捕获 Redis 故障并放行，此处只覆盖它未处理的异常：配额不应使同步返回 500。</p>
     */
    private void acquireQuota(long tenantId) {
        if (quotaGuard.isEmpty()) {
            return;
        }
        TenantQuotaGuard.ApiQuota quota;
        try {
            quota = quotaGuard.get().acquireApiRequest(tenantId);
        } catch (RuntimeException e) {
            log.warn("SCIM 租户配额判定异常，本次放行: tenantId={}, error={}", tenantId, e.getMessage());
            return;
        }
        if (!quota.allowed()) {
            throw ScimException.rateLimited("Tenant API rate limit reached (" + quota.limit()
                    + " requests/minute); retry after " + Math.max(1L, quota.retryAfterSeconds()) + "s");
        }
    }

    /**
     * 凭据有属主不等于租户还开着。
     *
     * <p><b>为什么要在 SCIM 这一层再判一次。</b>{@code /scim/v2/**} 不在
     * {@code TenantResolveFilter.isInternalPath} 里，而机器调用方通常用的是平台域名、
     * 也不带 {@code X-Tenant-Code}：过滤器解出来的是<b>默认租户</b>，于是到期/停用判定
     * 落在一个与这枚凭据无关的租户上。部署换成租户自己的域名时它又会被拦——
     * 同一把 Key 在不同域名下命运不同，这种差异不能留着。</p>
     *
     * <p>不拦的实际后果：租户停用或到期后，它的 SCIM 凭据仍然可以增删改该租户的账号与组
     * （{@code MachineCredentialFilter} 只判凭据自身与属主启用，不判租户）。</p>
     *
     * <p>到期排在停用之前，与 {@code TenantResolveFilter} 和 {@code OpenApiTokenService} 同一个顺序：
     * {@code TenantExpiryTask} 会把到期租户置成已挂起，两个条件经常同时成立，先判状态会把
     * 「续期就能开」误报成「寻求解除封禁」。</p>
     */
    private void assertTenantUsable(Long tenantId) {
        TenantResolver.TenantInfo tenant = tenantResolver.resolveById(tenantId).orElse(null);
        if (tenant == null) {
            throw ScimException.forbidden("The tenant of the presented credential no longer exists");
        }
        if (tenant.isExpired()) {
            throw ScimException.forbidden("Tenant " + tenant.code() + " has expired; renew it to resume provisioning");
        }
        if (!tenant.isStatusActive()) {
            throw ScimException.forbidden("Tenant " + tenant.code() + " is not available");
        }
    }

    public void requirePermission(String code) {
        UserPrincipal principal = requirePrincipal();
        if (!enforcePermissions) {
            return;
        }
        if (principal.hasPermission(code) || Boolean.TRUE.equals(principal.getTenantAdmin())) {
            return;
        }
        throw ScimException.forbidden("Insufficient privilege, required permission: " + code);
    }

    public String actorName() {
        UserPrincipal principal = SecurityUtils.currentPrincipal().orElse(null);
        if (principal == null) {
            return "scim";
        }
        return principal.getUsername() == null ? "scim:" + principal.getId() : principal.getUsername();
    }

    public int maxResults() {
        return maxResults <= 0 ? ScimConstants.MAX_PAGE_SIZE : maxResults;
    }

    // ============================== 标识解析 ==============================

    /** SCIM 的 id 是字符串，本项目主键是自增 Long；不接受任何非数字形态，避免拼接进 SQL。 */
    public long parseId(String raw, String resourceType) {
        if (raw == null || raw.isBlank()) {
            throw ScimException.notFound(resourceType + " id must not be empty");
        }
        String value = raw.trim();
        if (value.startsWith("bulkId:")) {
            throw ScimException.badRequest("Unresolved bulkId reference: " + value);
        }
        try {
            long id = Long.parseLong(value);
            if (id <= 0) {
                throw new NumberFormatException(value);
            }
            return id;
        } catch (NumberFormatException e) {
            throw ScimException.notFound(resourceType + " " + value + " not found");
        }
    }

    // ============================== 异常翻译 ==============================

    /**
     * 身份层抛出的 {@link BizException} → SCIM 错误。
     * 用户名/邮箱/手机号冲突映射到 409 {@code uniqueness}，状态机拒绝映射到 400 {@code invalidValue}。
     */
    public static ScimException translate(BizException e) {
        ErrorCode code = e.getErrorCode();
        String detail = e.getMessage() == null ? code.getMessage() : e.getMessage();
        return switch (code) {
            case USER_EXISTS, CONFLICT -> ScimException.uniqueness(detail);
            case USER_NOT_FOUND, GROUP_NOT_FOUND, ORG_NOT_FOUND, NOT_FOUND -> ScimException.notFound(detail);
            case UNAUTHENTICATED, TOKEN_INVALID, TOKEN_EXPIRED, API_KEY_INVALID -> ScimException.unauthenticated(detail);
            // 租户级的准入拒绝都是 403：到期与停用一样是「这个租户现在不接单」，
            // 掉进 default 回 400 会让调用方以为是报文写错而反复重试同一份载荷
            case FORBIDDEN, TENANT_FORBIDDEN, TENANT_EXPIRED, POLICY_DENIED -> ScimException.forbidden(detail);
            case RATE_LIMITED -> new ScimException(429, null, detail);
            case PAYLOAD_TOO_LARGE -> ScimException.tooMany(detail);
            case UNSUPPORTED, PROTOCOL_UNSUPPORTED -> ScimException.unsupported(detail);
            case OPERATION_NOT_ALLOWED, VALIDATION_FAILED, BAD_REQUEST, ATTR_SCHEMA_INVALID,
                 PASSWORD_POLICY_VIOLATION, PASSWORD_HISTORY_CONFLICT -> ScimException.invalidValue(detail);
            default -> {
                if (code.getCode() >= 9000) {
                    log.error("SCIM 请求触发系统级错误 [{}]: {}", code.getCode(), detail);
                    yield ScimException.internal("Internal error while processing the SCIM request", e);
                }
                yield ScimException.badRequest(detail);
            }
        };
    }

    public static ScimException translate(Exception e) {
        if (e instanceof ScimException se) {
            return se;
        }
        if (e instanceof BizException be) {
            return translate(be);
        }
        if (e instanceof IllegalArgumentException iae) {
            return ScimException.invalidValue(String.valueOf(iae.getMessage()));
        }
        if (e instanceof org.springframework.dao.DuplicateKeyException) {
            return ScimException.uniqueness("The value supplied violates a uniqueness constraint");
        }
        log.error("SCIM 请求处理失败: {}", e.getMessage(), e);
        return ScimException.internal("Internal error while processing the SCIM request", e);
    }

    // ============================== 报文取值 ==============================

    @SuppressWarnings("unchecked")
    public static Map<String, Object> asMap(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> result = new LinkedHashMap<>();
            ((Map<Object, Object>) map).forEach((k, v) -> {
                if (k != null) {
                    result.put(String.valueOf(k), v);
                }
            });
            return result;
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    public static List<Object> asList(Object value) {
        if (value instanceof List<?> list) {
            return (List<Object>) list;
        }
        return null;
    }

    public static String asString(Object value) {
        if (value == null) {
            return null;
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? null : text;
    }

    public static Boolean asBoolean(Object value) {
        if (value instanceof Boolean b) {
            return b;
        }
        String text = asString(value);
        if (text == null) {
            return null;
        }
        if ("true".equalsIgnoreCase(text)) {
            return Boolean.TRUE;
        }
        if ("false".equalsIgnoreCase(text)) {
            return Boolean.FALSE;
        }
        return null;
    }

    public static Long asLong(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        String text = asString(value);
        if (text == null) {
            return null;
        }
        try {
            return Long.parseLong(text);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public static LocalDate asDate(Object value) {
        String text = asString(value);
        if (text == null) {
            return null;
        }
        try {
            return LocalDate.parse(text.length() > 10 ? text.substring(0, 10) : text);
        } catch (DateTimeParseException e) {
            throw ScimException.invalidValue("Expected an ISO-8601 date, got: " + text);
        }
    }

    /** SCIM 的日期时间是 RFC 3339；统一转成本地时区的 {@link LocalDateTime} 落库。 */
    public static LocalDateTime asDateTime(Object value) {
        String text = asString(value);
        if (text == null) {
            return null;
        }
        try {
            return OffsetDateTime.parse(text).atZoneSameInstant(ZoneId.systemDefault()).toLocalDateTime();
        } catch (DateTimeParseException ignored) {
            // 继续尝试不带时区的写法
        }
        try {
            return LocalDateTime.parse(text);
        } catch (DateTimeParseException e) {
            throw ScimException.invalidValue("Expected an ISO-8601 date-time, got: " + text);
        }
    }

    public static String formatDateTime(LocalDateTime value) {
        if (value == null) {
            return null;
        }
        return value.atZone(ZoneId.systemDefault())
                .withZoneSameInstant(ZoneId.of("UTC"))
                .format(SCIM_INSTANT);
    }

    public static boolean isEmpty(Collection<?> collection) {
        return collection == null || collection.isEmpty();
    }

    /** 截断到列宽，避免 SCIM 客户端提交的超长值直接导致 insert 失败。 */
    public static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}

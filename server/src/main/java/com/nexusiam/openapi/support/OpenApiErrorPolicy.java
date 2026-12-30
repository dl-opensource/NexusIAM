package com.nexusiam.openapi.support;

import com.nexusiam.common.api.ErrorCode;

import java.util.Arrays;
import java.util.List;

/**
 * 开放 API 的错误码到 HTTP 状态映射策略，以及面向接入方的处置指引。
 *
 * <p>状态映射只维护这一份：{@code OpenApiAuthFilter} 用其决定真实响应状态，
 * {@code OpenApiDocBuilder} 用同一份结果生成文档中的错误表。分成两处维护会在变更后
 * 使文档给出错误的重试状态码，且该类偏差不易发现：接口可用，仅重试策略错误，
 * 表现为在 401 上排查授权问题或对 403 反复换取令牌。</p>
 *
 * <p>此处只用数字而不引用 {@code HttpServletResponse} 的常量：support 层不依赖 Servlet API，
 * 三个常量本身固定（RFC 9110）。</p>
 */
public final class OpenApiErrorPolicy {

    /** 认证失败：令牌缺失、无效、过期，或令牌不对应任何客户端。 */
    public static final int STATUS_UNAUTHORIZED = 401;

    /** 授权失败：缺少权限码、租户不一致、协议不支持、租户不可用（停用或到期）。 */
    public static final int STATUS_FORBIDDEN = 403;

    /** 租户接口速率配额已满。与 403 分开：403 需补充授权，429 需等待退避。 */
    public static final int STATUS_TOO_MANY_REQUESTS = 429;

    /** 其余一律按请求错误处理。 */
    public static final int STATUS_BAD_REQUEST = 400;

    private OpenApiErrorPolicy() {
    }

    public static int statusOf(ErrorCode code) {
        return switch (code) {
            case UNAUTHENTICATED, TOKEN_INVALID, TOKEN_EXPIRED, CLIENT_NOT_FOUND -> STATUS_UNAUTHORIZED;
            case FORBIDDEN, TENANT_FORBIDDEN, TENANT_EXPIRED, PROTOCOL_UNSUPPORTED, TENANT_NOT_FOUND ->
                    STATUS_FORBIDDEN;
            case QUOTA_EXCEEDED -> STATUS_TOO_MANY_REQUESTS;
            default -> STATUS_BAD_REQUEST;
        };
    }

    /**
     * 面向调用方的处置指引。
     *
     * @param status  HTTP 状态码
     * @param codes   响应体 {@code code} 字段中会出现的数字，即 {@link ErrorCode#getCode()}
     * @param meaning 返回该状态的情形
     * @param action  调用方的处置动作
     */
    public record Guide(int status, List<Integer> codes, String meaning, String action) {
    }

    /**
     * 文档页展示的错误表，顺序即排查顺序：先换令牌，再补授权，最后检查参数。
     *
     * <p>状态列由 {@link #statusOf} 计算而非另行维护，策略变更时表格随之更新。
     * 同一行必须落在同一个状态上，否则处置列会自相矛盾，因此此处 fail-fast：
     * 分组错误在开发期即抛出异常，不产出错误的表格。</p>
     */
    public static List<Guide> guides() {
        return List.of(
                guide("令牌缺失、无效或已过期；也可能传入的是 id_token。id_token 与访问令牌同源同 aud，"
                                + "唯一稳定区别是不含 scope 声明，以其调用接口一律返回 401",
                        "以 client_credentials 重新获取 access_token。401 与 403 的处置不同，"
                                + "且无需在每次请求前重新获取令牌",
                        ErrorCode.UNAUTHENTICATED, ErrorCode.TOKEN_INVALID,
                        ErrorCode.TOKEN_EXPIRED, ErrorCode.CLIENT_NOT_FOUND),
                guide("应用没有被授予该接口的权限码；或请求头声明的租户与令牌反查出的租户不一致；"
                                + "或协议不签发客户端凭据（SAML2 / CAS / JWT / PROXY / FORWARD_AUTH）；"
                                + "或应用所属租户已停用，或已过了有效期",
                        "在「开放 API 授权」为该应用授予所需权限码，并以 GET /open/v1/me/grants 核对实际授权。"
                                + "错误码 3007 表示租户到期，为租户续期即可恢复，无需解除封禁。"
                                + "两者在控制台属不同入口，仅凭 403 无法区分",
                        ErrorCode.FORBIDDEN, ErrorCode.TENANT_FORBIDDEN, ErrorCode.TENANT_EXPIRED,
                        ErrorCode.PROTOCOL_UNSUPPORTED, ErrorCode.TENANT_NOT_FOUND),
                guide("请求参数校验失败或未归类的协议错误，在进入业务逻辑前即返回",
                        "按响应体 message 修正参数后重试；重复发送相同请求不会成功",
                        ErrorCode.BAD_REQUEST),
                guide("应用所属租户的接口速率配额（每分钟请求数）已耗尽。配额按租户计量，"
                                + "同一租户下所有应用共用同一额度",
                        "按响应头 Retry-After 退避后重试，不要立即重发。持续耗尽表示调用频率超出配额，"
                                + "须降低轮询频率或调整租户配额；更换令牌与补充授权均无法恢复",
                        ErrorCode.QUOTA_EXCEEDED));
    }

    private static Guide guide(String meaning, String action, ErrorCode... codes) {
        int status = statusOf(codes[0]);
        for (ErrorCode code : codes) {
            if (statusOf(code) != status) {
                throw new IllegalStateException("开放 API 错误分组与状态码策略冲突: " + code);
            }
        }
        return new Guide(status, Arrays.stream(codes).map(ErrorCode::getCode).toList(), meaning, action);
    }
}

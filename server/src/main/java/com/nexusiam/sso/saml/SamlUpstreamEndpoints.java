package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;

/**
 * 上游 SAML 联邦（本平台作为 SP）的端点推导。
 *
 * <p>与 {@link SamlIdpEndpoints} 同样的纪律：entityID 是「字符串精确匹配」的标识，
 * 元数据里写的、AuthnRequest 里发的、断言 Audience 里比对的必须是同一个值，
 * 因此只此一处推导，适配器与管理接口不得各算各的。</p>
 *
 * <p>这里刻意<b>不</b>依赖部署根地址配置：SP entityID 直接从断言消费地址（ACS）推导，
 * 而 ACS 来自 {@link #acs(String, String, String)} —— 那本来就是登记到上游的唯一地址。
 * 两条独立推导会因 issuer 与 base-url 配置不同而分叉，表现为上游登录成功但断言
 * 因 Recipient 不匹配被拒。</p>
 */
public final class SamlUpstreamEndpoints {

    /** 联邦端点的基路径，与 {@code FederationLoginController} 的 {@code @RequestMapping} 逐字一致。 */
    public static final String BASE_PATH = "/sso/upstream";

    /** 回调（ACS）路径后缀，与 {@code /sso/upstream/{tenantCode}/{code}/callback} 对齐。 */
    public static final String ACS_SUFFIX = "/callback";

    /** SP 角色段，拼在回调地址的父路径上。 */
    public static final String SP_SEGMENT = "/saml";

    /** SP 元数据路径段。 */
    public static final String METADATA_SUFFIX = "/metadata";

    private SamlUpstreamEndpoints() {
    }

    /**
     * 拼 SAML 的 ACS 绝对地址，形如 {@code https://host/sso/upstream/acme/corp-saml/callback}。
     *
     * <p><b>为什么只有 SAML 这条回调把租户写进路径</b>（OIDC/OAuth2/CAS 的 {@code redirect_uri}
     * 仍是 {@code /sso/upstream/{code}/callback}）：{@code nxi_upstream_idp.code} 的唯一键是
     * {@code (tenant_id, code, deleted)}，也就是<b>只在租户内唯一</b>。SAML 断言里的
     * {@code Destination}/{@code Recipient}/{@code Audience} 是<b>被签名覆盖</b>的字符串，
     * 一旦 ACS 只由 {@code code} 推导，两个租户接同一个企业 IdP（同一张签名证书）时
     * 这三项就完全相同，断言里没有任何字段能表明它该落到哪个租户——
     * 归属只由 {@code RelayState} 决定，一份合法但未被消费的断言可以被投递到攻击者选定的一侧。
     * 把租户放进路径之后，投递到另一个租户时 {@code Destination} 比对立即失败，
     * 而且 {@code Audience}（由 ACS 推导）同样带上租户。这是签名覆盖的约束，不是应用层的检查。</p>
     *
     * @param baseUrl    部署根地址，末尾斜杠可有可无
     * @param tenantCode 租户编码，必须是解析出来的<b>规范值</b>而不是请求里的原文
     * @param code       {@code nxi_upstream_idp.code}
     */
    public static String acs(String baseUrl, String tenantCode, String code) {
        return trimTrailingSlash(requireText(baseUrl, "缺少部署根地址，无法推导断言消费地址"))
                + BASE_PATH
                + "/" + requireSegment(tenantCode, "租户编码")
                + "/" + requireSegment(code, "上游身份源编码")
                + ACS_SUFFIX;
    }

    /** 路径段必须非空且不含分隔符，否则拼出来的 ACS 与控制器注册的路由对不上，表现是提交断言时 404。 */
    private static String requireSegment(String value, String what) {
        String trimmed = requireText(value, "缺少" + what + "，无法推导断言消费地址").trim();
        if (trimmed.contains("/") || trimmed.contains("?") || trimmed.contains("#")
                || trimmed.chars().anyMatch(Character::isWhitespace)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    what + "含有不能用于 URL 路径的字符: " + trimmed);
        }
        return trimmed;
    }

    private static String requireText(String value, String message) {
        if (value == null || value.isBlank()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, message);
        }
        return value;
    }

    /**
     * 由 ACS 推导 SP entityID，形如 {@code https://host/sso/upstream/acme/corp-sso/saml}。
     *
     * <p>放在 ACS 的同一父路径下而不是另起一段，是为了让管理员在上游后台中直接识别
     * 这个 entityID 属于哪一条身份源：编码 {@code code} 在同一条链路上只出现一次。</p>
     */
    public static String spEntityId(String acsUrl) {
        String value = trimTrailingSlash(acsUrl);
        if (value == null || value.isEmpty()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "缺少断言消费地址，无法推导 SP entityID");
        }
        if (!value.endsWith(ACS_SUFFIX) || value.length() == ACS_SUFFIX.length()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "断言消费地址必须以 " + ACS_SUFFIX + " 结尾，当前值: " + value);
        }
        return value.substring(0, value.length() - ACS_SUFFIX.length()) + SP_SEGMENT;
    }

    /** 本平台该条上游的 SP 元数据地址，管理员把它填到上游 IdP 里即可自动交换元数据。 */
    public static String metadataUrl(String acsUrl) {
        return spEntityId(acsUrl) + METADATA_SUFFIX;
    }

    /** 反向解析：从 SP entityID 还原 ACS，供元数据端点校验「请求的确实是本平台发布的地址」。 */
    public static String acsFromEntityId(String spEntityId) {
        String value = trimTrailingSlash(spEntityId);
        if (value == null || !value.endsWith(SP_SEGMENT) || value.length() == SP_SEGMENT.length()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "不是本平台发布的 SP entityID（期望以 " + SP_SEGMENT + " 结尾）: " + value);
        }
        return value.substring(0, value.length() - SP_SEGMENT.length()) + ACS_SUFFIX;
    }

    private static String trimTrailingSlash(String value) {
        if (value == null) {
            return null;
        }
        String result = value.trim();
        while (result.length() > 1 && result.endsWith("/")) {
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }
}

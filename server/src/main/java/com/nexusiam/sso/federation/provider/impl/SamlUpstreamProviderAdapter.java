package com.nexusiam.sso.federation.provider.impl;

import com.nexusiam.common.api.BizException;
import com.nexusiam.sso.federation.provider.AbstractProviderAdapter;
import com.nexusiam.sso.federation.provider.AuthorizePlan;
import com.nexusiam.sso.federation.provider.FederationHttpClient;
import com.nexusiam.sso.federation.provider.FederationHttpResponse;
import com.nexusiam.sso.federation.provider.ProviderCallbackContext;
import com.nexusiam.sso.federation.provider.ProviderConfig;
import com.nexusiam.sso.federation.provider.ProviderException;
import com.nexusiam.sso.federation.provider.ProviderUserInfo;
import com.nexusiam.sso.federation.service.FederationStateService;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.sso.federation.vo.ProviderFieldSpec;
import com.nexusiam.sso.federation.vo.UpstreamTestResultVO;
import com.nexusiam.sso.saml.SamlAuthnRequestBuilder;
import com.nexusiam.sso.saml.SamlBindingCodec;
import com.nexusiam.sso.saml.SamlCertificateSupport;
import com.nexusiam.sso.saml.SamlConstants;
import com.nexusiam.sso.saml.SamlIdpMetadataParser;
import com.nexusiam.sso.saml.SamlMetadataSupport;
import com.nexusiam.sso.saml.SamlResponseParser;
import com.nexusiam.sso.saml.SamlSigningKeyResolver;
import com.nexusiam.sso.saml.SamlUpstreamEndpoints;
import com.nexusiam.sso.saml.SamlXmlSupport;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.w3c.dom.Element;

import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 上游 SAML 2.0 联邦登录（NexusIAM 作为 <b>服务提供方 SP</b>，消费外部 IdP 的断言）。
 *
 * <p>与 {@link CasProviderAdapter} 同属「协议自带身份、没有客户端凭据」一类，
 * 但信任锚完全不同：CAS 靠 service 白名单，SAML 靠<b>管理员显式配置的签名证书</b>。
 * 因此本适配器里 {@code authenticate} 的检查顺序是安全边界本身，而不是流程细节：</p>
 * <ol>
 *   <li>解码 → 结构解析（XSW 防护在 {@link SamlResponseParser} 里完成）；</li>
 *   <li>Status=Success → 新鲜度 → Destination；</li>
 *   <li><b>验签</b>：断言优先，回落 Response 签名，两处都验不通直接拒绝——
 *       验签必须在读取主体标识之前，否则已读到的主体标识会污染后续判断；</li>
 *   <li>Issuer 对齐 → Conditions 时效 → Audience 含本 SP entityID → bearer 确认数据
 *       （Recipient 逐字等于 ACS、InResponseTo 等于本次发起的 AuthnRequest ID）；</li>
 *   <li>断言 ID 一次性消费（Redis，跨节点生效）。</li>
 * </ol>
 *
 * <p><b>能力边界（刻意不做的部分）</b>：只支持 SP-Initiated（缺 {@code InResponseTo} 一律拒）；
 * 只接受 HTTP-POST 绑定的<b>未加密</b>断言；不实现 Artifact 绑定（没有 ArtifactResolutionService）；
 * 发出的 AuthnRequest <b>默认不签名</b>，由 {@code signAuthnRequest} 显式开启，
 * 密钥由 {@code signingKeyId} 指定（留空取租户当前 ACTIVE 的 SIGNING 密钥）。
 * {@link com.nexusiam.sso.saml.SamlSpMetadataBuilder} 生成的 SP 元数据里
 * {@code AuthnRequestsSigned} 与这个开关读同一份配置，不得声明已签名而实际不签名。</p>
 *
 * <p>SP entityID 与断言消费地址（ACS）一律由 {@link SamlUpstreamEndpoints} 从调用方传入的
 * {@code redirectUri} 推导，适配器不得自行拼接：那正是 {@code UpstreamIdpService.callbackUri(code)}
 * 登记到上游的唯一地址。两条推导分叉会导致上游登录成功但断言因 Recipient 不匹配被拒。</p>
 */
@Slf4j
@Component
public class SamlUpstreamProviderAdapter extends AbstractProviderAdapter {

    /** 随 state 保管的 AuthnRequest ID 键名，回调时用作 {@code InResponseTo} 的比对基准。 */
    public static final String EXTRA_AUTHN_REQUEST_ID = "authnRequestId";

    /** 断言重放表的最短保留时长，避免上游给出极短有效期时窗口失效。 */
    private static final Duration MIN_REPLAY_RETENTION = Duration.ofSeconds(60);

    /** PEM 起始标记，用于把一次粘贴的多张证书切开。 */
    private static final String PEM_BEGIN = "-----BEGIN";
    private static final String PEM_END = "-----END";

    private final FederationStateService stateService;
    private final SamlSigningKeyResolver signingKeyResolver;

    public SamlUpstreamProviderAdapter(FederationHttpClient http, FederationStateService stateService,
                                       SamlSigningKeyResolver signingKeyResolver) {
        super(http);
        this.stateService = stateService;
        this.signingKeyResolver = signingKeyResolver;
    }

    /**
     * 出站签名开关与密钥选择。
     *
     * <p>登录链路与 SP 元数据发布必须读同一份：两处各解析一次会出现「元数据说签了、请求没签」
     * 或反过来，两种错位在上游都只回签名校验失败。</p>
     *
     * @param signingKeyId null 表示交给解析器回落到租户当前 ACTIVE 的 SIGNING 密钥
     */
    public record AuthnRequestSigning(boolean enabled, Long signingKeyId) {
    }

    /** 解析出站签名配置。非数字的 signingKeyId 当场报错，而不是静默当成「未指定」。 */
    public static AuthnRequestSigning authnRequestSigning(ProviderConfig config) {
        boolean enabled = config.bool("signAuthnRequest", false);
        String raw = config.str("signingKeyId");
        if (!SamlXmlSupport.hasText(raw)) {
            return new AuthnRequestSigning(enabled, null);
        }
        try {
            return new AuthnRequestSigning(enabled, Long.valueOf(raw.trim()));
        } catch (NumberFormatException e) {
            throw new ProviderException("SAML 的 signingKeyId 必须是签名密钥的数字 id，当前值: " + raw);
        }
    }

    /**
     * 开启签名后必须解析成功，绝不回落成不签名：上游已按 {@code AuthnRequestsSigned=true}
     * 登记，静默降级会让它拒收，而管理员从本平台这一侧看不出任何异常。
     *
     * <p>租户传 null 交给解析器取当前上下文——与本包其它适配器一样，这里不自己读租户。</p>
     */
    private SamlSigningKeyResolver.SamlSigningMaterial signingMaterial(ProviderConfig config) {
        AuthnRequestSigning signing = authnRequestSigning(config);
        return signing.enabled()
                ? signingKeyResolver.resolveForSigning(null, signing.signingKeyId())
                : null;
    }

    @Override
    public String type() {
        return "SAML";
    }

    /** SAML 没有 scope 概念，返回空串让表单不出现这一项（也不出现在授权请求里）。 */
    @Override
    protected String defaultScope() {
        return "";
    }

    /** 上游 IdP 的域名由管理员配置，不受本模块控制，一律按自定义端点做 SSRF 校验。 */
    @Override
    protected boolean builtInEndpoints() {
        return false;
    }

    // ================================================================ 配置解析

    /**
     * 已归一化的上游信任参数。
     *
     * @param ssoUrl       上游 SingleSignOnService/@Location
     * @param idpEntityId  上游 entityID，可为 null（此时只校验 Issuer 自洽，不比对登记值）
     * @param certificates signing 证书 PEM 列表，至少一张
     */
    record Upstream(String ssoUrl, String idpEntityId, List<String> certificates) {
    }

    /**
     * 把手填项与粘贴的元数据合成一份配置，冲突时当场报错而不是挑一个。
     *
     * <p>「两个来源都填了但值不同」必须报错：静默优先取元数据会让管理员改的 ssoUrl 不生效，
     * 而 SAML 地址错误不在本平台报错，只由上游返回其自身的错误术语。</p>
     */
    private Upstream resolve(ProviderConfig config) {
        String metadata = config.str("idpMetadataXml");
        SamlIdpMetadataParser.ParsedIdpMetadata parsed =
                metadata == null ? null : SamlIdpMetadataParser.parse(metadata);

        String ssoUrl = agree(config.str("ssoUrl"), parsed == null ? null : parsed.ssoUrl(),
                "SingleSignOnService 地址");
        String entityId = agree(config.str("idpEntityId"), parsed == null ? null : parsed.entityId(),
                "IdP entityID");

        Set<String> certificates = new LinkedHashSet<>(splitCertificates(config.str("idpCertificate")));
        if (parsed != null) {
            certificates.addAll(parsed.signingCertificates());
        }
        if (!SamlXmlSupport.hasText(ssoUrl)) {
            throw new ProviderException("SAML 上游缺少 SingleSignOnService 地址：请填 ssoUrl，"
                    + "或粘贴包含该端点的 idpMetadataXml");
        }
        if (certificates.isEmpty()) {
            throw new ProviderException("SAML 上游没有可用的签名证书：请填写 idpCertificate（PEM），"
                    + "或粘贴包含 signing KeyDescriptor 的 idpMetadataXml；"
                    + "没有证书就无法验证断言签名，本平台不会接受未签名的断言");
        }
        return new Upstream(ProviderConfig.trimSlash(ssoUrl), entityId, List.copyOf(certificates));
    }

    /** 两个来源都给值且不相等 → 报错；只有一边给 → 直接用。 */
    private static String agree(String manual, String fromMetadata, String what) {
        if (!SamlXmlSupport.hasText(manual)) {
            return fromMetadata;
        }
        if (!SamlXmlSupport.hasText(fromMetadata)) {
            return manual;
        }
        if (manual.equals(fromMetadata)) {
            return manual;
        }
        throw new ProviderException("SAML 配置冲突：" + what + " 手填为 " + manual
                + "，而粘贴的 idpMetadataXml 里是 " + fromMetadata
                + "。请删除其中一处后保存。平台不自动择一，"
                + "取值错误时上游将以其自身术语拒绝请求，难以定位到配置");
    }

    /**
     * 证书文本按 {@code -----BEGIN} 起始标记切块，支持轮转期一次粘贴多张。
     *
     * <p>必须先切开再逐块 {@code normalizePem}：它把整段 armor 里的 Base64 拼成一份再解析，
     * 两张证书直接丢进去会得到一句「无法解析 X.509 证书」，而管理员看到的明明是两张合法证书。</p>
     */
    private static List<String> splitCertificates(String text) {
        List<String> result = new ArrayList<>();
        if (!SamlXmlSupport.hasText(text)) {
            return result;
        }
        String normalized = text.replace("\r\n", "\n").replace("\r", "\n");
        int start = 0;
        while (true) {
            int begin = normalized.indexOf(PEM_BEGIN, start);
            if (begin < 0) {
                break;
            }
            int end = normalized.indexOf(PEM_END, begin);
            if (end < 0) {
                end = normalized.length();
            }
            result.add(SamlCertificateSupport.normalizePem(normalized.substring(begin, end)));
            start = end;
        }
        if (result.isEmpty()) {
            // 不带 armor 的纯 Base64：从证书管理台复制得到的常是这种形态
            result.add(SamlCertificateSupport.normalizePem(normalized));
        }
        return result;
    }

    /** 证书 → 公钥。任何一张解析失败都直接报错，不静默丢掉它继续用剩下的。 */
    private List<PublicKey> signingKeys(Upstream upstream) {
        List<PublicKey> keys = new ArrayList<>(upstream.certificates().size());
        for (int i = 0; i < upstream.certificates().size(); i++) {
            String pem = upstream.certificates().get(i);
            try {
                keys.add(SamlCertificateSupport.publicKey(pem));
            } catch (RuntimeException e) {
                throw new ProviderException("SAML 上游第 " + (i + 1) + " 张签名证书无法解析: "
                        + e.getMessage(), e);
            }
        }
        return keys;
    }

    // ================================================================ 出站

    /**
     * 构造并投递 AuthnRequest。
     *
     * <p>{@code nonce} 在 SAML 里不适用：请求关联靠的是 AuthnRequest ID + 断言的
     * {@code SubjectConfirmationData/@InResponseTo}，比 OIDC 的 nonce 更强，
     * 因为它同时把断言绑定到<b>这一次</b>请求和<b>这一个</b> ACS 上。</p>
     */
    @Override
    public AuthorizePlan planAuthorize(ProviderConfig config, String redirectUri, String state, String nonce) {
        Upstream upstream = resolve(config);
        String spEntityId = SamlUpstreamEndpoints.spEntityId(redirectUri);
        String nameIdFormat = config.str("nameIdFormat");
        if (nameIdFormat != null && !SamlConstants.NAMEID_FORMAT_SET.contains(nameIdFormat)) {
            throw new ProviderException("SAML 不支持的 nameIdFormat: " + nameIdFormat
                    + "；可选值为 " + SamlConstants.NAMEID_FORMATS);
        }
        SamlAuthnRequestBuilder.Spec spec = new SamlAuthnRequestBuilder.Spec(
                spEntityId,
                upstream.ssoUrl(),
                redirectUri,
                // 期望上游回断言用 HTTP-POST：本平台只实现了这一条收断言通道
                SamlConstants.BINDING_HTTP_POST,
                nameIdFormat,
                true,
                config.bool("forceAuthn", false),
                false,
                config.str("providerName"));
        // 先定绑定再决定签名落在哪：POST 嵌在 XML 内，Redirect 落在查询串原文上。
        // 两者混用会永远验不过，所以 Unsigned/Embedded 的选择必须由绑定决定，而不是反过来。
        String binding = requestBinding(config);
        boolean post = SamlMetadataSupport.BINDING_POST.equals(binding);
        SamlSigningKeyResolver.SamlSigningMaterial signing = signingMaterial(config);
        SamlAuthnRequestBuilder.Built built = post && signing != null
                ? SamlAuthnRequestBuilder.buildSigned(spec, signing.privateKey(),
                        signing.certificatePem(), signing.xmlSignatureMethod())
                : SamlAuthnRequestBuilder.build(spec);

        Map<String, String> extra = new LinkedHashMap<>();
        extra.put(EXTRA_AUTHN_REQUEST_ID, built.id());

        AuthorizePlan plan;
        if (post) {
            plan = AuthorizePlan.post(upstream.ssoUrl(),
                    SamlAuthnRequestBuilder.postBindingForm(upstream.ssoUrl(), built, state));
        } else {
            plan = AuthorizePlan.of(SamlAuthnRequestBuilder.redirectUrl(upstream.ssoUrl(), built, state,
                    signing == null ? null : signing.privateKey(),
                    signing == null ? null : signing.xmlSignatureMethod()));
        }
        plan.setExtraState(extra);
        return plan;
    }

    /** 出站绑定只认 REDIRECT / POST 两个值，其它一律拒绝而不是回落到默认值。 */
    private String requestBinding(ProviderConfig config) {
        String raw = config.str("authnRequestBinding", SamlMetadataSupport.BINDING_REDIRECT);
        String upper = raw.trim().toUpperCase(Locale.ROOT);
        if (SamlMetadataSupport.BINDING_REDIRECT.equals(upper) || SamlMetadataSupport.BINDING_POST.equals(upper)) {
            return upper;
        }
        throw new ProviderException("SAML 的 authnRequestBinding 只能是 REDIRECT 或 POST，当前值: " + raw);
    }

    // ================================================================ 入站

    @Override
    public ProviderUserInfo authenticate(ProviderConfig config, ProviderCallbackContext context) {
        String encoded = context.getSamlResponse();
        if (!SamlXmlSupport.hasText(encoded)) {
            throw new ProviderException("SAML 回调里没有 SAMLResponse 字段");
        }
        String acsUrl = context.getRedirectUri();
        if (!SamlXmlSupport.hasText(acsUrl)) {
            throw new ProviderException("SAML 回调缺少本次断言消费地址，无法校验 Recipient");
        }
        String expectedRequestId = context.getExtraState() == null
                ? null : context.getExtraState().get(EXTRA_AUTHN_REQUEST_ID);
        if (!SamlXmlSupport.hasText(expectedRequestId)) {
            // state 里没有请求 ID，说明这一跳不是本平台发起的；此时任何 InResponseTo 比对都无从谈起
            throw new ProviderException("SAML 回调的 state 中没有 authnRequestId，"
                    + "无法确认这是对本平台发起的认证请求，已拒绝（请回到登录页重新发起）");
        }

        SamlResponseParser.Response response =
                SamlResponseParser.parseResponse(SamlBindingCodec.decodePost(encoded));
        SamlResponseParser.rejectEncryptedAssertion(response);
        SamlResponseParser.requireSuccess(response.status());

        Instant now = Instant.now();
        SamlResponseParser.requireResponseFresh(response, now);
        SamlResponseParser.requireDestination(response, acsUrl);
        requireRequestLinkage(response, expectedRequestId);

        if (response.assertions().isEmpty()) {
            throw new ProviderException("上游返回了 Success 但响应里没有断言，无法确定身份："
                    + "多数情况是上游的受众/属性策略没有把本平台加进去");
        }
        Element assertionElement = response.assertions().get(0);

        Upstream upstream = resolve(config);
        List<PublicKey> keys = signingKeys(upstream);
        // 验签先于读取主体标识：一旦先读了 NameID，后续判断就已经被未验证的输入污染
        PublicKey verified = SamlResponseParser.verifyAnySignature(assertionElement, keys);
        String signedPart = "Assertion";
        if (verified == null) {
            verified = SamlResponseParser.verifyAnySignature(response.element(), keys);
            signedPart = "Response";
        }
        if (verified == null) {
            throw new ProviderException("SAML 断言签名校验失败：Assertion 与 Response 两处都没有"
                    + "能被已配置证书验通的签名。三种可能——上游换了证书、上游根本未签名、"
                    + "或报文在传输中被改动");
        }

        SamlResponseParser.Assertion assertion = SamlResponseParser.parseAssertion(assertionElement);
        SamlResponseParser.requireIssuer(response, assertion, upstream.idpEntityId());
        SamlResponseParser.requireConditionsValid(assertion, now);
        SamlResponseParser.requireAudience(assertion, SamlUpstreamEndpoints.spEntityId(acsUrl));
        SamlResponseParser.Confirmation confirmation =
                SamlResponseParser.requireBearerConfirmation(assertion, acsUrl, expectedRequestId, now);

        Duration retention = replayRetention(now, assertion, confirmation);
        if (!stateService.consumeAssertion(assertion.id(), retention)) {
            throw new ProviderException("这个 SAML 断言已经被使用过（疑似重放）。"
                    + "请回到登录页重新发起登录，不要刷新或重复提交上游回调页面");
        }

        Map<String, Object> claims = assertion.toClaimMap();
        ProviderUserInfo info = mapGenericUser(claims);
        String nameId = assertion.nameId() == null ? null : assertion.nameId().value();
        if (!SamlXmlSupport.hasText(nameId)) {
            throw new ProviderException("SAML 断言的 NameID 为空，无法确定上游主体标识");
        }
        // NameID 是断言里唯一由协议保证「代表主体」的值，必须钉成关联主键，
        // 不得被 email/phone 之类的属性覆盖
        info.setExternalId(nameId);
        info.setUnionId(null);
        if (!SamlXmlSupport.hasText(info.getUsername())) {
            info.setUsername(nameId);
        }
        if (!SamlXmlSupport.hasText(info.getDisplayName())) {
            info.setDisplayName(nameId);
        }
        if (!SamlXmlSupport.hasText(info.getEmail())
                && SamlConstants.NAMEID_EMAIL.equals(assertion.nameId().format()) && nameId.contains("@")) {
            // 部分目录型 IdP 只把邮箱放在 NameID 里。
            // 这里补上 email 但不置 emailVerified=true：SAML 协议没有「邮箱已验证」语义，
            // 只有上游显式给出对应属性时才认（见 mapGenericUser）
            info.setEmail(nameId);
            info.setEmailVerified(false);
        }
        log.debug("[federation] SAML 断言验签通过(part={}, idpEntityId={}, nameIdFormat={})",
                signedPart, upstream.idpEntityId(), assertion.nameId().format());
        return info;
    }

    /** Response/@InResponseTo 存在时必须等于本次发起的请求 ID。 */
    private void requireRequestLinkage(SamlResponseParser.Response response, String expectedRequestId) {
        if (SamlXmlSupport.hasText(response.inResponseTo())
                && !response.inResponseTo().equals(expectedRequestId)) {
            throw new ProviderException("Response/@InResponseTo 与本次登录发起的 AuthnRequest 不匹配，已拒绝");
        }
    }

    /**
     * 重放表保留时长：取断言与确认数据里更早的那个到期点，再加上验签侧本来就允许的时钟偏移。
     *
     * <p>必须<b>不短于</b>接受窗口：仍能通过时效校验的断言若在重放表里已过期，防重放即失效。
     * 也不无限期保留，过期断言本来就会被时效校验拒绝。</p>
     */
    private Duration replayRetention(Instant now, SamlResponseParser.Assertion assertion,
                                    SamlResponseParser.Confirmation confirmation) {
        Instant deadline = assertion.notOnOrAfter().plusSeconds(SamlConstants.CLOCK_SKEW_SECONDS);
        if (confirmation.notOnOrAfter() != null) {
            Instant earlier = confirmation.notOnOrAfter().plusSeconds(SamlConstants.CLOCK_SKEW_SECONDS);
            if (earlier.isBefore(deadline)) {
                deadline = earlier;
            }
        }
        Duration retention = Duration.between(now, deadline);
        return retention.compareTo(MIN_REPLAY_RETENTION) < 0 ? MIN_REPLAY_RETENTION : retention;
    }

    // ================================================================ 自检

    /**
     * 真实连一次上游，并明确说明「验了什么、没验什么」。
     *
     * <p>SAML 的 SP 侧没有 client_id/secret 这类可校验凭据，信任锚是证书。因此这里给出的结论限于
     * 「SSO 地址可达 + 证书可解析 + （配了 metadataUrl 时）元数据与已配置值一致」；
     * 「签名是否真的能验通」必须等一次真实登录，本方法不做判断。</p>
     */
    @Override
    public UpstreamTestResultVO verify(ProviderConfig config) {
        long startedAt = System.currentTimeMillis();
        List<UpstreamTestResultVO.Step> steps = new ArrayList<>();
        String endpoint = null;
        try {
            Upstream upstream = resolve(config);
            endpoint = upstream.ssoUrl();
            List<PublicKey> keys = signingKeys(upstream);
            steps.add(step("配置自洽性", true, System.currentTimeMillis() - startedAt, endpoint, null,
                    "SSO 地址 " + upstream.ssoUrl() + "，签名证书 " + keys.size() + " 张均可解析"
                            + (upstream.idpEntityId() == null ? "；未登记 idpEntityId，"
                            + "断言的 Issuer 只做自洽校验" : "；已登记 idpEntityId")));

            String metadataUrl = config.str("metadataUrl");
            if (SamlXmlSupport.hasText(metadataUrl)) {
                FederationHttpResponse response = http.get(ProviderConfig.trimSlash(metadataUrl),
                        xmlAcceptHeaders(), false);
                boolean ok = response.is2xx();
                String detail;
                if (!ok) {
                    detail = "HTTP " + response.status() + " " + response.snippet();
                } else {
                    detail = compareMetadata(response.body(), upstream);
                }
                steps.add(step("上游元数据比对", ok, response.latencyMs(), response.endpoint(),
                        response.status(), detail));
                if (!ok) {
                    return failed(startedAt, response.endpoint(),
                            "拉取 metadataUrl 或比对元数据失败，详见步骤信息", response.status(), detail, steps);
                }
            }

            FederationHttpResponse probe = http.getOnce(endpoint, xmlAcceptHeaders(), false);
            boolean reachable = probe.is2xx() || probe.status() / 100 == 3;
            steps.add(step("SSO 端点可达性", reachable, probe.latencyMs(), probe.endpoint(),
                    probe.status(), "HTTP " + probe.status()
                            + (reachable ? "（端点存在）" : "（端点存在但未按预期响应）")));

            Map<String, Object> detail = new LinkedHashMap<>();
            detail.put("ssoUrl", upstream.ssoUrl());
            detail.put("idpEntityId", upstream.idpEntityId());
            detail.put("signingCertificateCount", keys.size());
            detail.put("authnRequestBinding", requestBinding(config));
            detail.put("metadataChecked", SamlXmlSupport.hasText(config.str("metadataUrl")));
            if (!reachable) {
                return failed(startedAt, probe.endpoint(),
                        "SSO 端点返回 HTTP " + probe.status() + "。GET 不带参数时多数 IdP 返回登录页或 400；"
                                + "返回 404/410 通常为路径错误，请核对上游元数据中 "
                                + "SingleSignOnService 的 Location",
                        probe.status(), probe.snippet(), steps);
            }
            return ok(startedAt, probe.endpoint(),
                    "已确认：SSO 地址可达、签名证书可解析"
                            + (Boolean.TRUE.equals(detail.get("metadataChecked")) ? "、元数据与已配置值一致" : "")
                            + "。SAML 服务提供方侧无可校验的客户端凭据，"
                            + "断言签名能否验通须由一次真实登录确认，本自检不覆盖该项",
                    detail, steps);
        } catch (BizException e) {
            /*
             * 元数据解析与证书归一化走的是 {@link BizException}（与其他配置校验同一个出口），
             * 不捕获它就会落入上层 {@code UpstreamIdpService.test} 的兜底分支，管理员只看到
             * 「自检未能完成」，而真正的原因（「元数据里没有 signing 证书」）被丢弃。
             */
            log.warn("[federation] SAML 上游自检失败: {}", e.getMessage());
            steps.add(step("配置解析", false, System.currentTimeMillis() - startedAt, endpoint, null, e.getMessage()));
            return failed(startedAt, endpoint, e.getMessage(), null, null, steps);
        } catch (ProviderException e) {
            log.warn("[federation] SAML 上游自检失败: {}", e.getMessage());
            steps.add(step("自检中断", false, System.currentTimeMillis() - startedAt,
                    e.getEndpoint() == null ? endpoint : e.getEndpoint(), e.getUpstreamStatus(), e.getMessage()));
            return failed(startedAt, e, steps);
        }
    }

    /** 元数据与已配置值的一致性比对；不一致时抛错由 {@link #verify} 转成结构化失败。 */
    private String compareMetadata(String body, Upstream upstream) {
        if (!SamlXmlSupport.hasText(body)) {
            throw new ProviderException("metadataUrl 返回内容为空");
        }
        SamlIdpMetadataParser.ParsedIdpMetadata parsed = SamlIdpMetadataParser.parse(body);
        List<String> problems = new ArrayList<>();
        if (!upstream.ssoUrl().equals(ProviderConfig.trimSlash(parsed.ssoUrl()))) {
            problems.add("SSO 地址不同（已配置 " + upstream.ssoUrl() + " / 元数据 " + parsed.ssoUrl() + "）");
        }
        if (SamlXmlSupport.hasText(upstream.idpEntityId())
                && !upstream.idpEntityId().equals(parsed.entityId())) {
            problems.add("entityID 不同（已配置 " + upstream.idpEntityId() + " / 元数据 " + parsed.entityId() + "）");
        }
        Set<String> configured = new LinkedHashSet<>(upstream.certificates());
        boolean sharesCert = parsed.signingCertificates().stream().anyMatch(configured::contains);
        if (!sharesCert) {
            problems.add("元数据里的 signing 证书一张都不在已配置的证书集合里"
                    + "（已配置 " + configured.size() + " 张 / 元数据 " + parsed.signingCertificates().size()
                    + " 张），上游很可能已经轮转密钥");
        }
        if (!problems.isEmpty()) {
            throw new ProviderException("上游元数据与已配置值不一致: " + String.join("；", problems)
                    + "。请重新粘贴 idpMetadataXml 后保存");
        }
        return "元数据与已配置值一致（entityID + SSO 地址 + " + parsed.signingCertificates().size() + " 张证书）";
    }

    private Map<String, String> xmlAcceptHeaders() {
        Map<String, String> headers = FederationHttpClient.userAgentHeader(null);
        headers.put("Accept", "application/xml;q=1.0, text/xml;q=0.9, */*;q=0.1");
        return headers;
    }

    // ================================================================ 契约

    @Override
    public ProviderCatalogVO catalog() {
        List<ProviderFieldSpec> fields = new ArrayList<>();
        fields.add(text("ssoUrl", "上游 SSO 地址", false,
                "https://idp.example.com/saml2/idp/SSOService.php",
                "IdP 的 SingleSignOnService/@Location；填了 idpMetadataXml 时可留空。"
                        + "两者都填且不一致时，保存后自检会直接报冲突"));
        fields.add(text("idpEntityId", "上游 entityID", false, "https://idp.example.com",
                "IdP 的 md:EntityDescriptor/@entityID。填写后严格比对断言的 Issuer；"
                        + "留空则仅校验 Response 与 Assertion 两处 Issuer 自洽，"
                        + "信任由已配置的签名证书保证"));
        fields.add(textarea("idpMetadataXml", "上游元数据（粘贴 XML）", false,
                "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\">...</md:EntityDescriptor>",
                "粘贴上游 IdP 的 EntityDescriptor，自动带出 SSO 地址、entityID 与签名证书。"
                        + "不支持含多个实体的联合元数据（会拒绝，避免「粘 A 的元数据、实际配 B」）"));
        fields.add(text("metadataUrl", "上游元数据地址", false,
                "https://idp.example.com/saml2/metadata",
                "仅用于「自检」：拉取后与已配置的地址/entityID/证书比对，一致才算通过。"
                        + "本平台不在登录时实时抓取元数据，避免把上游可用性变成登录的依赖"));
        fields.add(textarea("idpCertificate", "上游签名证书（PEM）", false,
                "-----BEGIN CERTIFICATE-----\nMIID...\n-----END CERTIFICATE-----",
                "signing 用途的 X.509 证书，可一次粘贴多张（密钥轮转窗口内新旧并存时必须有，"
                        + "否则轮转期间部分用户会突然登不进来）。裸 Base64 也可以。"
                        + "本平台要求断言或响应上至少有一处能被这些证书验通，绝不接受未签名断言"));
        fields.add(select("authnRequestBinding", "请求投递绑定", false,
                List.of(SamlMetadataSupport.BINDING_REDIRECT, SamlMetadataSupport.BINDING_POST),
                SamlMetadataSupport.BINDING_REDIRECT,
                "REDIRECT 用 GET 查询串（报文 DEFLATE 压缩，多数 IdP 默认）；"
                        + "POST 用自动提交表单。这里只决定 AuthnRequest 怎么发出去——"
                        + "上游回送的断言一律走 HTTP-POST，本平台只实现这一条收断言通道"));
        fields.add(ProviderFieldSpec.builder()
                .name("signAuthnRequest").label("为 AuthnRequest 签名").widget("switch").required(false)
                .defaultValue("false")
                .help("上游要求签名请求时开启，部分 IdP 默认强制校验。开启后 SP 元数据的 "
                        + "AuthnRequestsSigned 变为 true，须将元数据重新登记到上游；"
                        + "签名密钥取自「签名密钥」，解析失败时直接报错，不降级为不签名").build());
        fields.add(text("signingKeyId", "请求签名密钥 id", false, "1024",
                "留空用本租户当前 ACTIVE 的 RS256/ES256 SIGNING 密钥；填了则必须是本租户"
                        + "（或平台共享）的 ACTIVE SIGNING 密钥。仅在上面的签名开关开启时生效，"
                        + "且必须与 SP 元数据里 KeyDescriptor 的那张证书是同一把"));
        fields.add(select("nameIdFormat", "NameID 格式", false,
                SamlConstants.NAMEID_FORMATS, SamlConstants.NAMEID_UNSPECIFIED,
                "写入 AuthnRequest 的 NameIDPolicy/@Format，通常使用 unspecified；"
                        + "需要永久标识时选择 persistent。取值不匹配时不报错，上游将返回其默认格式"));
        fields.add(ProviderFieldSpec.builder()
                .name("forceAuthn").label("强制重新认证 ForceAuthn").widget("switch").required(false)
                .defaultValue("false")
                .help("true 表示忽略上游已有的单点登录会话，要求重新输入凭据").build());
        fields.add(text("providerName", "上游登录页展示名称", false, "NexusIAM",
                "写进 AuthnRequest 的 ProviderName，供上游在自己的登录页上显示「来自 XXX 的请求」"));
        // 刻意不调 commonTailFields()：SAML 没有 scope，加了会诱导管理员填一个完全不生效的值
        return catalogBuilder("SAML 2.0（上游 IdP）", "STANDARD",
                "以 SAML 2.0 服务提供方（SP）身份对接上游 IdP：平台发起 AuthnRequest，"
                        + "消费并验签上游回送的断言。支持 HTTP-Redirect / HTTP-POST 出站投递，"
                        + "入站仅收 HTTP-POST 的未加密签名断言")
                .fields(fields)
                // 这个模板是管理员在类型目录里看到的「要登记到上游的回调地址」形状，
                // 不带租户段就会与真实 ACS 不一致，照着它登记会得到一句 404
                .redirectUriTemplate(SamlUpstreamEndpoints.BASE_PATH + "/{tenantCode}/{code}"
                        + SamlUpstreamEndpoints.ACS_SUFFIX)
                .authorizeEndpointSample("{ssoUrl}?SAMLRequest=...&RelayState=...")
                .defaultButtonText("单点登录（SAML）")
                .build();
    }
}

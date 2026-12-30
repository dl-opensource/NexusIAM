package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 解析并校验上游 IdP 送来的 {@code samlp:Response}（NexusIAM 在这里是 <b>SP</b>）。
 *
 * <p>与 {@link SamlRequestParser} 方向相反：那边作为 IdP 收 SP 的请求，这里作为 SP 收 IdP 的断言。
 * <b>输入完全来自外部</b>，每一条检查都必须自己完成，不能假设对端遵循规范。</p>
 *
 * <p>关键防护与理由：</p>
 * <ul>
 *   <li><b>只消费 Response 的直接子 Assertion</b>：{@code getElementsByTagName} 式的深度查找
 *       是签名包裹攻击（XSW）的主要入口——攻击者在无关位置插入一份「另一个主体的合法断言」，
 *       解析器抓到明文那份，签名验的是加密/嵌套那份；</li>
 *   <li><b>签名必须落在被消费的那个元素上</b>：由
 *       {@link SamlXmlSignature#verify(Element, PublicKey)} 保证
 *       （单一 ds:Signature 直接子元素 + Reference URI 精确等于 {@code #<自身 ID>}）；</li>
 *   <li><b>{@code EncryptedAssertion} 明确拒绝</b>：本版本只有断言加密、没有断言解密
 *       （{@link SamlXmlEncryption} 不提供解密），直接提示关闭上游的断言加密，避免静默失败；</li>
 *   <li><b>多断言拒绝</b>：两份断言需要自行挑一份，而挑哪一份可被攻击者影响；</li>
 *   <li><b>Audience 必须含本 SP entityID</b>：否则同一 IdP 签发给其它 SP 的断言能在本平台换取会话，
 *       构成跨应用横向流动，多租户部署下后果更重。</li>
 * </ul>
 *
 * <p>时间一律用 {@link SamlTime} 的 ±{@link SamlConstants#CLOCK_SKEW_SECONDS} 容忍窗口，
 * 与 IdP 侧签发口径相同，避免自己签发的断言验不过。</p>
 */
public final class SamlResponseParser {

    /** Response 的新鲜度窗口。断言自身还有 Conditions/@NotOnOrAfter，这里是外层兜底。 */
    private static final Duration MAX_RESPONSE_AGE = Duration.ofMinutes(10);

    private SamlResponseParser() {
    }

    // ================================================================== 结构模型

    /**
     * @param value        顶层 StatusCode/@Value
     * @param secondLevel  嵌套 StatusCode/@Value，可为 null
     * @param message      StatusMessage 文本，可为 null
     */
    public record Status(String value, String secondLevel, String message) {

        public boolean isSuccess() {
            return SamlConstants.STATUS_SUCCESS.equals(value);
        }

        /** 面向管理员的一行文本：上游给出的失败原因。 */
        public String describe() {
            StringBuilder sb = new StringBuilder();
            if (SamlXmlSupport.hasText(value)) {
                sb.append(shortStatus(value));
            }
            if (SamlXmlSupport.hasText(secondLevel)) {
                sb.append(" / ").append(shortStatus(secondLevel));
            }
            if (SamlXmlSupport.hasText(message)) {
                // StatusMessage 是上游自由文本，且位于 Response 层——签名可能只覆盖 Assertion，
                // 这段文本未被验签。它会进错误页，所以只留可打印字符、去掉尖括号并截断
                sb.append(": ").append(reflect(message));
            }
            return sb.isEmpty() ? "上游未给出原因" : sb.toString();
        }

        /**
         * 把一段未被签名覆盖的上游文本压成可以安全回显的形式。
         *
         * <p>错误页按 HTML 展示该文本，原样反射攻击者控制的内容会形成诱导载体
         * （标签、链接、大块重复内容）。状态码 URN 已足够区分「用户被拒」与「配置错了」，
         * 自由文本只作补充说明。</p>
         */
        private static String reflect(String raw) {
            String cleaned = raw.replaceAll("[\\p{Cntrl}]", " ").replaceAll("[<>]", "").trim();
            if (cleaned.isEmpty()) {
                return "上游给出的原因不含可展示内容，已隐去";
            }
            return cleaned.length() <= 160 ? cleaned : cleaned.substring(0, 160) + "...";
        }

        private static String shortStatus(String uri) {
            int index = uri.lastIndexOf(':');
            return index < 0 || index == uri.length() - 1 ? uri : uri.substring(index + 1);
        }
    }

    /**
     * @param id                  Response/@ID
     * @param inResponseTo        Response/@InResponseTo，可为 null
     * @param destination         Response/@Destination，可为 null（部分上游省略）
     * @param issueInstant        Response/@IssueInstant
     * @param issuer              Response/Issuer 文本，可为 null（此时只能靠元数据里的 entityID 对齐）
     * @param status              状态，永不为 null
     * @param assertions          <b>直接子元素</b> saml:Assertion，0 或 >1 都要在上层处理
     * @param encryptedCount      EncryptedAssertion 出现次数（含嵌套位置），>0 一律拒收
     */
    public record Response(String id,
                           String inResponseTo,
                           String destination,
                           Instant issueInstant,
                           String issuer,
                           Status status,
                           Element element,
                           List<Element> assertions,
                           int encryptedCount) {
    }

    /** @param value NameID 文本，即上游主体标识；@param format NameID/@Format，可为 null */
    public record NameId(String value, String format) {
    }

    /**
     * @param method       SubjectConfirmation/@Method
     * @param notOnOrAfter SubjectConfirmationData/@NotOnOrAfter
     * @param recipient    SubjectConfirmationData/@Recipient，必须逐字等于本站 ACS
     * @param inResponseTo SubjectConfirmationData/@InResponseTo，必须等于本站发出的 AuthnRequest ID
     */
    public record Confirmation(String method, Instant notOnOrAfter, String recipient, String inResponseTo) {
    }

    /**
     * @param values 属性值列表，元素取自 {@code AttributeValue} 的文本节点。
     *               复杂类型（嵌套 XML）只取其文本内容，不做类型反序列化。
     */
    public record AttributeEntry(String name, String nameFormat, String friendlyName, List<String> values) {
    }

    /**
     * @param audiences Conditions/AudienceRestriction/Audience 的全部文本，可能为空列表
     */
    public record Assertion(String id,
                            Instant issueInstant,
                            String issuer,
                            NameId nameId,
                            List<Confirmation> confirmations,
                            Instant notBefore,
                            Instant notOnOrAfter,
                            List<String> audiences,
                            String sessionIndex,
                            Instant authnInstant,
                            String authnContextClassRef,
                            List<AttributeEntry> attributes,
                            Element element) {

        /**
         * 把断言属性拍平成 {@code rawClaims}，让 {@code attribute_mapping} 用同一套点路径语法
         * 取 SAML 属性：OIDC 走 claim、SAML 走 attribute，映射配置方式保持一致。
         *
         * <p>NameID 与 SessionIndex 也放进去：部分目录型 IdP 不给 email 属性，
         * 主体标识本身才是稳定值。</p>
         */
        public Map<String, Object> toClaimMap() {
            Map<String, Object> claims = new LinkedHashMap<>();
            for (AttributeEntry entry : attributes) {
                if (!SamlXmlSupport.hasText(entry.name())) {
                    continue;
                }
                Object value = entry.values().size() == 1 ? entry.values().get(0) : entry.values();
                claims.putIfAbsent(entry.name(), value);
                if (SamlXmlSupport.hasText(entry.friendlyName())) {
                    claims.putIfAbsent(entry.friendlyName(), value);
                }
            }
            claims.putIfAbsent("nameID", nameId == null ? null : nameId.value());
            claims.putIfAbsent("nameIdFormat", nameId == null ? null : nameId.format());
            claims.putIfAbsent("sessionIndex", sessionIndex);
            claims.putIfAbsent("authnContextClassRef", authnContextClassRef);
            return claims;
        }
    }

    // ================================================================== Response

    /**
     * 结构解析，<b>不做</b>任何信任判定：验签、时效、受众由调用方按顺序显式调用
     * {@link #verifyAnySignature} 与三个 {@code require...} 方法完成，
     * 避免「解析成功」被误读成「可以登录」。
     */
    public static Response parseResponse(byte[] xml) {
        Document document = SamlXmlSupport.parse(xml);
        Element root = document.getDocumentElement();
        if (root == null || !SamlConstants.NS_SAMLP.equals(root.getNamespaceURI())
                || !"Response".equals(root.getLocalName())) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "期望根元素 samlp:Response，实际 {" + (root == null ? "" : root.getNamespaceURI()) + "}"
                            + (root == null ? "无" : root.getLocalName()));
        }
        String id = SamlXmlSupport.attribute(root, "ID");
        if (!SamlXmlSupport.hasText(id)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "Response 缺少 ID 属性");
        }
        String version = SamlXmlSupport.attribute(root, "Version");
        if (version != null && !"2.0".equals(version)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "仅支持 SAML 2.0，收到 Version=" + version);
        }
        // XSW：Response 里再嵌一个 Response，等于把信任判定推到另一棵子树上
        if (countNested(root, SamlConstants.NS_SAMLP, "Response") > 0) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "Response 内部嵌套了另一个 Response，疑似签名包裹攻击");
        }
        // saml:EncryptedAssertion 在断言命名空间里（不是 samlp）。命名空间写错会让计数恒为 0，
        // 「本版本没有解密能力」这条拒绝永不触发，上游回加密断言时只会报「响应里没有断言」
        int encrypted = countNested(root, SamlConstants.NS_SAML, "EncryptedAssertion");
        List<Element> assertions = assertShape(root);

        List<Element> issuers = SamlXmlSupport.children(root, SamlConstants.NS_SAML, "Issuer");
        if (issuers.size() > 1) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "Response 只能有一个 saml:Issuer，实际 " + issuers.size() + " 个");
        }
        return new Response(
                id,
                SamlXmlSupport.attribute(root, "InResponseTo"),
                SamlXmlSupport.attribute(root, "Destination"),
                SamlTime.parse(SamlXmlSupport.attribute(root, "IssueInstant")),
                issuers.isEmpty() ? null : SamlXmlSupport.textContent(issuers.get(0)),
                readStatus(root),
                root,
                assertions,
                encrypted);
    }

    private static List<Element> assertShape(Element root) {
        List<Element> assertions = SamlXmlSupport.children(root, SamlConstants.NS_SAML, "Assertion");
        int total = countNested(root, SamlConstants.NS_SAML, "Assertion");
        if (total != assertions.size()) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "Assertion 出现在 Response 的非直接子位置（共 " + total + " 个，直接子 "
                            + assertions.size() + " 个），疑似签名包裹攻击");
        }
        if (assertions.size() > 1) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "Response 里有 " + assertions.size() + " 个断言，无法确定应该消费哪一个，已拒绝");
        }
        return assertions;
    }

    private static Status readStatus(Element root) {
        Element status = SamlXmlSupport.firstChild(root, SamlConstants.NS_SAMLP, "Status");
        if (status == null) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "Response 缺少 samlp:Status");
        }
        List<Element> codes = SamlXmlSupport.children(status, SamlConstants.NS_SAMLP, "StatusCode");
        if (codes.isEmpty()) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "Response 的 Status 缺少 StatusCode");
        }
        String top = SamlXmlSupport.attribute(codes.get(0), "Value");
        String second = codes.size() > 1 ? SamlXmlSupport.attribute(codes.get(1), "Value") : null;
        if (second == null) {
            second = SamlXmlSupport.attribute(
                    SamlXmlSupport.firstChild(codes.get(0), SamlConstants.NS_SAMLP, "StatusCode"), "Value");
        }
        return new Status(top, second, SamlXmlSupport.text(status, SamlConstants.NS_SAMLP, "StatusMessage"));
    }

    /** 状态非 Success 直接抛错，并带出上游给出的原因，供管理员区分「用户被拒」与「配置错了」。 */
    public static void requireSuccess(Status status) {
        if (status.isSuccess()) {
            return;
        }
        throw new BizException(ErrorCode.UPSTREAM_IDP_FAILED, "上游 IdP 返回失败状态: " + status.describe());
    }

    // ================================================================== Assertion

    /** 解析断言结构。调用方必须已经确认这份断言是 Response 的唯一直接子 Assertion。 */
    public static Assertion parseAssertion(Element assertion) {
        String id = SamlXmlSupport.attribute(assertion, "ID");
        if (!SamlXmlSupport.hasText(id)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "Assertion 缺少 ID 属性，无法定位签名引用");
        }
        Element subject = exactlyOne(assertion, SamlConstants.NS_SAML, "Subject", "Assertion/Subject");
        Element nameIdElement = exactlyOne(subject, SamlConstants.NS_SAML, "NameID", "Subject/NameID");
        List<Confirmation> confirmations = readConfirmations(subject);
        Element conditions = exactlyOne(assertion, SamlConstants.NS_SAML, "Conditions", "Assertion/Conditions");

        List<String> audiences = new ArrayList<>();
        for (Element restriction : SamlXmlSupport.children(conditions, SamlConstants.NS_SAML,
                "AudienceRestriction")) {
            for (Element audience : SamlXmlSupport.children(restriction, SamlConstants.NS_SAML, "Audience")) {
                String value = SamlXmlSupport.textContent(audience);
                if (value != null) {
                    audiences.add(value);
                }
            }
        }

        Element authnStatement = SamlXmlSupport.firstChild(assertion, SamlConstants.NS_SAML, "AuthnStatement");
        Element authnContext = authnStatement == null ? null
                : SamlXmlSupport.firstChild(authnStatement, SamlConstants.NS_SAML, "AuthnContext");
        List<Element> attributeStatements = SamlXmlSupport.children(assertion, SamlConstants.NS_SAML,
                "AttributeStatement");
        if (attributeStatements.size() > 1) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "Assertion 里有 " + attributeStatements.size() + " 个 AttributeStatement，已拒绝");
        }

        return new Assertion(
                id,
                SamlTime.parse(SamlXmlSupport.attribute(assertion, "IssueInstant")),
                SamlXmlSupport.text(assertion, SamlConstants.NS_SAML, "Issuer"),
                new NameId(SamlXmlSupport.textContent(nameIdElement),
                        SamlXmlSupport.attribute(nameIdElement, "Format")),
                confirmations,
                SamlTime.parse(SamlXmlSupport.attribute(conditions, "NotBefore")),
                SamlTime.parse(SamlXmlSupport.attribute(conditions, "NotOnOrAfter")),
                audiences,
                authnStatement == null ? null : SamlXmlSupport.attribute(authnStatement, "SessionIndex"),
                authnStatement == null ? null
                        : SamlTime.parse(SamlXmlSupport.attribute(authnStatement, "AuthnInstant")),
                authnContext == null ? null
                        : SamlXmlSupport.text(authnContext, SamlConstants.NS_SAML, "AuthnContextClassRef"),
                readAttributes(attributeStatements.isEmpty() ? null : attributeStatements.get(0)),
                assertion);
    }

    private static List<Confirmation> readConfirmations(Element subject) {
        List<Confirmation> confirmations = new ArrayList<>();
        for (Element confirmation : SamlXmlSupport.children(subject, SamlConstants.NS_SAML,
                "SubjectConfirmation")) {
            Element data = SamlXmlSupport.firstChild(confirmation, SamlConstants.NS_SAML,
                    "SubjectConfirmationData");
            confirmations.add(new Confirmation(
                    SamlXmlSupport.attribute(confirmation, "Method"),
                    data == null ? null : SamlTime.parse(SamlXmlSupport.attribute(data, "NotOnOrAfter")),
                    data == null ? null : SamlXmlSupport.attribute(data, "Recipient"),
                    data == null ? null : SamlXmlSupport.attribute(data, "InResponseTo")));
        }
        return confirmations;
    }

    private static List<AttributeEntry> readAttributes(Element statement) {
        List<AttributeEntry> entries = new ArrayList<>();
        if (statement == null) {
            return entries;
        }
        for (Element attribute : SamlXmlSupport.children(statement, SamlConstants.NS_SAML, "Attribute")) {
            List<String> values = new ArrayList<>();
            for (Element value : SamlXmlSupport.children(attribute, SamlConstants.NS_SAML, "AttributeValue")) {
                String text = value.getTextContent();
                if (text != null && !text.isEmpty()) {
                    values.add(text.trim());
                }
            }
            entries.add(new AttributeEntry(
                    SamlXmlSupport.attribute(attribute, "Name"),
                    SamlXmlSupport.attribute(attribute, "NameFormat"),
                    SamlXmlSupport.attribute(attribute, "FriendlyName"),
                    values));
        }
        return entries;
    }

    // ================================================================== 信任判定

    /**
     * 用候选证书逐张验签，返回验过的那张公钥。
     *
     * <p>逐张试的原因：上游密钥轮转时元数据会同时保留新旧两张 {@code signing} 证书，
     * 断言可能仍由旧证书签发。只验第一张会导致轮转窗口里部分用户登录失败。</p>
     *
     * @return null 表示该元素上没有能被任一候选公钥验通的签名
     */
    public static PublicKey verifyAnySignature(Element element, List<PublicKey> candidates) {
        if (element == null || candidates == null || candidates.isEmpty()) {
            return null;
        }
        if (SamlXmlSignature.signatureChildren(element).isEmpty()) {
            return null;
        }
        for (PublicKey key : candidates) {
            if (key != null && SamlXmlSignature.verify(element, key)) {
                return key;
            }
        }
        return null;
    }

    /** Response 外层时效：IssueInstant 不能来自未来，也不能太旧。 */
    public static void requireResponseFresh(Response response, Instant now) {
        if (response.issueInstant() == null) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "Response 缺少 IssueInstant");
        }
        if (response.issueInstant().isAfter(now.plusSeconds(SamlConstants.CLOCK_SKEW_SECONDS))) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "Response 的 IssueInstant 在未来，疑似重放或上游时钟严重偏差");
        }
        if (response.issueInstant().plus(MAX_RESPONSE_AGE).plusSeconds(SamlConstants.CLOCK_SKEW_SECONDS)
                .isBefore(now)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "Response 已超过 " + MAX_RESPONSE_AGE.toMinutes() + " 分钟新鲜度窗口");
        }
    }

    /**
     * Destination 校验。
     *
     * <p>省略 Destination 的报文按宽松策略放行（确有上游这么发），但
     * {@link #requireBearerConfirmation} 仍强制 Recipient 逐字等于本站 ACS：
     * 两项校验至少有一项不可绕过，而 Recipient 由本站控制，不会因上游省略而失守。</p>
     */
    public static void requireDestination(Response response, String acsUrl) {
        if (SamlXmlSupport.hasText(response.destination())
                && !response.destination().equals(acsUrl)) {
            /*
             * 上游填的 Destination 是未被签名保证的外部输入，只进日志，不回显到错误页，
             * 避免反射对方可任意构造的文本。租户已进 ACS 路径，这条不一致即「断言投错租户」的信号。
             */
            DESTINATION_LOG.warn("[saml] Response/@Destination 与本次断言消费地址不一致: destination={} expected={}",
                    response.destination(), acsUrl);
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "Response/@Destination 与本次断言消费地址不一致。上游填写的值已记入服务端日志，"
                            + "请核对该身份源在 IdP 侧登记的 ACS 是否就是本租户的回调地址");
        }
    }

    private static final org.slf4j.Logger DESTINATION_LOG =
            org.slf4j.LoggerFactory.getLogger(SamlResponseParser.class);

    /** 断言时效：Conditions/@NotBefore 与 @NotOnOrAfter，各自允许时钟偏移。 */
    public static void requireConditionsValid(Assertion assertion, Instant now) {
        if (assertion.notOnOrAfter() == null) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "断言没有 Conditions/@NotOnOrAfter，无法判活期");
        }
        if (SamlTime.isExpired(assertion.notOnOrAfter(), now)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "断言已过期");
        }
        if (SamlTime.isNotYetValid(assertion.notBefore(), now)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "断言尚未生效（上游时钟或 NotBefore 设置有误）");
        }
    }

    /**
     * 受众校验：必须存在 AudienceRestriction，且其中的 Audience 含本 SP entityID。
     *
     * <p>刻意不提供「跳过」开关：缺这一条时同一 IdP 面向其它 SP 签发的断言也能在本平台换会话，
     * 而断言里的主体标识在别的 SP 语境下未必对应同一个人。</p>
     */
    public static void requireAudience(Assertion assertion, String spEntityId) {
        if (assertion.audiences().isEmpty()) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "断言没有 AudienceRestriction，无法确认它是签给本平台的，已拒绝");
        }
        if (!assertion.audiences().contains(spEntityId)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "断言的 Audience 不含本平台 SP entityID: " + assertion.audiences());
        }
    }

    /**
     * bearer 确认数据校验：Method 必须是 bearer，Recipient 必须逐字等于 ACS，
     * InResponseTo 必须等于本次发起时保存的 AuthnRequest ID。
     *
     * <p>只接受 bearer：holder-of-key 需要客户端证书参与，本项目没有该通道。
     * 上游发来其它确认方式时报「找不到 bearer 确认」，不按 bearer 处理。</p>
     */
    public static Confirmation requireBearerConfirmation(Assertion assertion, String acsUrl,
                                                         String expectedInResponseTo, Instant now) {
        List<Confirmation> bearer = new ArrayList<>();
        for (Confirmation confirmation : assertion.confirmations()) {
            if (SamlConstants.CM_BEARER.equals(confirmation.method())) {
                bearer.add(confirmation);
            }
        }
        if (bearer.size() != 1) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "断言必须恰好有一个 bearer SubjectConfirmation，实际 " + bearer.size() + " 个");
        }
        Confirmation confirmation = bearer.get(0);
        if (SamlTime.isExpired(confirmation.notOnOrAfter(), now)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "断言的 SubjectConfirmationData 已过期");
        }
        if (!acsUrl.equals(confirmation.recipient())) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "SubjectConfirmationData/@Recipient 与本次断言消费地址不一致: " + confirmation.recipient());
        }
        if (SamlXmlSupport.hasText(confirmation.inResponseTo())
                && !confirmation.inResponseTo().equals(expectedInResponseTo)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "SubjectConfirmationData/@InResponseTo 与本次登录的请求 ID 不匹配");
        }
        if (!SamlXmlSupport.hasText(confirmation.inResponseTo())) {
            // 平台只支持 SP-Initiated：请求关联是防重放的主要依据，缺了会让一次登录变成可任意复用的凭据，
            // 即使有重放表也失去「谁发起的」这一层绑定。
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "断言的 SubjectConfirmationData 缺少 InResponseTo，本平台只接受对本平台发起的"
                            + " SP-Initiated 响应");
        }
        return confirmation;
    }

    /** Issuer 对齐：Response 与 Assertion 两处的 Issuer 必须一致（若都存在）且等于登记的 IdP entityID。 */
    public static void requireIssuer(Response response, Assertion assertion, String idpEntityId) {
        String responseIssuer = response.issuer();
        String assertionIssuer = assertion.issuer();
        if (SamlXmlSupport.hasText(responseIssuer) && SamlXmlSupport.hasText(assertionIssuer)
                && !responseIssuer.equals(assertionIssuer)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "Response 与 Assertion 的 Issuer 不一致: " + responseIssuer + " / " + assertionIssuer);
        }
        String presented = SamlXmlSupport.hasText(assertionIssuer) ? assertionIssuer : responseIssuer;
        if (!SamlXmlSupport.hasText(presented)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "上游响应没有 Issuer，无法确认身份提供方");
        }
        if (SamlXmlSupport.hasText(idpEntityId) && !idpEntityId.equals(presented)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "上游 Issuer 与登记的身份提供方 entityID 不一致: " + presented);
        }
    }

    /** 上游响应里出现 EncryptedAssertion 时的明确拒绝理由（当前版本没有解密能力）。 */
    public static void rejectEncryptedAssertion(Response response) {
        if (response.encryptedCount() <= 0) {
            return;
        }
        throw new BizException(ErrorCode.UPSTREAM_IDP_FAILED,
                "上游返回了 EncryptedAssertion，但当前版本只支持未加密断言（没有断言解密能力）。"
                        + "请在上游 IdP 关闭断言加密，或改用签名断言。");
    }

    // ================================================================== 内部

    private static Element exactlyOne(Element parent, String namespace, String localName, String what) {
        List<Element> found = SamlXmlSupport.children(parent, namespace, localName);
        if (found.size() != 1) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    what + " 必须恰好出现一次，实际 " + found.size() + " 次");
        }
        return found.get(0);
    }

    /**
     * 统计<b>后代</b>（不含入参元素自身）里匹配命名空间与本地名的元素个数。
     *
     * <p>不用 {@code getElementsByTagNameNS}：各实现对「自身是否计入」不一致，
     * 而该计数直接决定 XSW 判定是否触发，语义必须自行固定。</p>
     */
    private static int countNested(Element root, String namespace, String localName) {
        int count = 0;
        for (Node child = root.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (child instanceof Element element) {
                if (namespace.equals(element.getNamespaceURI()) && localName.equals(element.getLocalName())) {
                    count++;
                }
                count += countNested(element, namespace, localName);
            }
        }
        return count;
    }
}

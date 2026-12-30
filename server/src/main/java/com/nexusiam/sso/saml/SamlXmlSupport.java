package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import org.w3c.dom.Attr;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;
import org.xml.sax.SAXParseException;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * SAML XML 基础设施。
 *
 * <p>安全约束：</p>
 * <ul>
 *   <li>解析器一律关闭 DTD 与外部实体，杜绝 XXE / Billion Laughs；</li>
 *   <li>序列化禁用缩进 —— 被签元素内部多一个空白字节，SP 侧摘要就永远对不上；</li>
 *   <li>所有来自 SP 的字符串只能通过 {@link #text(Element, String)} 之类的方法以文本节点写入，
 *       绝不字符串拼接 XML；进 HTML 前必须过 {@link #escapeHtml(String)}。</li>
 * </ul>
 */
public final class SamlXmlSupport {

    private static final String ID_ATTR = "ID";

    private SamlXmlSupport() {
    }

    // ------------------------------------------------------------------ 解析

    /**
     * 安全 DocumentBuilderFactory：命名空间感知、开启 Secure Processing、彻底禁用 DOCTYPE
     * 与内外部实体、关闭 XInclude 与外部 DTD/Schema 加载。
     */
    public static DocumentBuilderFactory secureFactory() {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        factory.setCoalescing(false);
        factory.setValidating(false);
        try {
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        } catch (ParserConfigurationException e) {
            throw new IllegalStateException("XML 解析器安全加固失败", e);
        }
        try {
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        } catch (IllegalArgumentException ignored) {
            // 部分实现不支持这两个 attribute，feature 层已经封死外部访问
        }
        return factory;
    }

    public static Document parse(byte[] xml) {
        if (xml == null || xml.length == 0) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "SAML XML 为空");
        }
        try {
            DocumentBuilder builder = secureFactory().newDocumentBuilder();
            builder.setEntityResolver((publicId, systemId) -> {
                throw new SAXException("SAML XML 禁止引用外部实体: " + systemId);
            });
            builder.setErrorHandler(new org.xml.sax.ErrorHandler() {
                @Override
                public void warning(SAXParseException exception) throws SAXException {
                    throw exception;
                }

                @Override
                public void error(SAXParseException exception) throws SAXException {
                    throw exception;
                }

                @Override
                public void fatalError(SAXParseException exception) throws SAXException {
                    throw exception;
                }
            });
            Document document = builder.parse(new ByteArrayInputStream(xml));
            document.getDocumentElement().normalize();
            markIdAttributes(document.getDocumentElement());
            requireUniqueIds(document.getDocumentElement());
            return document;
        } catch (ParserConfigurationException | SAXException | IOException e) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "SAML XML 解析失败: " + safeMessage(e));
        }
    }

    public static Document newDocument() {
        try {
            return secureFactory().newDocumentBuilder().newDocument();
        } catch (ParserConfigurationException e) {
            throw new IllegalStateException("无法创建 DOM 文档", e);
        }
    }

    // ------------------------------------------------------------------ 序列化

    /** DOM -> UTF-8 XML 字节。带 XML 声明、不缩进（缩进会破坏已计算好的摘要）。 */
    public static byte[] toBytes(Node node) {
        try {
            TransformerFactory tf = TransformerFactory.newInstance();
            tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
            Transformer transformer = tf.newTransformer();
            transformer.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "no");
            transformer.setOutputProperty(OutputKeys.ENCODING, "UTF-8");
            transformer.setOutputProperty(OutputKeys.STANDALONE, "no");
            transformer.setOutputProperty(OutputKeys.INDENT, "no");
            ByteArrayOutputStream out = new ByteArrayOutputStream(4096);
            transformer.transform(new DOMSource(node), new StreamResult(out));
            return out.toByteArray();
        } catch (Exception e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "SAML XML 序列化失败: " + safeMessage(e));
        }
    }

    public static String toXmlString(Node node) {
        return new String(toBytes(node), java.nio.charset.StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------------ DOM 辅助

    /**
     * 把子树里所有带 ID 属性的元素标记为 DOM Level-3 ID 类型，
     * 这样 {@link Document#getElementById(String)} 才能被 XML-DSig 的 URI 解引用用上。
     */
    public static void markIdAttributes(Element root) {
        if (root == null) {
            return;
        }
        if (root.hasAttribute(ID_ATTR)) {
            root.setIdAttribute(ID_ATTR, true);
        }
        NodeList all = root.getElementsByTagName("*");
        for (int i = 0; i < all.getLength(); i++) {
            Node node = all.item(i);
            if (node instanceof Element element && element.hasAttribute(ID_ATTR)) {
                element.setIdAttribute(ID_ATTR, true);
            }
        }
    }

    /**
     * 拒绝 ID 重复的文档。
     *
     * <p>{@link Document#getElementById(String)} 只返回文档序里的第一个匹配元素，
     * 攻击者只要在别处复制一个同名 ID，就有可能让 XML-DSig 去摘要另一份内容，
     * 这是签名包裹攻击的经典变体，必须在解析阶段就挡掉。</p>
     */
    public static void requireUniqueIds(Element root) {
        if (root == null) {
            return;
        }
        java.util.Set<String> seen = new java.util.HashSet<>();
        java.util.List<Element> scope = new ArrayList<>();
        scope.add(root);
        NodeList all = root.getElementsByTagName("*");
        for (int i = 0; i < all.getLength(); i++) {
            Node node = all.item(i);
            if (node instanceof Element element) {
                scope.add(element);
            }
        }
        for (Element element : scope) {
            Attr attr = element.getAttributeNode(ID_ATTR);
            if (attr == null) {
                continue;
            }
            String value = emptyToNull(attr.getValue());
            if (value == null) {
                continue;
            }
            if (!seen.add(value)) {
                throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                        "SAML XML 中出现了重复的 ID 值: " + value + "，疑似签名包裹攻击");
            }
        }
    }

    public static String idOf(Element element) {
        Attr attr = element.getAttributeNode(ID_ATTR);
        return attr == null ? null : emptyToNull(attr.getValue());
    }

    public static Element firstChild(Element parent, String namespace, String localName) {
        List<Element> found = children(parent, namespace, localName);
        return found.isEmpty() ? null : found.get(0);
    }

    /** 只取直接子元素（命名空间 + 本地名精确匹配），不做深度遍历。 */
    public static List<Element> children(Element parent, String namespace, String localName) {
        List<Element> result = new ArrayList<>();
        if (parent == null) {
            return result;
        }
        for (Node child = parent.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (child.getNodeType() == Node.ELEMENT_NODE
                    && localName.equals(child.getLocalName())
                    && namespace.equals(child.getNamespaceURI())) {
                result.add((Element) child);
            }
        }
        return result;
    }

    /** 深度遍历：用于统计文档里某个元素出现了多少次（XSW 检测）。 */
    public static List<Element> descendants(Element root, String namespace, String localName) {
        List<Element> result = new ArrayList<>();
        if (root == null) {
            return result;
        }
        NodeList nodes = root.getElementsByTagNameNS(namespace, localName);
        for (int i = 0; i < nodes.getLength(); i++) {
            Node node = nodes.item(i);
            if (node instanceof Element element) {
                result.add(element);
            }
        }
        return result;
    }

    public static int countDescendants(Element scope, String namespace, String localName) {
        if (scope == null) {
            return 0;
        }
        return scope.getElementsByTagNameNS(namespace, localName).getLength();
    }

    public static String text(Element element, String namespace, String localName) {
        Element child = firstChild(element, namespace, localName);
        return child == null ? null : emptyToNull(child.getTextContent());
    }

    public static String textContent(Element element) {
        return element == null ? null : emptyToNull(element.getTextContent());
    }

    /** 读取无命名空间属性（SAML 的 ID / IssueInstant / Version / Destination / InResponseTo 都是无命名空间的）。 */
    public static String attribute(Element element, String name) {
        if (element == null || !element.hasAttribute(name)) {
            return null;
        }
        return emptyToNull(element.getAttribute(name));
    }

    public static boolean booleanAttribute(Element element, String name) {
        String value = attribute(element, name);
        if (value == null) {
            return false;
        }
        return "true".equalsIgnoreCase(value) || "1".equals(value);
    }

    /** 以文本节点写入值 —— 转义由 DOM 序列化器负责，避免手工拼接 XML 造成注入。 */
    public static Element appendTextElement(Document doc, Element parent, String namespace, String prefix,
                                            String localName, String value) {
        Element element = doc.createElementNS(namespace, prefix == null ? localName : prefix + ":" + localName);
        if (value != null) {
            element.appendChild(doc.createTextNode(value));
        }
        parent.appendChild(element);
        return element;
    }

    public static Element appendElement(Document doc, Element parent, String namespace, String prefix,
                                        String localName) {
        Element element = doc.createElementNS(namespace, prefix == null ? localName : prefix + ":" + localName);
        parent.appendChild(element);
        return element;
    }

    // ------------------------------------------------------------------ 转义

    /** HTML 属性/文本转义。acs_url 与 RelayState 都来自 SP，进自动提交表单前必须过这一层。 */
    public static String escapeHtml(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(value.length() + 16);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&#39;");
                case '`' -> sb.append("&#96;");
                case '=' -> sb.append("&#61;");
                default -> {
                    if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') {
                        sb.append(' ');
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    public static String emptyToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    public static boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }

    /** 异常消息可能携带请求片段，只取类型 + 首行，避免把 SP 数据回显到错误页。 */
    public static String safeMessage(Throwable e) {
        String message = e.getMessage();
        if (message == null) {
            return e.getClass().getSimpleName();
        }
        int newline = message.indexOf('\n');
        String firstLine = newline < 0 ? message : message.substring(0, newline);
        return firstLine.length() > 180 ? firstLine.substring(0, 180) + "..." : firstLine;
    }
}

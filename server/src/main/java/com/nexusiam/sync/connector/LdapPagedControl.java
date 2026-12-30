package com.nexusiam.sync.connector;

import javax.naming.ldap.BasicControl;
import javax.naming.ldap.Control;
import java.io.ByteArrayOutputStream;
import java.util.Arrays;

/**
 * LDAP 分页结果控件的手工 BER 编解码。
 *
 * <p>JDK 21 不再向类路径导出 {@code com.sun.jndi.ldap.ctl.PagedResultsDirRequestControl}
 * （该包位于 java.naming 模块的 contains 列表内，未 exports），因此这里直接用公共 API
 * {@link BasicControl} 自行编解码：</p>
 *
 * <pre>
 * PagedResults ::= SEQUENCE { size INTEGER, cookie OCTET STRING }
 * </pre>
 *
 * <p>同时兼容 AD 的 Simple Paged Results（1.2.840.113556.1.4.319）与
 * Netscape/389/OpenDJ 的 LDAPv3 Paged Results（2.16.840.1.113730.3.4.3）。</p>
 */
public final class LdapPagedControl {

    public static final String OID_AD = "1.2.840.113556.1.4.319";
    public static final String OID_LDAPV3 = "2.16.840.1.113730.3.4.3";

    private static final byte TAG_SEQUENCE = 0x30;
    private static final byte TAG_INTEGER = 0x02;
    private static final byte TAG_OCTET_STRING = 0x04;

    private LdapPagedControl() {
    }

    /** 构造请求控件。cookie 传空数组表示第一页。 */
    public static Control request(String oid, int pageSize, byte[] cookie) {
        ByteArrayOutputStream body = new ByteArrayOutputStream(32);
        writeTlv(body, TAG_INTEGER, integerBytes(pageSize));
        writeTlv(body, TAG_OCTET_STRING, cookie == null ? new byte[0] : cookie);
        return new BasicControl(oid, false, wrap(TAG_SEQUENCE, body.toByteArray()));
    }

    /**
     * 从响应控件中取出下一页 cookie。返回空数组表示已翻到最后一页，
     * 或服务端根本不支持分页（此时调用方应回退到简单搜索）。
     */
    public static byte[] responseCookie(Control[] controls) {
        if (controls == null) {
            return new byte[0];
        }
        for (Control control : controls) {
            if (control == null || control.getID() == null) {
                continue;
            }
            if (OID_AD.equals(control.getID()) || OID_LDAPV3.equals(control.getID())) {
                return parseCookie(control.getEncodedValue());
            }
        }
        return new byte[0];
    }

    static byte[] parseCookie(byte[] value) {
        if (value == null || value.length < 2 || value[0] != TAG_SEQUENCE) {
            return new byte[0];
        }
        int pos = 1;
        int[] length = readLength(value, pos);
        pos = length[1];
        if (pos >= value.length || value[pos] != TAG_INTEGER) {
            return new byte[0];
        }
        pos++;
        int[] intLength = readLength(value, pos);
        pos = intLength[1] + intLength[0];
        if (pos >= value.length || value[pos] != TAG_OCTET_STRING) {
            return new byte[0];
        }
        pos++;
        int[] cookieLength = readLength(value, pos);
        int start = cookieLength[1];
        int end = Math.min(start + cookieLength[0], value.length);
        if (start >= end) {
            return new byte[0];
        }
        return Arrays.copyOfRange(value, start, end);
    }

    /** 返回 [内容长度, 内容起始下标]。 */
    private static int[] readLength(byte[] value, int pos) {
        if (pos >= value.length) {
            return new int[]{0, pos};
        }
        int first = value[pos] & 0xFF;
        if ((first & 0x80) == 0) {
            return new int[]{first, pos + 1};
        }
        int bytes = first & 0x7F;
        if (bytes == 0 || bytes > 4 || pos + bytes >= value.length) {
            return new int[]{0, pos + 1};
        }
        int length = 0;
        for (int i = 0; i < bytes; i++) {
            length = (length << 8) | (value[pos + 1 + i] & 0xFF);
        }
        return new int[]{length, pos + 1 + bytes};
    }

    private static byte[] integerBytes(int value) {
        if (value == 0) {
            return new byte[]{0};
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(4);
        boolean negative = value < 0;
        for (int shift = 24; shift >= 0; shift -= 8) {
            int current = (value >> shift) & 0xFF;
            boolean isLeading = (negative && current == 0xFF) || (!negative && current == 0x00);
            if (!isLeading || out.size() > 0) {
                out.write(current);
            }
        }
        if (out.size() == 0) {
            out.write(0);
        }
        byte[] bytes = out.toByteArray();
        if (!negative && (bytes[0] & 0x80) != 0) {
            byte[] padded = new byte[bytes.length + 1];
            System.arraycopy(bytes, 0, padded, 1, bytes.length);
            return padded;
        }
        return bytes;
    }

    private static void writeTlv(ByteArrayOutputStream out, byte tag, byte[] content) {
        out.write(tag);
        writeLength(out, content.length);
        out.write(content, 0, content.length);
    }

    private static byte[] wrap(byte tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(content.length + 6);
        writeTlv(out, tag, content);
        return out.toByteArray();
    }

    private static void writeLength(ByteArrayOutputStream out, int length) {
        if (length < 0x80) {
            out.write(length);
            return;
        }
        int bytes = 0;
        for (int shift = 24; shift >= 0; shift -= 8) {
            if (((length >> shift) & 0xFF) != 0 || bytes > 0) {
                bytes++;
            }
        }
        out.write(0x80 | bytes);
        for (int shift = (bytes - 1) * 8; shift >= 0; shift -= 8) {
            out.write((length >> shift) & 0xFF);
        }
    }
}

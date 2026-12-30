package com.nexusiam.sync.connector;

import com.nexusiam.common.util.CodecUtils;

import java.util.Locale;

/**
 * GUID / UUID 二进制编解码。
 *
 * <p>AD 的 objectGUID 是 16 字节混合字节序（前三个字段小端，后两个字段大端），
 * OpenLDAP 的 entryUUID 则是标准大端 UUID，两者解码方式不同。</p>
 */
public final class GuidCodec {

    private GuidCodec() {
    }

    /** AD objectGUID 二进制 → 标准带横线大写 GUID 字符串。 */
    public static String decodeObjectGuid(byte[] raw) {
        if (raw == null) {
            return null;
        }
        if (raw.length != 16) {
            return CodecUtils.hex(raw);
        }
        long data1 = unsignedLE(raw, 0, 4);
        long data2 = unsignedLE(raw, 4, 2);
        long data3 = unsignedLE(raw, 6, 2);
        StringBuilder sb = new StringBuilder(36);
        sb.append(padded(data1, 8)).append('-')
                .append(padded(data2, 4)).append('-')
                .append(padded(data3, 4)).append('-')
                .append(padded(raw[8], 2)).append(padded(raw[9], 2)).append('-');
        for (int i = 10; i < 16; i++) {
            sb.append(padded(raw[i], 2));
        }
        return sb.toString().toUpperCase(Locale.ROOT);
    }

    /** 16 字节大端 UUID → 标准带横线小写字符串（entryUUID / nsUniqueId 的二进制形态）。 */
    public static String decodeUuid(byte[] raw) {
        if (raw == null) {
            return null;
        }
        if (raw.length != 16) {
            return CodecUtils.hex(raw);
        }
        StringBuilder sb = new StringBuilder(36);
        for (int i = 0; i < 16; i++) {
            if (i == 4 || i == 6 || i == 8 || i == 10) {
                sb.append('-');
            }
            sb.append(padded(raw[i], 2));
        }
        return sb.toString().toLowerCase(Locale.ROOT);
    }

    /** 把可能是二进制、也可能是字符串的 GUID 属性统一成带横线字符串。 */
    public static String normalize(String attributeName, Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof byte[] bytes) {
            return "objectGUID".equalsIgnoreCase(attributeName)
                    ? decodeObjectGuid(bytes)
                    : decodeUuid(bytes);
        }
        String text = String.valueOf(value).trim();
        if (text.isEmpty()) {
            return null;
        }
        if (text.startsWith("{") && text.endsWith("}")) {
            return text.substring(1, text.length() - 1).toUpperCase(Locale.ROOT);
        }
        return text;
    }

    private static long unsignedLE(byte[] raw, int offset, int length) {
        long value = 0;
        for (int i = 0; i < length; i++) {
            value |= (raw[offset + i] & 0xFFL) << (8 * i);
        }
        return value;
    }

    private static String padded(long value, int hexDigits) {
        String hex = Long.toHexString(value).toUpperCase(Locale.ROOT);
        return hex.length() >= hexDigits ? hex.substring(hex.length() - hexDigits) : "0".repeat(hexDigits - hex.length()) + hex;
    }

    private static String padded(byte value, int hexDigits) {
        return padded(value & 0xFFL, hexDigits);
    }
}

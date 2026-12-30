package com.nexusiam.common.util;

import jakarta.servlet.http.HttpServletRequest;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Locale;
import java.util.regex.Pattern;

public final class IpUtils {

    private static final String UNKNOWN = "unknown";
    private static final String[] HEADERS = {
            "X-Forwarded-For",
            "X-Real-IP",
            "Proxy-Client-IP",
            "WL-Proxy-Client-IP",
            "HTTP_CLIENT_IP",
            "HTTP_X_FORWARDED_FOR",
            "X-Original-Forwarded-For"
    };

    private static final Pattern IPV4 = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");

    /**
     * IPv6 字面量（含 {@code ::} 压缩、内嵌 IPv4 结尾与可选的 {@code %zone}），纯语法。
     *
     * <p>替代 {@code InetAddress.getByName}：那个方法对任何解析不出来的字符串都会退化成一次
     * DNS 查询，而这里校验的是<b>请求头里的原始值</b> —— 客户端自己就能写
     * {@code X-Forwarded-For: attacker.example.com}。于是每个请求都能让服务端去解析一个
     * 攻击者选定的域名：DNS 查询本身就是一条外带信道（解析记录归攻击者所有），
     * 而解析器不可达或被限速时 {@code getByName} 会阻塞到超时，
     * {@link #clientIp} 又在登录、审计、设备指纹、限流这些必经路径上，等于一个放大器。
     * 三个调用方（IP 信誉、风险引擎 CIDR 条件、告警自动处置）要的也都是「是不是 IP 字面量」，
     * 没有一个想要名字解析。</p>
     */
    private static final Pattern IPV6 = Pattern.compile(
            "^(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"
            + "|(?:[0-9a-fA-F]{1,4}:){1,7}:"
            + "|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}"
            + "|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}"
            + "|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}"
            + "|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}"
            + "|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}"
            + "|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}"
            + "|:(?:(?::[0-9a-fA-F]{1,4}){1,7}|:)"
            + "|::(?:ffff(?::0{1,4})?:)?(?:(?:25[0-5]|(?:2[0-4]|1?[0-9])?[0-9])\\.){3}"
            + "(?:25[0-5]|(?:2[0-4]|1?[0-9])?[0-9])"
            + "|(?:[0-9a-fA-F]{1,4}:){1,4}:(?:(?:25[0-5]|(?:2[0-4]|1?[0-9])?[0-9])\\.){3}"
            + "(?:25[0-5]|(?:2[0-4]|1?[0-9])?[0-9]))"
            + "(?:%[0-9a-zA-Z._~-]+)?$");

    private IpUtils() {
    }

    public static String clientIp(HttpServletRequest request) {
        if (request == null) {
            return UNKNOWN;
        }
        for (String header : HEADERS) {
            String value = request.getHeader(header);
            if (value != null && !value.isBlank() && !UNKNOWN.equalsIgnoreCase(value)) {
                int comma = value.indexOf(',');
                String ip = comma > 0 ? value.substring(0, comma) : value;
                ip = ip.trim();
                if (isValidIp(ip)) {
                    return normalize(ip);
                }
            }
        }
        return normalize(request.getRemoteAddr());
    }

    public static String normalize(String ip) {
        if (ip == null) {
            return UNKNOWN;
        }
        ip = ip.trim();
        if ("0:0:0:0:0:0:0:1".equals(ip) || "::1".equals(ip)) {
            return "127.0.0.1";
        }
        return ip;
    }

    public static boolean isValidIp(String ip) {
        if (ip == null || ip.isBlank()) {
            return false;
        }
        return IPV4.matcher(ip).matches() || IPV6.matcher(ip).matches();
    }

    /** 判断 ip 是否落在 CIDR 网段内，仅支持 IPv4。 */
    public static boolean inCidr(String ip, String cidr) {
        if (ip == null || cidr == null || cidr.isBlank()) {
            return false;
        }
        try {
            if (!cidr.contains("/")) {
                return ip.equals(cidr);
            }
            String[] parts = cidr.split("/");
            long base = ipv4ToLong(parts[0]);
            int prefix = Integer.parseInt(parts[1]);
            if (prefix < 0 || prefix > 32) {
                return false;
            }
            long mask = prefix == 0 ? 0L : (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
            long target = ipv4ToLong(ip);
            return (base & mask) == (target & mask);
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean matchesAny(String ip, String commaSeparatedCidrs) {
        if (commaSeparatedCidrs == null || commaSeparatedCidrs.isBlank()) {
            return false;
        }
        for (String entry : commaSeparatedCidrs.split(",")) {
            if (inCidr(ip, entry.trim())) {
                return true;
            }
        }
        return false;
    }

    public static boolean isPrivate(String ip) {
        if (ip == null) {
            return false;
        }
        return inCidr(ip, "10.0.0.0/8")
                || inCidr(ip, "172.16.0.0/12")
                || inCidr(ip, "192.168.0.0/16")
                || inCidr(ip, "127.0.0.0/8")
                || inCidr(ip, "169.254.0.0/16");
    }

    private static long ipv4ToLong(String ip) {
        String[] octets = ip.trim().split("\\.");
        if (octets.length != 4) {
            throw new IllegalArgumentException("not an ipv4 address: " + ip);
        }
        long result = 0;
        for (String octet : octets) {
            result = (result << 8) | (Integer.parseInt(octet) & 0xFF);
        }
        return result;
    }

    public static String sha256(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(bytes);
        } catch (Exception e) {
            throw new IllegalStateException("sha256 unavailable", e);
        }
    }

    public static String userAgentBrowser(String userAgent) {
        if (userAgent == null) {
            return UNKNOWN;
        }
        String ua = userAgent.toLowerCase(Locale.ROOT);
        if (ua.contains("edg/")) return "Edge";
        if (ua.contains("chrome/")) return "Chrome";
        if (ua.contains("firefox/")) return "Firefox";
        if (ua.contains("safari/") && !ua.contains("chrome")) return "Safari";
        if (ua.contains("curl/")) return "curl";
        return "Other";
    }

    public static String userAgentOs(String userAgent) {
        if (userAgent == null) {
            return UNKNOWN;
        }
        String ua = userAgent.toLowerCase(Locale.ROOT);
        if (ua.contains("windows")) return "Windows";
        if (ua.contains("iphone") || ua.contains("ipad")) return "iOS";
        if (ua.contains("android")) return "Android";
        if (ua.contains("mac os")) return "macOS";
        if (ua.contains("linux")) return "Linux";
        return "Other";
    }
}

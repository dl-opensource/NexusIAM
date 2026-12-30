package com.nexusiam.risk.impl;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 内置的精简地理数据：国家中心点经纬度与中文名。
 * 用于不可能旅行（impossible travel）判定，不引入任何外部 GeoIP 依赖。
 */
public final class GeoCatalog {

    private static final Map<String, double[]> COORDS = new LinkedHashMap<>();
    private static final Map<String, String> NAMES = new LinkedHashMap<>();
    private static final Map<String, String> CODES_BY_NAME = new LinkedHashMap<>();
    static {
        put("CN", "中国", 35.0, 105.0);
        put("HK", "中国香港", 22.3, 114.2);
        put("TW", "中国台湾", 23.7, 121.0);
        put("MO", "中国澳门", 22.2, 113.5);
        put("JP", "日本", 36.2, 138.2);
        put("KR", "韩国", 36.5, 127.8);
        put("KP", "朝鲜", 40.3, 127.5);
        put("MN", "蒙古", 46.8, 103.8);
        put("SG", "新加坡", 1.35, 103.8);
        put("MY", "马来西亚", 4.2, 101.9);
        put("TH", "泰国", 15.9, 100.9);
        put("VN", "越南", 14.06, 108.28);
        put("ID", "印度尼西亚", -0.79, 113.9);
        put("PH", "菲律宾", 12.9, 121.8);
        put("KH", "柬埔寨", 12.6, 104.9);
        put("LA", "老挝", 19.9, 102.5);
        put("MM", "缅甸", 21.9, 95.96);
        put("IN", "印度", 20.6, 78.96);
        put("PK", "巴基斯坦", 30.4, 69.35);
        put("BD", "孟加拉国", 23.7, 90.36);
        put("NP", "尼泊尔", 28.4, 84.1);
        put("LK", "斯里兰卡", 7.87, 80.77);
        put("KZ", "哈萨克斯坦", 48.0, 66.9);
        put("UZ", "乌兹别克斯坦", 41.4, 64.6);
        put("AE", "阿联酋", 23.4, 53.8);
        put("SA", "沙特阿拉伯", 23.9, 45.1);
        put("QA", "卡塔尔", 25.3, 51.2);
        put("KW", "科威特", 29.3, 47.5);
        put("IL", "以色列", 31.0, 34.9);
        put("TR", "土耳其", 38.96, 35.24);
        put("IR", "伊朗", 32.4, 53.7);
        put("RU", "俄罗斯", 61.5, 105.3);
        put("UA", "乌克兰", 48.4, 31.2);
        put("PL", "波兰", 51.9, 19.1);
        put("DE", "德国", 51.2, 10.45);
        put("FR", "法国", 46.2, 2.2);
        put("GB", "英国", 55.4, -3.4);
        put("UK", "英国", 55.4, -3.4);
        put("IE", "爱尔兰", 53.4, -8.2);
        put("NL", "荷兰", 52.1, 5.3);
        put("BE", "比利时", 50.5, 4.5);
        put("CH", "瑞士", 46.8, 8.2);
        put("AT", "奥地利", 47.5, 14.6);
        put("IT", "意大利", 41.9, 12.6);
        put("ES", "西班牙", 40.5, -3.7);
        put("PT", "葡萄牙", 39.4, -8.2);
        put("SE", "瑞典", 60.1, 18.6);
        put("NO", "挪威", 60.5, 8.5);
        put("FI", "芬兰", 61.9, 25.7);
        put("DK", "丹麦", 56.3, 9.5);
        put("GR", "希腊", 39.1, 21.8);
        put("CZ", "捷克", 49.8, 15.5);
        put("RO", "罗马尼亚", 45.9, 25.0);
        put("US", "美国", 37.1, -95.7);
        put("CA", "加拿大", 56.1, -106.3);
        put("MX", "墨西哥", 23.6, -102.5);
        put("BR", "巴西", -14.2, -51.9);
        put("AR", "阿根廷", -38.4, -63.6);
        put("CL", "智利", -35.7, -71.5);
        put("CO", "哥伦比亚", 4.6, -74.3);
        put("PE", "秘鲁", -9.2, -75.0);
        put("AU", "澳大利亚", -25.3, 133.8);
        put("NZ", "新西兰", -40.9, 174.9);
        put("ZA", "南非", -30.6, 22.9);
        put("EG", "埃及", 26.8, 30.8);
        put("NG", "尼日利亚", 9.1, 8.7);
        put("KE", "肯尼亚", -0.02, 37.9);
        put("MA", "摩洛哥", 31.8, -7.1);
        put("LAN", "内网", 0.0, 0.0);
        put("UNKNOWN", "未知地区", 0.0, 0.0);
    }

    private GeoCatalog() {
    }

    private static void put(String code, String name, double lat, double lon) {
        COORDS.put(code, new double[]{lat, lon});
        NAMES.put(code, name);
        // 反查表供离线地理库（ip2region 返回中文国名）使用；putIfAbsent 使 GB 优先于 UK 这类同名列
        CODES_BY_NAME.putIfAbsent(name, code);
    }

    public static boolean isKnown(String countryCode) {
        return countryCode != null && COORDS.containsKey(countryCode.trim().toUpperCase());
    }

    public static String nameOf(String countryCode) {
        if (countryCode == null) {
            return "未知地区";
        }
        return NAMES.getOrDefault(countryCode.trim().toUpperCase(), countryCode);
    }

    public static double[] coordsOf(String countryCode) {
        if (countryCode == null) {
            return null;
        }
        return COORDS.get(countryCode.trim().toUpperCase());
    }

    /**
     * Haversine 大圆距离（公里）。任一国家未知时返回 -1。
     */
    public static double distanceKm(String fromCountry, String toCountry) {
        double[] from = coordsOf(fromCountry);
        double[] to = coordsOf(toCountry);
        if (from == null || to == null) {
            return -1;
        }
        return haversineKm(from[0], from[1], to[0], to[1]);
    }

    public static double haversineKm(double lat1, double lon1, double lat2, double lon2) {
        double earthRadius = 6371.0088;
        double dLat = Math.toRadians(lat2 - lat1);
        double dLon = Math.toRadians(lon2 - lon1);
        double a = Math.sin(dLat / 2) * Math.sin(dLat / 2)
                + Math.cos(Math.toRadians(lat1)) * Math.cos(Math.toRadians(lat2))
                * Math.sin(dLon / 2) * Math.sin(dLon / 2);
        return earthRadius * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
    }

    /**
     * 人在给定时间内可跨越的最大距离（公里）。
     * 以 900km/h 的民航巡航速度为上限，并留出 1 小时的机场缓冲。
     */
    public static boolean isImpossibleTravel(double distanceKm, long elapsedMinutes) {
        if (distanceKm < 0 || elapsedMinutes < 0) {
            return false;
        }
        if (distanceKm < 500) {
            return false;
        }
        double hours = Math.max(elapsedMinutes, 1) / 60.0 + 1.0;
        return distanceKm / hours > 900.0;
    }

    public static String codeOfName(String countryName) {
        if (countryName == null) {
            return null;
        }
        return CODES_BY_NAME.get(countryName.trim());
    }

    public static Map<String, String> allNames() {
        return Map.copyOf(NAMES);
    }
}

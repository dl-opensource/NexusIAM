package com.nexusiam.risk.impl;

import com.nexusiam.common.util.IpUtils;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.Optional;

/**
 * 地理定位。没有引入 GeoIP 库，定位来源为：
 * 内网地址 → LAN；IP 信誉库中登记的 geo_country → 该国家；否则 UNKNOWN。
 * 国家中心点坐标由 {@link GeoCatalog} 内置提供，用于不可能旅行计算。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class GeoLocationService {

    public static final String LAN = "LAN";
    public static final String UNKNOWN = "UNKNOWN";

    private final IpReputationService ipReputationService;
    private final OfflineGeoResolver offlineGeoResolver;

    @Data
    @Builder
    public static class GeoInfo {
        private String country;
        private String countryName;
        private String region;
        private String city;
        private Double latitude;
        private Double longitude;
        private String source;

        public boolean isKnown() {
            return country != null && !UNKNOWN.equals(country) && !LAN.equals(country);
        }

        public String display() {
            if (country == null) {
                return "未知地区";
            }
            if (LAN.equals(country)) {
                return "内网";
            }
            if (UNKNOWN.equals(country)) {
                return "未知地区";
            }
            StringBuilder sb = new StringBuilder(countryName == null ? country : countryName);
            if (city != null && !city.isBlank()) {
                sb.append(' ').append(city);
            } else if (region != null && !region.isBlank()) {
                sb.append(' ').append(region);
            }
            return sb.toString();
        }
    }

    public GeoInfo resolve(String ip) {
        return resolve(ip, null);
    }

    public GeoInfo resolve(String ip, Long tenantId) {
        if (ip == null || ip.isBlank()) {
            return unknown("EMPTY_IP");
        }
        if (IpUtils.isPrivate(ip)) {
            return GeoInfo.builder()
                    .country(LAN)
                    .countryName("内网")
                    .source("PRIVATE_RANGE")
                    .latitude(0d)
                    .longitude(0d)
                    .build();
        }
        String country = null;
        try {
            country = ipReputationService.geoCountryOf(ip, tenantId);
        } catch (Exception e) {
            // 信誉库不可用时不静默忽略：记录日志后才能区分查询失败与该 IP 未登记
            log.warn("IP 信誉库地理查询失败，回落离线地理库: ip={}, err={}", ip, e.getMessage());
        }
        if (country != null && !country.isBlank()) {
            String normalized = country.trim().toUpperCase();
            double[] coords = GeoCatalog.coordsOf(normalized);
            return GeoInfo.builder()
                    .country(normalized)
                    .countryName(GeoCatalog.nameOf(normalized))
                    .latitude(coords == null ? null : coords[0])
                    .longitude(coords == null ? null : coords[1])
                    .source("IP_REPUTATION")
                    .build();
        }
        Optional<GeoInfo> offline = offlineGeoResolver.resolve(ip);
        if (offline.isPresent()) {
            return offline.get();
        }
        log.debug("公网 IP 未命中任何地理数据源，返回未知地区: ip={}, source=NO_DATA", ip);
        return unknown("NO_DATA");
    }

    public GeoInfo ofCountry(String country) {
        if (country == null || country.isBlank()) {
            return unknown("NO_DATA");
        }
        String normalized = country.trim().toUpperCase();
        double[] coords = GeoCatalog.coordsOf(normalized);
        return GeoInfo.builder()
                .country(normalized)
                .countryName(GeoCatalog.nameOf(normalized))
                .latitude(coords == null ? null : coords[0])
                .longitude(coords == null ? null : coords[1])
                .source("HISTORY")
                .build();
    }

    private GeoInfo unknown(String source) {
        return GeoInfo.builder()
                .country(UNKNOWN)
                .countryName("未知地区")
                .source(source)
                .build();
    }
}

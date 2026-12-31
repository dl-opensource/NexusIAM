package com.nexusiam.risk.impl;

import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.lionsoul.ip2region.service.Config;
import org.lionsoul.ip2region.service.Ip2Region;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

/**
 * 离线 IP 地理定位（ip2region 3.x）。xdb 一次性读入内存，BufferCache 策略下单实例原生并发安全，
 * 无需每线程 Searcher 或加锁；代价是 xdb 约 10MB 常驻内存。
 *
 * <p>xdb 随 {@code src/main/resources/geo/} 打入 jar，因此开箱即可定位；{@code IP2REGION_XDB_PATH}
 * 指向的外部文件优先，便于换库或更新数据集而不必重新构建镜像。两者皆缺时本解析器停用并
 * 记录 WARN，行为回落为仅使用信誉库 geo_country，不使启动失败。</p>
 *
 * <p>仅装配 v4 配置：IPv6 查询返回 null，交由 {@link GeoLocationService} 回落链处理，
 * 与 IPv6 显示未知地区的既有数据源边界一致。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class OfflineGeoResolver implements DisposableBean {

    private static final String CLASSPATH_XDB = "geo/ip2region_v4.xdb";

    private final GeoProperties properties;

    private volatile Ip2Region ip2Region;

    @PostConstruct
    void init() {
        if (!properties.isOfflineEnabled()) {
            log.info("离线地理定位已停用（nexusiam.risk.geo.offline-enabled=false），公网 IP 地区仅来自信誉库 geo_country");
            return;
        }
        byte[] bytes = loadXdb();
        if (bytes == null) {
            log.warn("未找到 ip2region xdb（外部路径未配置且 classpath 无 {}），离线地理定位停用："
                    + "未登记信誉的公网 IP 将显示为未知地区", CLASSPATH_XDB);
            return;
        }
        try {
            Config v4 = Config.custom()
                    .setCachePolicy(Config.BufferCache)
                    .setXdbInputStream(new ByteArrayInputStream(bytes))
                    .asV4();
            ip2Region = Ip2Region.create(v4, null);
            log.info("ip2region 离线地理定位已启用: size={}KB, cache=BufferCache", bytes.length / 1024);
        } catch (Exception e) {
            log.warn("ip2region xdb 加载失败，离线地理定位停用: {}", e.getMessage());
            ip2Region = null;
        }
    }

    private byte[] loadXdb() {
        String path = properties.getIp2regionXdbPath();
        if (path != null && !path.isBlank()) {
            try {
                return Files.readAllBytes(Path.of(path.trim()));
            } catch (Exception e) {
                log.warn("读取外部 ip2region xdb 失败 {}，回落 classpath {}: {}", path, CLASSPATH_XDB, e.getMessage());
            }
        }
        try (InputStream in = new ClassPathResource(CLASSPATH_XDB).getInputStream()) {
            return in.readAllBytes();
        } catch (Exception e) {
            return null;
        }
    }

    public boolean isEnabled() {
        return ip2Region != null;
    }

    public Optional<GeoLocationService.GeoInfo> resolve(String ip) {
        Ip2Region region = ip2Region;
        if (region == null || ip == null || ip.isBlank()) {
            return Optional.empty();
        }
        try {
            return parse(region.search(ip.trim()));
        } catch (Exception e) {
            log.debug("ip2region 查询失败 ip={}: {}", ip, e.getMessage());
            return Optional.empty();
        }
    }

    /**
     * 3.x 区域串：国家|省份|城市|ISP|国家码（例：中国|广东省|深圳市|电信|CN），空位以 "0" 占位。
     * 末位 ISO 码直接采用，不依赖中文国名反查；反查仅作为缺码数据的兜底。
     */
    private Optional<GeoLocationService.GeoInfo> parse(String regionStr) {
        if (regionStr == null || regionStr.isBlank()) {
            return Optional.empty();
        }
        String[] parts = regionStr.split("\\|", -1);
        String dataName = cell(parts, 0);
        String code = parts.length > 4 ? cell(parts, 4) : null;
        if (code == null) {
            code = GeoCatalog.codeOfName(dataName);
        }
        if (code == null) {
            // 目录未收录的国名/国码不构造，交由下一级数据源，避免不可能旅行计算出错误坐标
            return Optional.empty();
        }
        String normalized = code.trim().toUpperCase();
        double[] coords = GeoCatalog.coordsOf(normalized);
        return Optional.of(GeoLocationService.GeoInfo.builder()
                .country(normalized)
                // 目录收录的国家使用内置中文名（与不可能旅行、界面口径一致），未收录的使用数据自带名称
                .countryName(GeoCatalog.isKnown(normalized) ? GeoCatalog.nameOf(normalized) : dataName)
                .region(cell(parts, 1))
                .city(cell(parts, 2))
                .latitude(coords == null ? null : coords[0])
                .longitude(coords == null ? null : coords[1])
                .source("IP2REGION")
                .build());
    }

    private static String cell(String[] parts, int index) {
        if (index >= parts.length) {
            return null;
        }
        String value = parts[index] == null ? "" : parts[index].trim();
        return value.isEmpty() || "0".equals(value) ? null : value;
    }

    @Override
    public void destroy() {
        Ip2Region region = ip2Region;
        if (region != null) {
            try {
                region.close();
            } catch (Exception e) {
                log.debug("ip2region 服务关闭失败: {}", e.getMessage());
            }
        }
    }
}
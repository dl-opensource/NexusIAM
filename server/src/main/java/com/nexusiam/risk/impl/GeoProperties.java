package com.nexusiam.risk.impl;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 绑定 nexusiam.risk.geo.*。yml 中未列出的项使用此处默认值。
 */
@Data
@Component
@ConfigurationProperties(prefix = "nexusiam.risk.geo")
public class GeoProperties {

    /** 离线 IP 地理定位（ip2region）总开关。关闭后公网 IP 地区仅来自信誉库登记的 geo_country */
    private boolean offlineEnabled = true;

    /** ip2region xdb 数据文件外部路径；为空时依次尝试 classpath geo/ip2region.xdb；两者皆无则离线定位自动停用 */
    private String ip2regionXdbPath = "";
}

package com.nexusiam.risk.impl;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Data
@Component
@ConfigurationProperties(prefix = "nexusiam.risk")
public class RiskProperties {

    private boolean enabled = true;
    private int newDeviceWeight = 25;
    private int newIpWeight = 15;
    private int foreignCountryWeight = 35;
    private int impossibleTravelWeight = 60;
    private int vpnProxyWeight = 20;
    private int oddHourWeight = 15;
    private int failureBurstWeight = 30;
    private int dormantAccountWeight = 20;
    private int highRiskThreshold = 70;
    private int mediumRiskThreshold = 40;

    /** 非合规设备加分 */
    private int nonCompliantDeviceWeight = 20;
    /** 可信设备减分 */
    private int trustedDeviceCredit = -30;
    /** IP 信誉 ALLOW 名单减分 */
    private int allowListCredit = -25;
    /** IP 信誉 WATCH 名单加分 */
    private int watchListWeight = 10;
    /** 命中 DENY 名单时的最低风险分 */
    private int denyListFloorScore = 100;
    /** 失败突发窗口（分钟）与阈值 */
    private int failureBurstWindowMinutes = 10;
    private int failureBurstUserThreshold = 5;
    private int failureBurstIpThreshold = 20;
    /** 休眠账号判定天数 */
    private int dormantAccountDays = 90;
    /** 历史行为回溯天数 */
    private int historyWindowDays = 90;
    /** 异常时段判定所需的最少历史样本数 */
    private int oddHourMinSamples = 5;
    /** CRITICAL 等级阈值 */
    private int criticalRiskThreshold = 90;
    /** 评分快照是否异步写入 */
    private boolean snapshotAsync = true;
}

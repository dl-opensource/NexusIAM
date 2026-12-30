package com.nexusiam.ueba.support;

import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditQuery;
import com.nexusiam.audit.AuditRecord;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.risk.impl.GeoLocationService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 审计历史读取器。
 *
 * <p>基线学习与批量异常检测都要取某租户某段时间的审计记录，而
 * {@link AuditService#search(AuditQuery)} 单页上限 500 条。分页循环、条数上限与截断标记
 * 收口在这里供两个调用方共用；更重要的是「回溯被截断」必须一路带到检测结果里，
 * 否则不完整的扫描会给出「一切正常」的假结论，比不扫描更危险。</p>
 *
 * <p>所有查询都显式带 {@code tenantId}：租户拦截器未启用，
 * {@link AuditQuery#getTenantId()} 为 null 时 {@code AuditService} 不拼租户条件，
 * 等于一次跨租户全量读取。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AuditHistoryReader {

    private final AuditService auditService;
    private final GeoLocationService geoLocationService;
    private final UebaProperties properties;

    /** 一次审计回溯的结果。 */
    public record ScanResult(List<AuditRecord> records, long totalMatched, boolean truncated) {

        public int size() {
            return records.size();
        }

        public boolean isEmpty() {
            return records.isEmpty();
        }
    }

    /**
     * 按时间窗口分页回溯审计记录。
     *
     * @param tenantId   租户，必须显式给出
     * @param categories 审计分类过滤，可为 null
     * @param eventTypes 事件类型过滤，可为 null
     * @param results    结果过滤（SUCCESS/FAILURE/DENIED），可为 null
     * @param from       窗口起点，含
     * @param to         窗口终点，含；为 null 表示不限
     * @param maxRecords 本次最多回溯的条数，超出即截断
     */
    public ScanResult scan(long tenantId, List<AuditCategory> categories, List<String> eventTypes,
                           List<AuditResult> results, LocalDateTime from, LocalDateTime to, int maxRecords) {
        int pageSize = Math.max(1, Math.min(500, properties.getScanPageSize()));
        int cap = Math.max(pageSize, maxRecords);
        List<AuditRecord> collected = new ArrayList<>();
        long total = 0L;
        boolean truncated = false;
        long pageNum = 1L;
        while (collected.size() < cap) {
            AuditQuery query = AuditQuery.builder()
                    .tenantId(tenantId)
                    .categories(categories == null || categories.isEmpty() ? null : categories)
                    .eventTypes(eventTypes == null || eventTypes.isEmpty() ? null : eventTypes)
                    .results(results == null || results.isEmpty() ? null : results)
                    .from(from)
                    .to(to)
                    .pageNum(pageNum)
                    .pageSize(pageSize)
                    .build();
            PageResult<AuditRecord> page = auditService.search(query);
            total = page.getTotal();
            List<AuditRecord> records = page.getRecords();
            if (records == null || records.isEmpty()) {
                break;
            }
            collected.addAll(records);
            if (records.size() < pageSize) {
                break;
            }
            pageNum++;
        }
        if (collected.size() > cap) {
            truncated = true;
            collected = new ArrayList<>(collected.subList(0, cap));
        } else if (collected.size() >= cap && total > collected.size()) {
            truncated = true;
        }
        return new ScanResult(collected, total, truncated);
    }

    /**
     * 取单条审计记录对应的最近一页数据，用于「上一次登录是什么时候、在哪里」这类回看。
     *
     * @param limit 最多返回条数
     */
    public List<AuditRecord> recent(long tenantId, List<AuditCategory> categories, List<String> eventTypes,
                                    List<AuditResult> results, String actorType, String actorId,
                                    LocalDateTime from, LocalDateTime to, int limit) {
        AuditQuery query = AuditQuery.builder()
                .tenantId(tenantId)
                .categories(categories == null || categories.isEmpty() ? null : categories)
                .eventTypes(eventTypes == null || eventTypes.isEmpty() ? null : eventTypes)
                .results(results == null || results.isEmpty() ? null : results)
                .actorType(actorType)
                .actorId(actorId)
                .from(from)
                .to(to)
                .build();
        List<AuditRecord> records = auditService.list(query, Math.max(1, Math.min(limit, 5000)));
        return records == null ? List.of() : records;
    }

    /**
     * 解析一条审计记录的来源国家/地区码。
     *
     * <p>登录成功的审计事件并没有写 {@code actor_geo}（登录流程只落了 IP、UA 与设备指纹），
     * 所以这里优先用记录自带的 {@code actor_geo}，缺失时回落到 IP 定位。
     * 定位结果按 IP 缓存传入：一次基线重建里同一个出口 IP 会出现成千上万次，
     * 逐条去查信誉库会把夜间任务变成对 {@code nxi_ip_reputation} 的压测。</p>
     *
     * @param cache 调用方持有的 IP → 国家码缓存，可为 null（不缓存）
     */
    public String countryOf(AuditRecord record, long tenantId, Map<String, String> cache) {
        if (record == null) {
            return GeoLocationService.UNKNOWN;
        }
        String geo = record.getActorGeo();
        if (geo != null && !geo.isBlank()) {
            return normalizeCountry(geo);
        }
        String ip = record.getActorIp();
        if (ip == null || ip.isBlank()) {
            return GeoLocationService.UNKNOWN;
        }
        if (cache != null) {
            String cached = cache.get(ip);
            if (cached != null) {
                return cached;
            }
        }
        String country = normalizeCountry(resolveCountry(ip, tenantId));
        if (cache != null) {
            cache.put(ip, country);
        }
        return country;
    }

    /** 新建一个 IP → 国家码缓存。 */
    public Map<String, String> newGeoCache() {
        return new HashMap<>();
    }

    /**
     * 把审计记录的 {@code actor_type} 映射为基线/告警使用的 {@code subject_type}。
     *
     * @return 无法建基线的主体类型（SYSTEM、ANONYMOUS）返回 null，调用方应跳过
     */
    public static String subjectTypeOf(String actorType) {
        if (actorType == null || actorType.isBlank()) {
            return UebaConstants.SUBJECT_USER;
        }
        return switch (actorType.trim().toUpperCase()) {
            case UebaConstants.SUBJECT_USER -> UebaConstants.SUBJECT_USER;
            case UebaConstants.SUBJECT_SERVICE_ACCOUNT -> UebaConstants.SUBJECT_SERVICE_ACCOUNT;
            case UebaConstants.SUBJECT_AGENT -> UebaConstants.SUBJECT_AGENT;
            default -> null;
        };
    }

    /** 把审计记录的 {@code actor_id} 解析为主体 ID；非数字（如 SYSTEM 事件）返回 null。 */
    public static Long subjectIdOf(String actorId) {
        if (actorId == null || actorId.isBlank()) {
            return null;
        }
        try {
            return Long.parseLong(actorId.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /**
     * 国家码归一。
     *
     * <p>{@code actor_geo} 里存的是 {@code GeoLocationService.GeoInfo#display()} 那种
     * 「中国 上海」形式的展示串，而基线桶键需要的是可比较、可翻译的国家码。
     * 这里取第一个空白前的片段并转大写，映射到 {@code GeoCatalog} 已知的码上；
     * 无法识别时整体作为桶键保留：多一个未识别的桶优于把不同地点合并成同一个。</p>
     */
    private String normalizeCountry(String raw) {
        String value = raw.trim();
        int space = value.indexOf(' ');
        String head = space > 0 ? value.substring(0, space) : value;
        String upper = head.toUpperCase();
        if (com.nexusiam.risk.impl.GeoCatalog.isKnown(upper)) {
            return upper;
        }
        String whole = value.toUpperCase();
        return com.nexusiam.risk.impl.GeoCatalog.isKnown(whole) ? whole : value;
    }

    private String resolveCountry(String ip, long tenantId) {
        try {
            GeoLocationService.GeoInfo info = geoLocationService.resolve(ip, tenantId);
            return info == null || info.getCountry() == null ? GeoLocationService.UNKNOWN : info.getCountry();
        } catch (Exception e) {
            // 定位失败不能让整轮基线重建失败：降级为 UNKNOWN，该 IP 的记录仍会计入时段与频率维度
            log.debug("geo resolve failed for ip={}, err={}", ip, e.getMessage());
            return GeoLocationService.UNKNOWN;
        }
    }
}

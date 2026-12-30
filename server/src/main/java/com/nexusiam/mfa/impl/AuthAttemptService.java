package com.nexusiam.mfa.impl;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.mfa.impl.entity.AuthAttemptEntity;
import com.nexusiam.mfa.impl.mapper.AuthAttemptMapper;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.risk.impl.GeoLocationService;
import com.nexusiam.risk.spi.RiskEnginePort;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 认证尝试记录（nxi_auth_attempt）。MFA 校验、风险回溯都依赖这张表。
 * 表没有 deleted 列，也没有 tenant_id 自动拦截，查询必须显式带上租户。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AuthAttemptService {

    private final AuthAttemptMapper authAttemptMapper;
    private final GeoLocationService geoLocationService;

    @lombok.Data
    @lombok.Builder
    public static class AttemptContext {
        private Long tenantId;
        private Long userId;
        private String username;
        private Long appId;
        private String authType;
        private String result;
        private String failureReason;
        private Integer riskScore;
        private List<RiskEnginePort.RiskFactor> riskFactors;
        private String ip;
        private String deviceFingerprint;
        private String userAgent;
    }

    public AuthAttemptEntity record(AttemptContext context) {
        AuthAttemptEntity entity = new AuthAttemptEntity();
        entity.setTenantId(context.getTenantId() == null ? 0L : context.getTenantId());
        entity.setUserId(context.getUserId());
        entity.setUsername(context.getUsername());
        entity.setAppId(context.getAppId());
        entity.setAuthType(context.getAuthType() == null ? "UNKNOWN" : context.getAuthType());
        entity.setResult(context.getResult() == null ? AuthAttemptEntity.RESULT_FAILURE : context.getResult());
        entity.setFailureReason(truncate(context.getFailureReason(), 128));
        entity.setRiskScore(context.getRiskScore() == null ? 0 : context.getRiskScore());
        entity.setRiskFactors(factorsJson(context.getRiskFactors()));
        entity.setIp(context.getIp());
        entity.setDeviceFp(truncate(context.getDeviceFingerprint(), 128));
        entity.setUserAgent(truncate(context.getUserAgent(), 512));
        GeoLocationService.GeoInfo geo = geoLocationService.resolve(context.getIp(), context.getTenantId());
        entity.setGeoCountry(geo.getCountry());
        entity.setGeoRegion(truncate(geo.getRegion(), 64));
        entity.setGeoCity(truncate(geo.getCity(), 64));
        try {
            authAttemptMapper.insert(entity);
        } catch (Exception e) {
            log.warn("写入认证尝试记录失败: {}", e.getMessage());
        }
        return entity;
    }

    public void success(Long tenantId, Long userId, String username, Long appId, String authType,
                        String ip, String deviceFingerprint, String userAgent) {
        record(AttemptContext.builder().tenantId(tenantId).userId(userId).username(username).appId(appId)
                .authType(authType).result(AuthAttemptEntity.RESULT_SUCCESS)
                .ip(ip).deviceFingerprint(deviceFingerprint).userAgent(userAgent).build());
    }

    public void failure(Long tenantId, Long userId, String username, Long appId, String authType,
                        String reason, Integer riskScore, List<RiskEnginePort.RiskFactor> factors,
                        String ip, String deviceFingerprint, String userAgent) {
        record(AttemptContext.builder().tenantId(tenantId).userId(userId).username(username).appId(appId)
                .authType(authType).result(AuthAttemptEntity.RESULT_FAILURE).failureReason(reason)
                .riskScore(riskScore).riskFactors(factors)
                .ip(ip).deviceFingerprint(deviceFingerprint).userAgent(userAgent).build());
    }

    public void challenge(Long tenantId, Long userId, String username, Long appId, String factor,
                          String ip, String deviceFingerprint, String userAgent) {
        record(AttemptContext.builder().tenantId(tenantId).userId(userId).username(username).appId(appId)
                .authType(factor).result(AuthAttemptEntity.RESULT_CHALLENGE)
                .ip(ip).deviceFingerprint(deviceFingerprint).userAgent(userAgent).build());
    }

    /** 风险引擎判定「失败突发」时读取的窗口内失败次数。 */
    public long countFailures(Long tenantId, Long userId, String ip, LocalDateTime since) {
        LambdaQueryWrapper<AuthAttemptEntity> wrapper = new LambdaQueryWrapper<AuthAttemptEntity>()
                .eq(AuthAttemptEntity::getResult, AuthAttemptEntity.RESULT_FAILURE)
                .ge(AuthAttemptEntity::getCreatedAt, since);
        if (tenantId != null) {
            wrapper.eq(AuthAttemptEntity::getTenantId, tenantId);
        }
        if (userId != null) {
            wrapper.eq(AuthAttemptEntity::getUserId, userId);
        } else if (ip != null && !ip.isBlank()) {
            wrapper.eq(AuthAttemptEntity::getIp, ip);
        }
        Long count = authAttemptMapper.selectCount(wrapper);
        return count == null ? 0 : count;
    }

    /** 用户近期登录过的 IP 集合，用于「新 IP」判定。 */
    public List<String> recentSuccessIps(Long tenantId, Long userId, LocalDateTime since, int limit) {
        if (userId == null) {
            return new ArrayList<>();
        }
        List<AuthAttemptEntity> rows = authAttemptMapper.selectList(new LambdaQueryWrapper<AuthAttemptEntity>()
                .eq(AuthAttemptEntity::getTenantId, tenantId)
                .eq(AuthAttemptEntity::getUserId, userId)
                .eq(AuthAttemptEntity::getResult, AuthAttemptEntity.RESULT_SUCCESS)
                .ge(AuthAttemptEntity::getCreatedAt, since)
                .orderByDesc(AuthAttemptEntity::getCreatedAt)
                .last("LIMIT " + Math.max(1, Math.min(limit, 500))));
        List<String> ips = new ArrayList<>();
        for (AuthAttemptEntity row : rows) {
            if (row.getIp() != null && !ips.contains(row.getIp())) {
                ips.add(row.getIp());
            }
        }
        return ips;
    }

    /** 最近一次成功登录时间，用于「休眠账号」判定。 */
    public LocalDateTime lastSuccessAt(Long tenantId, Long userId) {
        if (userId == null) {
            return null;
        }
        AuthAttemptEntity row = authAttemptMapper.selectOne(new LambdaQueryWrapper<AuthAttemptEntity>()
                .eq(AuthAttemptEntity::getTenantId, tenantId)
                .eq(AuthAttemptEntity::getUserId, userId)
                .eq(AuthAttemptEntity::getResult, AuthAttemptEntity.RESULT_SUCCESS)
                .orderByDesc(AuthAttemptEntity::getCreatedAt)
                .last("LIMIT 1"));
        return row == null ? null : row.getCreatedAt();
    }

    /** 历史成功登录的小时分布，用于「异常时段」判定。 */
    public List<Integer> successfulHours(Long tenantId, Long userId, LocalDateTime since, int limit) {
        List<AuthAttemptEntity> rows = list(new AttemptQuery(tenantId, userId, null,
                AuthAttemptEntity.RESULT_SUCCESS, since, null, 1, limit));
        List<Integer> hours = new ArrayList<>();
        for (AuthAttemptEntity row : rows) {
            if (row.getCreatedAt() != null) {
                hours.add(row.getCreatedAt().getHour());
            }
        }
        return hours;
    }

    public record AttemptQuery(Long tenantId, Long userId, String ip, String result,
                               LocalDateTime since, String authType, long pageNum, long pageSize) {
    }

    public PageResult<AuthAttemptEntity> page(AttemptQuery query) {
        long size = Math.max(1, Math.min(query.pageSize(), 500));
        Page<AuthAttemptEntity> page = authAttemptMapper.selectPage(new Page<>(query.pageNum(), size),
                wrapper(query).orderByDesc(AuthAttemptEntity::getId));
        return PageResult.of(page.getRecords(), page.getTotal(), query.pageNum(), size);
    }

    public List<AuthAttemptEntity> list(AttemptQuery query) {
        long size = Math.max(1, Math.min(query.pageSize(), 500));
        return authAttemptMapper.selectList(wrapper(query)
                .orderByDesc(AuthAttemptEntity::getId)
                .last("LIMIT " + size));
    }

    private LambdaQueryWrapper<AuthAttemptEntity> wrapper(AttemptQuery query) {
        LambdaQueryWrapper<AuthAttemptEntity> wrapper = new LambdaQueryWrapper<AuthAttemptEntity>()
                .eq(AuthAttemptEntity::getTenantId, query.tenantId());
        if (query.userId() != null) {
            wrapper.eq(AuthAttemptEntity::getUserId, query.userId());
        }
        if (query.ip() != null && !query.ip().isBlank()) {
            wrapper.eq(AuthAttemptEntity::getIp, query.ip());
        }
        if (query.result() != null && !query.result().isBlank()) {
            wrapper.eq(AuthAttemptEntity::getResult, query.result());
        }
        if (query.authType() != null && !query.authType().isBlank()) {
            wrapper.eq(AuthAttemptEntity::getAuthType, query.authType());
        }
        if (query.since() != null) {
            wrapper.ge(AuthAttemptEntity::getCreatedAt, query.since());
        }
        return wrapper;
    }

    public static String factorsJson(List<RiskEnginePort.RiskFactor> factors) {
        if (factors == null || factors.isEmpty()) {
            return null;
        }
        List<Map<String, Object>> list = new ArrayList<>();
        for (RiskEnginePort.RiskFactor factor : factors) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("code", factor.getCode());
            item.put("label", factor.getLabel());
            item.put("weight", factor.getWeight());
            item.put("detail", factor.getDetail());
            list.add(item);
        }
        return JsonUtils.toJson(list);
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}

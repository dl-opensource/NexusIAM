package com.nexusiam.mfa.impl;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 只读地查询 nxi_app 元数据。应用实体归协议/应用模块所有，
 * 本模块通过 JdbcTemplate 读取，避免跨模块实体冲突。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AppMetaReader {

    private final JdbcTemplate jdbcTemplate;

    public Map<String, Object> findApp(long tenantId, Long appId) {
        if (appId == null) {
            return Map.of();
        }
        try {
            List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                    "SELECT id, tenant_id, code, name, category, protocol, mfa_policy_id "
                            + "FROM nxi_app WHERE id = ? AND deleted = 0 LIMIT 1", appId);
            if (rows.isEmpty()) {
                return Map.of();
            }
            Map<String, Object> row = rows.get(0);
            Object rowTenant = row.get("tenant_id");
            if (rowTenant instanceof Number number && number.longValue() != tenantId && number.longValue() != 0L) {
                return Map.of();
            }
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("appId", row.get("id"));
            result.put("code", row.get("code"));
            result.put("name", row.get("name"));
            result.put("category", row.get("category"));
            result.put("protocol", row.get("protocol"));
            Object policyId = row.get("mfa_policy_id");
            result.put("mfaPolicyId", policyId instanceof Number n ? n.longValue() : null);
            result.put("sensitivity", sensitivityOf(row.get("category")));
            return result;
        } catch (Exception e) {
            log.debug("read nxi_app meta failed for app {}: {}", appId, e.getMessage());
            return Map.of();
        }
    }

    public String appName(long tenantId, Long appId) {
        Object name = findApp(tenantId, appId).get("name");
        return name == null ? null : String.valueOf(name);
    }

    public Long mfaPolicyIdOf(long tenantId, Long appId) {
        Object value = findApp(tenantId, appId).get("mfaPolicyId");
        return value instanceof Number number ? number.longValue() : null;
    }

    /** 应用敏感度：库表暂无独立列，按 category 归类，条件策略以此匹配。 */
    private String sensitivityOf(Object category) {
        if (category == null) {
            return "MEDIUM";
        }
        String value = String.valueOf(category).toUpperCase();
        if (value.contains("FINANCE") || value.contains("HR") || value.contains("CORE")
                || value.contains("ADMIN") || value.contains("SECRET") || value.contains("CRITICAL")) {
            return "HIGH";
        }
        if (value.contains("DEMO") || value.contains("PUBLIC") || value.contains("LOW")) {
            return "LOW";
        }
        return "MEDIUM";
    }
}

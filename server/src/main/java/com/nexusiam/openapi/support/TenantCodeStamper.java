package com.nexusiam.openapi.support;

import com.nexusiam.authz.vo.PermissionTreeVO;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.tenant.TenantStamped;
import com.nexusiam.identity.dto.OrgVO;
import com.nexusiam.identity.service.TenantService;
import com.nexusiam.openapi.vo.DirectoryPermissionTreeVO;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 为开放 API 的响应数据回填租户编码。
 *
 * <p>数据行上权威的只有 {@code tenant_id}，编码需查 {@code nxi_tenant}，因此返回前统一回填一次。
 * 放在调度层而非各个 Service：控制台与开放 API 共用同一批 Service，由领域层处理
 * 对外契约的字段差异会把展示需求引入业务逻辑，而控制台不需要该字段。</p>
 *
 * <p><b>按每条记录自身的 tenantId 解析，不能统一填调用方租户。</b>权限点列表默认同时返回平台目录
 * （{@code tenant_id = 0}）与本租户副本，一条响应中会出现两种编码。只有写回执这类没有行级
 * 租户的 {@code Map} 响应才回落到调用方租户，该租户即本次写入的归属。</p>
 */
@Component
@RequiredArgsConstructor
public class TenantCodeStamper {

    private final TenantService tenantService;

    /**
     * 就地回填，返回最终要序列化的对象。
     *
     * <p>返回值可能与入参不是同一个对象：写回执使用 {@code Map.of(...)}，不可变，
     * 只能替换为带 {@code tenantCode} 的副本；其余类型均原地修改。</p>
     */
    public Object stamp(Object result, OpenApiPrincipal principal) {
        if (result == null) {
            return null;
        }
        stampInto(result, new HashMap<>());
        if (result instanceof Map<?, ?> ack) {
            return stampAck(ack, principal);
        }
        return result;
    }

    /** 递归遍历分页、集合、Map 与嵌套结构；{@code resolved} 是一次响应内的 tenantId → 编码缓存。 */
    private void stampInto(Object value, Map<Long, String> resolved) {
        if (value == null) {
            return;
        }
        if (value instanceof PageResult<?> page) {
            stampInto(page.getRecords(), resolved);
            return;
        }
        if (value instanceof Collection<?> items) {
            items.forEach(item -> stampInto(item, resolved));
            return;
        }
        if (value instanceof Map<?, ?> map) {
            // 例如查询角色权限把 List<PermissionVO> 装在 Map 里，不能作为回执直接跳过
            map.values().forEach(item -> stampInto(item, resolved));
            return;
        }
        if (value instanceof PermissionTreeVO tree) {
            // 模块与资源节点只按名称分组，本身不属于任何租户；编码落在叶子权限点上
            tree.getResources().forEach(node -> stampInto(node.getPermissions(), resolved));
            return;
        }
        if (value instanceof TenantStamped stamped && stamped.getTenantId() != null) {
            stamped.setTenantCode(resolved.computeIfAbsent(stamped.getTenantId(), tenantService::codeOf));
        }
        if (value instanceof OrgVO org) {
            // 组织树仅查本租户，但每个节点都带自身的 tenantId，逐层遍历比由 setter 修改其他对象的字段更清晰
            stampInto(org.getChildren(), resolved);
        }
        if (value instanceof DirectoryPermissionTreeVO group) {
            // 目录同步的权限树多包了一层租户分组：分组自身是 TenantStamped（上一分支已回填），
            // 其中的树仍需继续遍历，否则叶子权限点上的 tenantCode 会全部为空
            stampInto(group.getTree(), resolved);
        }
    }

    /**
     * 写回执（{@code {id, deleted}}）与少数聚合响应没有行级租户，以调用方租户补齐。
     *
     * <p>无法解析租户编码时原样返回：向响应写入 null 会使调用方误判为字段异常。</p>
     */
    private Object stampAck(Map<?, ?> ack, OpenApiPrincipal principal) {
        if (principal == null || principal.tenantCode() == null || ack.containsKey("tenantCode")) {
            return ack;
        }
        Map<String, Object> stamped = new LinkedHashMap<>();
        ack.forEach((key, value) -> stamped.put(String.valueOf(key), value));
        stamped.put("tenantCode", principal.tenantCode());
        return stamped;
    }
}

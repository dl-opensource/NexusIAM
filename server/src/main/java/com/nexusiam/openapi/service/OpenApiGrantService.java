package com.nexusiam.openapi.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.openapi.catalog.FactoryApiCatalog;
import com.nexusiam.openapi.entity.OpenApiGrantEntity;
import com.nexusiam.openapi.mapper.OpenApiGrantMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 应用与开放接口权限的绑定关系。
 *
 * <p>这是调用权限的唯一判定处：调用主体是应用，因此判定键是 {@code app_id}，
 * 而非该应用令牌中可能携带的某个用户。零授权一律拒绝：默认拒绝优于默认放行，
 * 漏配的后果是调用失败，而不是整租户数据可读。</p>
 *
 * <p>另有一类不属于普通勾选的能力：跨租户导出。目录同步的 {@code directory:<数据集>:read}
 * 整组均授予该能力，因此只能由平台管理员签发。租户管理员可为自身应用勾选 {@code user:read}，
 * 但不能勾选任何目录同步码。否则一条 PUT 即可使租户管理员获得全平台目录读取能力，
 * 而日志中仅记录一次普通的授权保存。</p>
 *
 * <p>拆分到数据集粒度以支持仅授予其中几张表：同步侧只需要用户与两张关系表时，
 * 无需连带取得权限树（其暴露整个平台的授权结构）。</p>
 */
@Service
@RequiredArgsConstructor
public class OpenApiGrantService {

    /** 权限码形式：{@code 资源:动作}，允许中划线（如 user:reset-password）。 */
    private static final Pattern CODE_PATTERN = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9_-]*:[A-Za-z0-9_.:-]{1,120}$");

    private static final int MAX_CODES = 500;

    private final OpenApiGrantMapper grantMapper;

    /** 应用当前被授予的权限码（可能含通配 {@code *}）。 */
    public Set<String> codesOf(Long tenantId, Long appId) {
        Set<String> codes = new LinkedHashSet<>();
        if (tenantId == null || appId == null) {
            return codes;
        }
        grantMapper.selectList(new LambdaQueryWrapper<OpenApiGrantEntity>()
                        .eq(OpenApiGrantEntity::getTenantId, tenantId)
                        .eq(OpenApiGrantEntity::getAppId, appId)
                        .select(OpenApiGrantEntity::getPermissionCode))
                .forEach(grant -> {
                    if (grant.getPermissionCode() != null) {
                        codes.add(grant.getPermissionCode());
                    }
                });
        return codes;
    }

    /** 全租户的授权，按应用分组：授权管理页一次取完，避免逐应用查询。 */
    public Map<Long, List<String>> codesByApp(Long tenantId) {
        Map<Long, List<String>> result = new LinkedHashMap<>();
        if (tenantId == null) {
            return result;
        }
        grantMapper.selectList(new LambdaQueryWrapper<OpenApiGrantEntity>()
                        .eq(OpenApiGrantEntity::getTenantId, tenantId)
                        .orderByAsc(OpenApiGrantEntity::getId))
                .forEach(grant -> result
                        .computeIfAbsent(grant.getAppId(), key -> new ArrayList<>())
                        .add(grant.getPermissionCode()));
        return result;
    }

    /** 调用前的授权判定：通配或精确命中才放行。 */
    public void requireGranted(Set<String> grants, String permission) {
        if (permission == null || permission.isBlank()) {
            return;
        }
        if (grants == null || grants.isEmpty()) {
            throw new BizException(ErrorCode.FORBIDDEN,
                    "该应用尚未获得任何开放 API 授权，请在「开放 API 授权」中勾选所需权限码");
        }
        if (grants.contains(FactoryApiCatalog.WILDCARD) || grants.contains(permission)) {
            return;
        }
        throw new BizException(ErrorCode.FORBIDDEN,
                "应用缺少权限码 " + permission + "，请联系管理员在「开放 API 授权」中补充");
    }

    /**
     * 全量替换某应用的授权集合。
     *
     * <p>按差集落库而非全删再全插：后者每次保存都会产生一批逻辑删除行，
     * 而该表的唯一键带 {@code deleted} 条件，冗余行不报错且持续堆积。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public List<String> replace(Long tenantId, Long appId, List<String> permissionCodes, String operator) {
        if (tenantId == null || appId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "缺少租户或应用");
        }
        Set<String> desired = normalize(permissionCodes);
        requirePlatformAuthority(tenantId, appId, desired);
        List<OpenApiGrantEntity> existing = grantMapper.selectList(new LambdaQueryWrapper<OpenApiGrantEntity>()
                .eq(OpenApiGrantEntity::getTenantId, tenantId)
                .eq(OpenApiGrantEntity::getAppId, appId));
        Set<String> current = new LinkedHashSet<>();
        for (OpenApiGrantEntity grant : existing) {
            if (!desired.contains(grant.getPermissionCode())) {
                grantMapper.deleteById(grant.getId());
            } else {
                current.add(grant.getPermissionCode());
            }
        }
        for (String code : desired) {
            if (current.contains(code)) {
                continue;
            }
            grantMapper.insert(OpenApiGrantEntity.builder()
                    .tenantId(tenantId)
                    .appId(appId)
                    .permissionCode(code)
                    .createdBy(operator)
                    .build());
        }
        return List.copyOf(desired);
    }

    /** 应用被删除时一并清除授权，避免 {@code app_id} 被新应用复用时继承旧授权。 */
    @Transactional(rollbackFor = Exception.class)
    public void deleteByApp(Long tenantId, Long appId) {
        grantMapper.delete(new LambdaQueryWrapper<OpenApiGrantEntity>()
                .eq(OpenApiGrantEntity::getTenantId, tenantId)
                .eq(OpenApiGrantEntity::getAppId, appId));
    }

    private Set<String> normalize(List<String> permissionCodes) {
        if (permissionCodes == null) {
            return new LinkedHashSet<>();
        }
        Set<String> codes = new LinkedHashSet<>();
        boolean wildcard = false;
        for (String raw : permissionCodes) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            String code = raw.trim();
            if (FactoryApiCatalog.WILDCARD.equals(code)) {
                wildcard = true;
                continue;
            }
            if (!CODE_PATTERN.matcher(code).matches()) {
                throw new BizException(ErrorCode.BAD_REQUEST,
                        "非法的权限码: " + code + "，格式应为 资源:动作，如 user:read");
            }
            codes.add(code);
        }
        if (wildcard) {
            // 通配覆盖普通权限码，但不覆盖只能由平台管理员授予的码：
            // 保留它们，否则一次勾选全部接口的保存会静默收回已签发的跨租户能力，
            // 且调用方只会在下一次同步时收到 403。目录同步整组均受限，而非只保留其中某一个。
            codes.retainAll(FactoryApiCatalog.PLATFORM_ONLY_PERMISSIONS);
            Set<String> collapsed = new LinkedHashSet<>();
            // 通配置于最前：它使其余条目失去意义，界面需明确展示该授权的范围
            collapsed.add(FactoryApiCatalog.WILDCARD);
            collapsed.addAll(codes);
            codes = collapsed;
        }
        if (codes.size() > MAX_CODES) {
            throw new BizException(ErrorCode.BAD_REQUEST, "一次最多授权 " + MAX_CODES + " 个权限码");
        }
        return codes;
    }

    /**
     * 跨租户能力只能由平台管理员签发。
     *
     * <p>仅拦截新增：已由平台管理员签发的条目不拦截，否则租户管理员新增
     * {@code user:read} 也无法保存（表单会带回原有的全部授权码）。移除同样不拦截，
     * 收权的风险低于授权。</p>
     */
    private void requirePlatformAuthority(Long tenantId, Long appId, Set<String> desired) {
        Set<String> restricted = new LinkedHashSet<>(desired);
        restricted.retainAll(FactoryApiCatalog.PLATFORM_ONLY_PERMISSIONS);
        if (restricted.isEmpty() || SecurityUtils.isPlatformAdmin()) {
            return;
        }
        restricted.removeAll(codesOf(tenantId, appId));
        if (restricted.isEmpty()) {
            return;
        }
        throw new BizException(ErrorCode.FORBIDDEN,
                "跨租户目录导出（directory:*:read）只能由平台管理员授予，本次涉及: "
                        + String.join("、", restricted));
    }
}

package com.nexusiam.openapi.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.openapi.catalog.FactoryApiCatalog;
import com.nexusiam.openapi.dto.OpenApiCustomSaveRequest;
import com.nexusiam.openapi.entity.OpenApiCustomEntity;
import com.nexusiam.openapi.mapper.OpenApiCustomMapper;
import com.nexusiam.openapi.support.OpenApiOperation;
import com.nexusiam.openapi.vo.OpenApiCustomVO;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 自定义开放接口。
 *
 * <p>自定义仅体现在路径与方法上：{@link OpenApiCustomEntity#getOperationCode()} 必须指向
 * 出厂目录中的一条操作，参数通过预置值收窄。不接受自由 URL 或脚本，否则该功能
 * 会向持有令牌的调用方开放租户内的任意调用入口，使出厂目录收敛的能力边界失效。</p>
 */
@Service
@RequiredArgsConstructor
public class OpenApiCustomService {

    private static final String STATUS_ENABLED = "ENABLED";

    private final OpenApiCustomMapper customMapper;
    private final FactoryApiCatalog catalog;

    public PageResult<OpenApiCustomVO> page(Long tenantId, PageQuery query) {
        PageQuery condition = query == null ? new PageQuery() : query;
        String keyword = condition.getKeyword();
        Page<OpenApiCustomEntity> page = customMapper.selectPage(
                Page.of(condition.getPageNum(), condition.getPageSize()),
                new LambdaQueryWrapper<OpenApiCustomEntity>()
                        .eq(OpenApiCustomEntity::getTenantId, tenantId)
                        .and(keyword != null, wrapper -> wrapper
                                .like(OpenApiCustomEntity::getCode, keyword).or()
                                .like(OpenApiCustomEntity::getName, keyword).or()
                                .like(OpenApiCustomEntity::getOperationCode, keyword))
                        .orderByAsc(OpenApiCustomEntity::getSortNo)
                        .orderByAsc(OpenApiCustomEntity::getId));
        return PageResult.of(page.getRecords().stream().map(this::toVO).toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    public OpenApiCustomVO get(Long tenantId, Long id) {
        return toVO(require(tenantId, id));
    }

    public OpenApiCustomEntity require(Long tenantId, Long id) {
        OpenApiCustomEntity entity = id == null ? null : customMapper.selectById(id);
        if (entity == null || !tenantId.equals(entity.getTenantId())) {
            // 不区分不存在与其他租户的记录：区分会形成可枚举的租户探测面
            throw new BizException(ErrorCode.NOT_FOUND, "自定义接口不存在: " + id);
        }
        return entity;
    }

    /** 按路径段查找（含已停用），由调度器负责判定状态。 */
    public OpenApiCustomEntity findByCode(Long tenantId, String code) {
        if (code == null || code.isBlank()) {
            return null;
        }
        return customMapper.selectOne(new LambdaQueryWrapper<OpenApiCustomEntity>()
                .eq(OpenApiCustomEntity::getTenantId, tenantId)
                .eq(OpenApiCustomEntity::getCode, code.trim())
                .last("LIMIT 1"));
    }

    public boolean enabled(OpenApiCustomEntity entity) {
        return entity != null && STATUS_ENABLED.equalsIgnoreCase(String.valueOf(entity.getStatus()));
    }

    @Transactional(rollbackFor = Exception.class)
    public Long create(Long tenantId, OpenApiCustomSaveRequest request, String operator) {
        String code = request.getCode().trim();
        if (findByCode(tenantId, code) != null) {
            throw new BizException(ErrorCode.CONFLICT, "接口编码已存在: " + code);
        }
        OpenApiOperation operation = catalog.requireByCode(request.getOperationCode());
        Map<String, Object> preset = validatePreset(operation, request.getPresetParams());
        OpenApiCustomEntity entity = OpenApiCustomEntity.builder()
                .tenantId(tenantId)
                .code(code)
                .name(request.getName().trim())
                .description(request.getDescription())
                .method(normalizeMethod(request.getMethod()))
                .operationCode(operation.code())
                .presetParams(preset.isEmpty() ? null : JsonUtils.toJson(preset))
                .permissionCode(blankToNull(request.getPermissionCode()))
                .sortNo(request.getSortNo() == null ? 0 : request.getSortNo())
                .status(normalizeStatus(request.getStatus()))
                .createdBy(operator)
                .build();
        customMapper.insert(entity);
        return entity.getId();
    }

    @Transactional(rollbackFor = Exception.class)
    public void update(Long tenantId, Long id, OpenApiCustomSaveRequest request) {
        OpenApiCustomEntity entity = require(tenantId, id);
        String code = request.getCode().trim();
        OpenApiCustomEntity sameCode = findByCode(tenantId, code);
        if (sameCode != null && !sameCode.getId().equals(id)) {
            throw new BizException(ErrorCode.CONFLICT, "接口编码已存在: " + code);
        }
        OpenApiOperation operation = catalog.requireByCode(request.getOperationCode());
        Map<String, Object> preset = validatePreset(operation, request.getPresetParams());
        OpenApiCustomEntity update = new OpenApiCustomEntity();
        update.setId(entity.getId());
        update.setCode(code);
        update.setName(request.getName().trim());
        update.setDescription(request.getDescription());
        update.setMethod(normalizeMethod(request.getMethod()));
        update.setOperationCode(operation.code());
        update.setPresetParams(preset.isEmpty() ? null : JsonUtils.toJson(preset));
        update.setPermissionCode(blankToNull(request.getPermissionCode()));
        update.setSortNo(request.getSortNo() == null ? 0 : request.getSortNo());
        update.setStatus(normalizeStatus(request.getStatus()));
        customMapper.updateById(update);
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(Long tenantId, Long id) {
        OpenApiCustomEntity entity = require(tenantId, id);
        customMapper.deleteById(entity.getId());
    }

    /**
     * 预置参数必须是绑定操作的入参名。
     *
     * <p>放行任意键名会使配置看似生效、调用时静默丢弃：配置保存不报错且无作用的情况
     * 比直接报错更难定位，因此保存时即拒绝。</p>
     */
    private Map<String, Object> validatePreset(OpenApiOperation operation, Map<String, Object> preset) {
        Map<String, Object> values = new LinkedHashMap<>();
        if (preset == null || preset.isEmpty()) {
            return values;
        }
        Set<String> allowed = OpenApiDocBuilder.knownParameterNames(operation);
        for (Map.Entry<String, Object> entry : preset.entrySet()) {
            String name = entry.getKey();
            if (name == null || name.isBlank()) {
                continue;
            }
            if (!allowed.contains(name)) {
                throw new BizException(ErrorCode.BAD_REQUEST,
                        "预置参数 " + name + " 不是操作 " + operation.code() + " 的入参，可选: " + allowed);
            }
            values.put(name, entry.getValue());
        }
        return values;
    }

    private String normalizeMethod(String method) {
        String normalized = method == null ? "" : method.trim().toUpperCase();
        return switch (normalized) {
            case "GET", "POST", "PUT", "PATCH", "DELETE" -> normalized;
            default -> throw new BizException(ErrorCode.BAD_REQUEST, "不支持的 HTTP 方法: " + method);
        };
    }

    private String normalizeStatus(String status) {
        String normalized = status == null || status.isBlank() ? STATUS_ENABLED : status.trim().toUpperCase();
        return "DISABLED".equals(normalized) ? "DISABLED" : STATUS_ENABLED;
    }

    private String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private OpenApiCustomVO toVO(OpenApiCustomEntity entity) {
        OpenApiCustomVO vo = new OpenApiCustomVO();
        vo.setId(entity.getId());
        vo.setCode(entity.getCode());
        vo.setPath("/open/v1/custom/" + entity.getCode());
        vo.setName(entity.getName());
        vo.setDescription(entity.getDescription());
        vo.setMethod(entity.getMethod());
        vo.setOperationCode(entity.getOperationCode());
        vo.setOperationName(catalog.findByCode(entity.getOperationCode())
                .map(OpenApiOperation::name).orElse(null));
        vo.setPresetParams(JsonUtils.toMap(entity.getPresetParams()));
        vo.setPermissionCode(entity.getPermissionCode());
        vo.setSortNo(entity.getSortNo());
        vo.setStatus(entity.getStatus());
        vo.setCreatedBy(entity.getCreatedBy());
        vo.setCreatedAt(entity.getCreatedAt());
        vo.setUpdatedAt(entity.getUpdatedAt());
        return vo;
    }

    /** 供文档页与管理页展示可被包装的出厂操作。 */
    public List<OpenApiOperation> availableOperations() {
        return catalog.operations();
    }
}

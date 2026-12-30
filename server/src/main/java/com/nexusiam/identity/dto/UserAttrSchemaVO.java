package com.nexusiam.identity.dto;

import com.nexusiam.identity.entity.UserAttrSchemaEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

@Data
@Schema(description = "用户扩展字段定义")
public class UserAttrSchemaVO {

    private Long id;
    private Long tenantId;
    private String fieldKey;
    private String fieldLabel;
    private String fieldType;
    private List<String> enumOptions;
    private Boolean required;
    private Boolean uniqueField;
    private Boolean masked;
    private Boolean editableByUser;
    private Boolean showInProfile;
    private Boolean showOnRegister;
    private Integer sortNo;
    private String validationRegex;
    private String status;
    private LocalDateTime createdAt;

    public static UserAttrSchemaVO from(UserAttrSchemaEntity e) {
        UserAttrSchemaVO vo = new UserAttrSchemaVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setFieldKey(e.getFieldKey());
        vo.setFieldLabel(e.getFieldLabel());
        vo.setFieldType(e.getFieldType());
        vo.setEnumOptions(e.getEnumOptions() == null ? null
                : com.nexusiam.common.util.JsonUtils.toStringList(e.getEnumOptions()));
        vo.setRequired(flag(e.getRequired()));
        vo.setUniqueField(flag(e.getUniqueField()));
        vo.setMasked(flag(e.getMasked()));
        vo.setEditableByUser(flag(e.getEditableByUser()));
        vo.setShowInProfile(flag(e.getShowInProfile()));
        vo.setShowOnRegister(flag(e.getShowOnRegister()));
        vo.setSortNo(e.getSortNo());
        vo.setValidationRegex(e.getValidationRegex());
        vo.setStatus(e.getStatus());
        vo.setCreatedAt(e.getCreatedAt());
        return vo;
    }

    private static Boolean flag(Integer v) {
        return v != null && v == 1;
    }
}

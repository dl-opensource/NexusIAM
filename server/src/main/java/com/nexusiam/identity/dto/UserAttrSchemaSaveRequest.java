package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.List;

@Data
@Schema(description = "用户扩展字段定义保存请求")
public class UserAttrSchemaSaveRequest {

    @NotBlank(message = "字段标识不能为空")
    @Pattern(regexp = "^[a-z][a-z0-9_]{0,63}$", message = "字段标识只允许小写字母、数字与下划线，且以字母开头")
    private String fieldKey;

    @NotBlank(message = "字段名称不能为空")
    @Size(max = 128)
    private String fieldLabel;

    @Schema(description = "STRING/NUMBER/BOOLEAN/DATE/ENUM/JSON")
    @NotBlank(message = "字段类型不能为空")
    @Pattern(regexp = "STRING|NUMBER|BOOLEAN|DATE|ENUM|JSON", message = "字段类型非法")
    private String fieldType;

    @Schema(description = "ENUM 类型的可选值")
    private List<String> enumOptions;

    private Boolean required;

    private Boolean uniqueField;

    @Schema(description = "是否脱敏展示")
    private Boolean masked;

    private Boolean editableByUser;

    private Boolean showInProfile;

    private Boolean showOnRegister;

    private Integer sortNo;

    @Size(max = 512)
    private String validationRegex;

    /**
     * 新建时忽略（一律 ACTIVE）；编辑时只接受与当前一致的值。
     *
     * <p>停用 / 恢复请走 {@code POST /api/v1/user-attr-schemas/{id}/status}：
     * 那条路径会记录字段编码、前后状态与原因。从前这里只要不传就当成 ACTIVE，
     * 于是「改一下字段描述」会让一个已停用的字段静默复活。</p>
     */
    @Schema(description = "ACTIVE/DISABLED；停用/恢复请用 /{id}/status 端点")
    private String status;
}

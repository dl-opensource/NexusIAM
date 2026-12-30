package com.nexusiam.openapi.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * 自定义开放接口：将出厂操作按租户自身的路径重新包装。
 *
 * <p>{@code operationCode} 只能指向出厂操作目录中的编码，不允许配置任意 URL 或脚本，
 * 否则自定义接口会成为可配置的 SSRF / 任意代码执行入口。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_open_api_custom")
public class OpenApiCustomEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** 外部路径段：{@code {method} /open/v1/custom/{code}} */
    private String code;

    private String name;

    private String description;

    /** GET/POST/PUT/PATCH/DELETE */
    private String method;

    /** 绑定的出厂操作编码 */
    private String operationCode;

    /** 预置参数 JSON，请求参数优先 */
    private String presetParams;

    /** 附加校验的权限码，出厂操作的权限码仍然必须满足 */
    private String permissionCode;

    private Integer sortNo;

    /** ENABLED/DISABLED */
    private String status;

    private String createdBy;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableLogic
    private Integer deleted;
}
